//! Export files and folders of a volume to a folder on disk, with a manifest.
//!
//! Every exported item is hashed while it is copied, so the manifest (`export-manifest-<time>.csv`, written next
//! to the files) holds the MD5, SHA-1 and SHA-256 of exactly the bytes written. Nothing already on disk is
//! overwritten. The export is recorded in the audit log together with the SHA-256 of the manifest.

use std::collections::HashSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use hfs_analyze::Scanner;
use hfs_fs::time::format_utc;
use hfs_fs::Entry;
use sha2::{Digest, Sha256};

use crate::ops::{check_cancel, is_cancel, open_image, pick_volume, Progress};
use crate::{other, Case, Result};

#[derive(Debug, Clone)]
pub struct ExportOptions<'a> {
    /// The folder to export into (created if needed).
    pub dest: &'a Path,
    /// Also export deleted files found inside a selected folder. A deleted file that is itself selected is always exported.
    pub include_deleted: bool,
    /// Also export alternate data streams, as `name@stream`.
    pub include_streams: bool,
    /// Keep each item's whole path under `dest`; by default the selected item's own name is the top level
    /// (selecting `Users/A/Docs` gives `dest/Docs/...`).
    pub full_paths: bool,
    /// What to do with files ClamAV flagged as infected (warn, never block: the default copies them).
    pub flagged: Flagged,
}

/// How an export treats files the antivirus scan flagged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Flagged {
    /// Copy them like any other file (the manifest still shows the verdict).
    #[default]
    Include,
    /// Leave them out; they are listed in the manifest as left out.
    LeaveOut,
}

/// What an export of some paths would contain, as far as antivirus verdicts go.
#[derive(Debug, Clone, Default)]
pub struct AvPreview {
    pub files: usize,
    /// Flagged files: (path, signature).
    pub infected: Vec<(String, String)>,
    /// Files with no verdict (never scanned), skipped or with a scan error: not proof of being clean.
    pub not_scanned: usize,
}

/// Count flagged and unscanned files among what `paths` would export (read-only, from the case file).
pub fn av_preview(case_path: &Path, volume_id: i64, paths: &[String], include_deleted: bool) -> Result<AvPreview> {
    let selected: Vec<String> = paths.iter().map(|p| p.trim_matches('/').to_string()).collect();
    let t = crate::query_values(
        case_path,
        "SELECT f.path, f.deleted, a.verdict, a.signature FROM files f LEFT JOIN av_results a ON a.file_id=f.id AND a.stream='' WHERE f.volume_id=? AND f.is_dir=0",
        &[crate::SqlValue::Integer(volume_id)],
    )?;
    let mut p = AvPreview::default();
    for r in &t.rows {
        let text = |i: usize| match &r[i] {
            crate::SqlValue::Text(s) => Some(s.clone()),
            _ => None,
        };
        let (Some(path), deleted) = (text(0), matches!(r[1], crate::SqlValue::Integer(d) if d != 0)) else { continue };
        let Some(sel) = selection_of(&path, &selected) else { continue };
        if deleted && !include_deleted && !eq_ci(&path, sel) {
            continue;
        }
        p.files += 1;
        match text(2).as_deref() {
            Some("Infected") => p.infected.push((path, text(3).unwrap_or_default())),
            Some("Clean") => {}
            _ => p.not_scanned += 1,
        }
    }
    Ok(p)
}

#[derive(Debug, Clone, Default)]
pub struct ExportReport {
    pub files: usize,
    pub folders: usize,
    pub bytes: u64,
    /// Flagged files that were copied anyway / left out.
    pub infected_copied: usize,
    pub left_out: usize,
    /// Items that could not be read to the end (not written, listed in the manifest).
    pub failed: usize,
    pub seconds: f64,
    pub manifest: PathBuf,
    pub manifest_sha256: String,
}

/// One manifest line.
struct Row {
    source: String,
    saved_as: String,
    stream: String,
    size: u64,
    md5: String,
    sha1: String,
    sha256: String,
    modified: Option<i64>,
    deleted: bool,
    status: String,
    av: String,
}

/// A name that Windows will accept: forbidden characters become `_`, trailing dots and spaces too, and reserved
/// device names get a leading `_`.
pub fn safe_component(name: &str) -> String {
    let mut s: String = name.chars().map(|c| if c < ' ' || "<>:\"/\\|?*".contains(c) { '_' } else { c }).collect();
    while s.ends_with(['.', ' ']) {
        s.pop();
        s.push('_');
    }
    if s.is_empty() {
        s.push('_');
    }
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.as_bytes()[3].is_ascii_digit() && stem.as_bytes()[3] != b'0');
    if reserved {
        s.insert(0, '_');
    }
    if s.chars().count() > 200 {
        s = s.chars().take(200).collect();
    }
    s
}

fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || a.to_lowercase() == b.to_lowercase()
}

/// The selected path this entry falls under, if any (case-insensitive; `""` selects the whole volume).
pub(crate) fn selection_of<'a>(path: &str, selected: &'a [String]) -> Option<&'a str> {
    selected.iter().map(String::as_str).find(|s| {
        s.is_empty() || eq_ci(path, s) || (path.len() > s.len() && path.is_char_boundary(s.len()) && path.as_bytes()[s.len()] == b'/' && eq_ci(&path[..s.len()], s))
    })
}

fn parent_of(p: &str) -> &str {
    p.rfind('/').map_or("", |i| &p[..i])
}

/// Writes to the exported file and hashes, refusing more data once the user has stopped the job.
struct Tee<'a> {
    scanner: &'a mut Scanner,
    file: &'a mut std::fs::File,
}

impl Write for Tee<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        check_cancel()?;
        self.scanner.write_all(b)?;
        self.file.write_all(b)?;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// A path under `dest` for `rel` (components already safe) that is not taken, by this export or by anything on disk.
fn free_path(dest: &Path, rel: &[String], record: u64, taken: &mut HashSet<String>) -> (PathBuf, String) {
    let join = |last: &str| {
        let mut parts: Vec<&str> = rel[..rel.len() - 1].iter().map(String::as_str).collect();
        parts.push(last);
        parts.join("/")
    };
    let mut name = rel[rel.len() - 1].clone();
    let mut n = 0;
    loop {
        let key = join(&name).to_lowercase();
        let path = dest.join(join(&name));
        if !taken.contains(&key) && !path.exists() {
            taken.insert(key);
            return (path, join(&name));
        }
        n += 1;
        name = format!("{}~{record}{}", rel[rel.len() - 1], if n > 1 { format!("-{n}") } else { String::new() });
    }
}

/// Export the files and folders at `paths` (volume paths such as `Users/A/Docs`; `""` for everything) of one
/// volume of the case. The volume's file listing must be loaded.
pub fn export_paths(case: &Case, evidence_id: i64, part: Option<usize>, paths: &[String], opts: &ExportOptions<'_>, progress: &mut dyn FnMut(Progress<'_>)) -> Result<ExportReport> {
    if paths.is_empty() {
        return other("nothing selected to export".to_string());
    }
    let row = case.evidence_by_id(evidence_id)?;
    let vol = pick_volume(case, evidence_id, part)?;
    if vol.ingested_at.is_none() {
        return other(format!("evidence {evidence_id} partition {} has no loaded file listing", vol.idx));
    }
    let selected: Vec<String> = paths.iter().map(|p| p.trim_matches('/').to_string()).collect();
    let entries: Vec<(i64, Entry)> = case.load_entries(vol.id)?;
    // Antivirus verdicts of the main data streams (file id -> verdict, signature).
    let mut verdicts: std::collections::HashMap<i64, (String, String)> = std::collections::HashMap::new();
    {
        let mut st = case.conn.prepare("SELECT a.file_id, a.verdict, COALESCE(a.signature, '') FROM av_results a JOIN files f ON f.id = a.file_id WHERE f.volume_id = ? AND a.stream = ''")?;
        let rows = st.query_map([vol.id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?;
        for r in rows {
            let (id, v, s) = r?;
            verdicts.insert(id, (v, s));
        }
    }
    // What to copy: entries under a selection (live ones, or deleted too when asked or when selected by name).
    let mut chosen: Vec<(i64, &Entry, &str)> = entries
        .iter()
        .filter_map(|(id, e)| {
            let sel = selection_of(&e.path, &selected)?;
            (!e.deleted || opts.include_deleted || eq_ci(&e.path, sel)).then_some((*id, e, sel))
        })
        .collect();
    if chosen.is_empty() {
        return other("none of the selected paths is in the file listing".to_string());
    }
    chosen.sort_by_key(|c| c.1.path.to_lowercase());
    let total = chosen.len();

    let ev = open_image(&row)?;
    let partition = ev.partition(vol.idx).ok_or_else(|| crate::Error::Other(format!("partition {} is not in the image", vol.idx)))?;
    let fs = ev.mount(partition)?;
    std::fs::create_dir_all(opts.dest)?;
    let started = std::time::Instant::now();
    case.log(
        "export-start",
        &format!(
            "evidence {evidence_id} partition {}: {} to {}{}{}{}",
            vol.idx,
            selected.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(", "),
            opts.dest.display(),
            if opts.include_deleted { ", with deleted files" } else { "" },
            if opts.include_streams { ", with alternate streams" } else { "" },
            if opts.full_paths { ", full paths" } else { "" },
        ),
    )?;

    let mut rows: Vec<Row> = Vec::new();
    let mut taken: HashSet<String> = HashSet::new();
    let mut report = ExportReport::default();
    let mut stopped: Option<crate::Error> = None;

    'items: for (i, (file_id, e, sel)) in chosen.iter().enumerate().map(|(i, c)| (i, (c.0, c.1, c.2))) {
        progress(Progress::Exporting { done: i, total, bytes: report.bytes });
        if let Err(err) = check_cancel() {
            stopped = Some(err.into());
            break;
        }
        // Path under dest: relative to the selection's parent unless full paths were asked for.
        let rel_text = if opts.full_paths { e.path.as_str() } else { e.path[parent_of(sel).len()..].trim_start_matches('/') };
        let rel: Vec<String> = rel_text.split('/').filter(|c| !c.is_empty()).map(safe_component).collect();
        if rel.is_empty() {
            continue; // the volume root itself
        }
        if e.is_dir {
            let (path, saved) = free_path(opts.dest, &rel, e.record, &mut taken);
            // A folder that exists is simply reused (its name was taken only by this export's earlier folder entry).
            let _ = std::fs::create_dir_all(&path);
            report.folders += 1;
            rows.push(Row { source: e.path.clone(), saved_as: saved, stream: String::new(), size: 0, md5: String::new(), sha1: String::new(), sha256: String::new(), modified: e.modified, deleted: e.deleted, status: "folder".into(), av: String::new() });
            continue;
        }
        let (av_label, infected) = match verdicts.get(&file_id) {
            Some((v, s)) if v == "Infected" => (format!("Infected: {s}"), true),
            Some((v, _)) => (v.clone(), false),
            None => ("Not scanned".to_string(), false),
        };
        if infected && opts.flagged == Flagged::LeaveOut {
            report.left_out += 1;
            rows.push(Row { source: e.path.clone(), saved_as: String::new(), stream: String::new(), size: e.size, md5: String::new(), sha1: String::new(), sha256: String::new(), modified: e.modified, deleted: e.deleted, status: "left out (malware)".into(), av: av_label });
            continue;
        }
        let mut streams: Vec<(String, u64)> = vec![(String::new(), e.size)];
        if opts.include_streams {
            streams.extend(e.streams.iter().filter(|s| !s.name.is_empty()).map(|s| (s.name.clone(), s.size)));
        }
        for (stream, _) in streams {
            let mut rel_s = rel.clone();
            if !stream.is_empty() {
                let last = rel_s.pop().unwrap();
                rel_s.push(format!("{last}@{}", safe_component(&stream)));
            }
            let (path, saved) = free_path(opts.dest, &rel_s, e.record, &mut taken);
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let mut file = std::fs::File::create(&path)?;
            let mut scanner = Scanner::new();
            let copied = fs.copy_stream_to(e.record, &stream, &mut Tee { scanner: &mut scanner, file: &mut file });
            match copied {
                Ok(_) => {
                    let s = scanner.finish("");
                    drop(file);
                    if !stream.is_empty() || e.modified.is_some() {
                        if let Some(t) = e.modified.filter(|t| *t >= 0) {
                            if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&path) {
                                let _ = f.set_modified(UNIX_EPOCH + Duration::from_secs(t as u64));
                            }
                        }
                    }
                    report.files += 1;
                    report.bytes += s.size;
                    if infected && stream.is_empty() {
                        report.infected_copied += 1;
                    }
                    rows.push(Row { source: e.path.clone(), saved_as: saved, stream: stream.clone(), size: s.size, md5: s.md5, sha1: s.sha1, sha256: s.sha256, modified: e.modified, deleted: e.deleted, status: "ok".into(), av: if stream.is_empty() { av_label.clone() } else { String::new() } });
                }
                Err(err) => {
                    drop(file);
                    let _ = std::fs::remove_file(&path);
                    let err: crate::Error = err.into();
                    if is_cancel(&err) {
                        stopped = Some(err);
                        break 'items;
                    }
                    report.failed += 1;
                    rows.push(Row { source: e.path.clone(), saved_as: String::new(), stream: stream.clone(), size: 0, md5: String::new(), sha1: String::new(), sha256: String::new(), modified: e.modified, deleted: e.deleted, status: format!("failed: {err}"), av: if stream.is_empty() { av_label.clone() } else { String::new() } });
                }
            }
        }
    }

    // The manifest is written even after a stop, so what was exported is accounted for.
    let mut csv = String::from("\u{feff}Source path,Saved as,Stream,Size,MD5,SHA-1,SHA-256,Modified (UTC),Deleted,Status,Antivirus\r\n");
    for r in &rows {
        let line = [
            r.source.clone(),
            r.saved_as.clone(),
            r.stream.clone(),
            r.size.to_string(),
            r.md5.clone(),
            r.sha1.clone(),
            r.sha256.clone(),
            r.modified.map(format_utc).unwrap_or_default(),
            if r.deleted { "yes" } else { "no" }.to_string(),
            r.status.clone(),
            r.av.clone(),
        ];
        csv.push_str(&line.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(","));
        csv.push_str("\r\n");
    }
    let stamp: String = crate::now_utc().chars().filter(char::is_ascii_digit).collect();
    let mut manifest = opts.dest.join(format!("export-manifest-{stamp}.csv"));
    let mut n = 1;
    while manifest.exists() {
        n += 1;
        manifest = opts.dest.join(format!("export-manifest-{stamp}-{n}.csv"));
    }
    std::fs::write(&manifest, csv.as_bytes())?;
    report.manifest_sha256 = Sha256::digest(csv.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    report.manifest = manifest;
    report.seconds = started.elapsed().as_secs_f64();
    case.log(
        if stopped.is_some() { "export-stopped" } else { "export" },
        &format!(
            "evidence {evidence_id} partition {}: {} file(s), {} folder(s), {} byte(s), {} failed, {} flagged as malware copied, {} left out, to {}; manifest {} (SHA-256 {})",
            vol.idx,
            report.files,
            report.folders,
            report.bytes,
            report.failed,
            report.infected_copied,
            report.left_out,
            opts.dest.display(),
            report.manifest.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
            report.manifest_sha256
        ),
    )?;
    progress(Progress::Exporting { done: total, total, bytes: report.bytes });
    match stopped {
        Some(e) => Err(e),
        None => Ok(report),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_made_safe_for_windows() {
        assert_eq!(safe_component("a:b*c?.txt"), "a_b_c_.txt");
        assert_eq!(safe_component("name. "), "name._");
        assert_eq!(safe_component("CON"), "_CON");
        assert_eq!(safe_component("nul.txt"), "_nul.txt");
        assert_eq!(safe_component("COM1"), "_COM1");
        assert_eq!(safe_component("COM0"), "COM0");
        assert_eq!(safe_component("console.log"), "console.log");
        assert_eq!(safe_component(""), "_");
        assert_eq!(safe_component("tab\there"), "tab_here");
    }

    #[test]
    fn selections_match_whole_path_components() {
        let sel = vec!["Users/A".to_string()];
        assert_eq!(selection_of("users/a", &sel), Some("Users/A"));
        assert_eq!(selection_of("Users/A/x.txt", &sel), Some("Users/A"));
        assert_eq!(selection_of("Users/AB/x.txt", &sel), None, "a longer folder name is another folder");
        assert!(selection_of("anything", &[String::new()]).is_some());
        assert_eq!(parent_of("Users/A/Docs"), "Users/A");
        assert_eq!(parent_of("top"), "");
    }
}
