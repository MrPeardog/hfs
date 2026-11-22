//! Windows artifacts of a volume: find the registry hives of a Windows installation in the loaded file listing,
//! read them out of the image (never touching it), apply their transaction logs in memory, run the quick views of
//! `hfs_analyze::regviews`, and keep the rows in the case (`artifacts`, view `artifact_rows`).

use std::collections::{BTreeMap, HashMap};

use hfs_analyze::registry::Hive;
use hfs_analyze::regviews::{run_all, Artifact, Hives, UserHives};
use hfs_fs::time::Zone;
use hfs_fs::Entry;
use rusqlite::params;

use crate::ops::{check_cancel, open_image, pick_volume, Progress};
use crate::thumbcache::Picture;
use crate::{now_utc, other, Case, Error, Result};

#[derive(Debug, Clone, Default)]
pub struct ArtifactReport {
    /// Hive files read (logs not counted).
    pub hives: usize,
    pub rows: usize,
    pub by_category: BTreeMap<String, usize>,
    /// Things worth knowing: hives that were dirty and which logs were applied, hives that could not be read.
    pub notes: Vec<String>,
    pub seconds: f64,
}

struct Found {
    /// Display path in the volume.
    path: String,
    record: u64,
}

/// Lower-cased path -> file, for live, non-folder entries.
fn index(entries: &[Entry]) -> HashMap<String, Found> {
    entries.iter().filter(|e| !e.is_dir && !e.deleted).map(|e| (e.path.to_lowercase(), Found { path: e.path.clone(), record: e.record })).collect()
}

fn read_hive(fs: &dyn hfs_fs::FileSystem, idx: &HashMap<String, Found>, path_lc: &str, notes: &mut Vec<String>) -> Option<Hive> {
    let f = idx.get(path_lc)?;
    let mut data = Vec::new();
    if let Err(e) = fs.copy_to(f.record, &mut data) {
        notes.push(format!("{}: could not be read ({e})", f.path));
        return None;
    }
    let mut hive = match Hive::parse(data) {
        Ok(h) => h,
        Err(e) => {
            notes.push(format!("{}: {e}", f.path));
            return None;
        }
    };
    let mut logs: Vec<Vec<u8>> = Vec::new();
    for ext in [".log1", ".log2"] {
        if let Some(l) = idx.get(&format!("{path_lc}{ext}")) {
            let mut b = Vec::new();
            if fs.copy_to(l.record, &mut b).is_ok() && !b.is_empty() {
                logs.push(b);
            }
        }
    }
    if !logs.is_empty() {
        let refs: Vec<&[u8]> = logs.iter().map(|l| l.as_slice()).collect();
        hive.apply_logs(&refs);
    }
    for n in &hive.notes {
        notes.push(format!("{}: {n}", f.path));
    }
    Some(hive)
}

/// Append thumbnail-cache rows, remembering which of them carry a picture.
fn add_thumbnails(artifacts: &mut Vec<Artifact>, pictures: &mut Vec<(usize, Picture)>, rows: Vec<(Artifact, Option<Picture>)>) {
    for (a, p) in rows {
        if let Some(p) = p {
            pictures.push((artifacts.len(), p));
        }
        artifacts.push(a);
    }
}

/// Replace what the case holds for a volume with these rows and record the run.
fn store(case: &mut Case, volume_id: i64, zone: &Zone, artifacts: &[Artifact], pictures: &[(usize, Picture)], hives: usize, notes: &str, report: &mut ArtifactReport) -> Result<()> {
    let tx = case.conn.transaction()?;
    tx.execute("DELETE FROM artifacts WHERE volume_id = ?", [volume_id])?;
    {
        let mut ins = tx.prepare("INSERT INTO artifacts(volume_id, category, name, detail, time, floating, time_note, user, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")?;
        let mut ins_img = tx.prepare("INSERT INTO artifact_images(artifact_id, kind, width, height, data) VALUES (?, ?, ?, ?, ?)")?;
        for (i, a) in artifacts.iter().enumerate() {
            let t = a.time.map(|t| if a.floating { zone.wall_to_unix(t) } else { t });
            ins.execute(params![volume_id, a.category, a.name, a.detail, t, a.floating as i64, a.time_note, a.user, a.source])?;
            if let Some((_, p)) = pictures.iter().find(|(k, _)| *k == i) {
                ins_img.execute(params![tx.last_insert_rowid(), p.kind, p.width, p.height, p.data])?;
            }
            *report.by_category.entry(a.category.clone()).or_default() += 1;
        }
    }
    tx.execute(
        "INSERT OR REPLACE INTO artifact_runs(volume_id, ran_at, hives, rows, notes) VALUES (?, ?, ?, ?, ?)",
        params![volume_id, now_utc(), hives as i64, artifacts.len() as i64, notes],
    )?;
    tx.commit()?;
    Ok(())
}

/// Read the artifacts of the chosen volumes `(evidence id, partition)`, replacing what was stored for them before.
pub fn collect(case: &mut Case, targets: &[(i64, usize)], progress: &mut dyn FnMut(Progress)) -> Result<ArtifactReport> {
    let started = std::time::Instant::now();
    if targets.is_empty() {
        return other("no volumes chosen");
    }
    case.log("artifacts-start", &format!("{} volume(s)", targets.len()))?;
    let mut report = ArtifactReport::default();
    let outcome = (|| -> Result<()> {
        for (evidence_id, part) in targets {
            check_cancel().map_err(Error::Io)?;
            let row = case.evidence_by_id(*evidence_id)?;
            let vol = pick_volume(case, *evidence_id, Some(*part))?;
            progress(Progress::Note(&format!("artifacts of {} partition {}", row.label, vol.idx)));
            let ev = open_image(&row)?;
            let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
            let fs = ev.mount(partition)?;
            let entries: Vec<Entry> = case.load_entries(vol.id)?.into_iter().map(|(_, e)| e).collect();
            let idx = index(&entries);
            let mut notes: Vec<String> = Vec::new();

            // Where Windows is: the folder holding System32/config/SYSTEM.
            let root = idx.keys().find_map(|k| k.strip_suffix("system32/config/system")).map(str::to_string);
            let Some(root) = root else {
                // Not a Windows system volume, but a data drive has a Recycle Bin too.
                let zone = Zone::parse(&row.tz).map_err(Error::Other)?;
                let mut bin = crate::recycle::rows(fs.as_ref(), &entries, &[], &mut notes);
                bin.extend(crate::jumplists::rows(fs.as_ref(), &entries, &mut notes));
                bin.extend(crate::activities::rows(fs.as_ref(), &entries, &mut notes));
                bin.extend(crate::cloud::rows(fs.as_ref(), &entries, &mut notes));
                bin.extend(crate::ntfslog::rows(fs.as_ref(), &entries, &mut notes));
                let mut pictures = Vec::new();
                add_thumbnails(&mut bin, &mut pictures, crate::thumbcache::rows(fs.as_ref(), &entries, &mut notes));
                let mut text = vec!["no Windows registry hives found in this volume".to_string()];
                text.extend(notes.iter().cloned());
                store(case, vol.id, &zone, &bin, &pictures, 0, &text.join("\n"), &mut report)?;
                report.rows += bin.len();
                report.notes.push(format!("{} partition {}: no Windows registry hives found{}", row.label, vol.idx, if bin.is_empty() { String::new() } else { format!(" (Recycle Bin read: {} row(s))", bin.len()) }));
                continue;
            };
            let mut hives = 0usize;
            let mut load = |rel: &str, notes: &mut Vec<String>| -> Option<Hive> {
                let h = read_hive(fs.as_ref(), &idx, &format!("{root}{rel}"), notes);
                if h.is_some() {
                    hives += 1;
                }
                h
            };
            let system = load("system32/config/system", &mut notes);
            let software = load("system32/config/software", &mut notes);
            let sam = load("system32/config/sam", &mut notes);
            let amcache = load("appcompat/programs/amcache.hve", &mut notes);
            // Profiles: users/<name>/ntuser.dat (and the old "documents and settings").
            let mut users: Vec<(String, Option<Hive>, Option<Hive>)> = Vec::new();
            let mut profiles: Vec<(String, String)> = Vec::new(); // (folder prefix lowercased, display name)
            for k in idx.keys() {
                for base in ["users/", "documents and settings/"] {
                    if let Some(rest) = k.strip_prefix(base) {
                        if let Some(name_lc) = rest.strip_suffix("/ntuser.dat") {
                            if !name_lc.contains('/') {
                                let shown = idx[k].path.split('/').nth(1).unwrap_or(name_lc).to_string();
                                profiles.push((format!("{base}{name_lc}"), shown));
                            }
                        }
                    }
                }
            }
            profiles.sort();
            for (prefix, name) in &profiles {
                let nt = load_hive(fs.as_ref(), &idx, &format!("{prefix}/ntuser.dat"), &mut notes, &mut hives);
                let uc = load_hive(fs.as_ref(), &idx, &format!("{prefix}/appdata/local/microsoft/windows/usrclass.dat"), &mut notes, &mut hives);
                users.push((name.clone(), nt, uc));
            }
            let set = Hives {
                system: system.as_ref(),
                software: software.as_ref(),
                sam: sam.as_ref(),
                amcache: amcache.as_ref(),
                users: users.iter().map(|(n, a, b)| UserHives { name: n.clone(), ntuser: a.as_ref(), usrclass: b.as_ref() }).collect(),
            };
            let mut artifacts = run_all(&set);
            note_amcache_presence(&mut artifacts, &idx, &entries);
            let profiles = software.as_ref().map(hfs_analyze::regviews::profile_names).unwrap_or_default();
            artifacts.extend(crate::recycle::rows(fs.as_ref(), &entries, &profiles, &mut notes));
            artifacts.extend(crate::jumplists::rows(fs.as_ref(), &entries, &mut notes));
            artifacts.extend(crate::prefetch::rows(fs.as_ref(), &entries, &mut notes));
            artifacts.extend(crate::tasks::rows(fs.as_ref(), &entries, &mut notes));
            artifacts.extend(crate::browser::rows(fs.as_ref(), &entries, &mut notes));
            artifacts.extend(crate::ie::rows(fs.as_ref(), &entries, &mut notes));
            artifacts.extend(crate::activities::rows(fs.as_ref(), &entries, &mut notes));
            artifacts.extend(crate::cloud::rows(fs.as_ref(), &entries, &mut notes));
            artifacts.extend(crate::ntfslog::rows(fs.as_ref(), &entries, &mut notes));
            let mut pictures = Vec::new();
            add_thumbnails(&mut artifacts, &mut pictures, crate::thumbcache::rows(fs.as_ref(), &entries, &mut notes));

            let zone = Zone::parse(&row.tz).map_err(Error::Other)?;
            store(case, vol.id, &zone, &artifacts, &pictures, hives, &notes.join("\n"), &mut report)?;
            report.hives += hives;
            report.rows += artifacts.len();
            report.notes.extend(notes.into_iter().map(|n| format!("{} partition {}: {n}", row.label, vol.idx)));
        }
        Ok(())
    })();
    report.seconds = started.elapsed().as_secs_f64();
    match &outcome {
        Ok(()) => case.log("artifacts", &format!("{} hive(s), {} row(s) in {:.1}s", report.hives, report.rows, report.seconds))?,
        Err(e) => case.log("artifacts-stopped", &format!("stopped: {e}"))?,
    }
    outcome?;
    Ok(report)
}

/// Amcache remembers programs after they are gone: say whether each file it names is still on this volume, was
/// deleted (a record remains), or is not found (deleted and overwritten, on another drive, or never here).
fn note_amcache_presence(artifacts: &mut [hfs_analyze::regviews::Artifact], idx: &HashMap<String, Found>, entries: &[Entry]) {
    let deleted: std::collections::HashSet<String> = entries.iter().filter(|e| e.deleted && !e.is_dir).map(|e| e.path.to_lowercase()).collect();
    for a in artifacts.iter_mut().filter(|a| a.category == "Program execution" && a.source.starts_with("Amcache.hve")) {
        let lc = a.name.to_lowercase().replace('\\', "/");
        let rest = match lc.split_once(":/") {
            Some((d, r)) if d.len() == 1 => r,
            _ => continue,
        };
        let state = if idx.contains_key(rest) {
            "File is on this volume now"
        } else if deleted.contains(rest) {
            "File was deleted (an MFT record remains)"
        } else {
            "File is not on this volume now"
        };
        a.detail = if a.detail.is_empty() { state.to_string() } else { format!("{}; {state}", a.detail) };
    }
}

fn load_hive(fs: &dyn hfs_fs::FileSystem, idx: &HashMap<String, Found>, path_lc: &str, notes: &mut Vec<String>, count: &mut usize) -> Option<Hive> {
    let h = read_hive(fs, idx, path_lc, notes);
    if h.is_some() {
        *count += 1;
    }
    h
}
