//! Prefetch files of a volume as Artifacts rows (`Windows/Prefetch/*.pf`, parsed in `hfs_analyze::prefetch`).
//!
//! One row per recorded run: Windows 8 and later keep the eight latest run times in each file, older Windows only
//! the last. The newest row of a program carries the full detail; the earlier ones say which run they are.
//! A file's own times are also useful: its creation time is about the first run of the program, its modified time
//! about the last (Windows rewrites the file after the program has run for ten seconds), but the times inside the
//! file are the ones shown here.

use hfs_analyze::prefetch::{mam_size, parse, path_on_volume, Prefetch};
use hfs_analyze::regviews::{unix_text, Artifact};
use hfs_fs::{Entry, FileSystem};

/// How many of the touched files a row lists (the rest are counted).
const SHOWN_FILES: usize = 12;

fn decompress(raw: Vec<u8>) -> Result<Vec<u8>, String> {
    match mam_size(&raw) {
        None => Ok(raw),
        Some(n) if n > 256 << 20 => Err("the compressed header claims an absurd size".into()),
        Some(n) => hfs_fs::wof::xpress_huffman_prefetch(&raw[8..], n).map_err(|e| format!("decompression failed: {e}")),
    }
}

/// The files that deserve a look in a row's detail: anything outside the Windows folders, then the rest in order.
fn notable_files(files: &[String]) -> Vec<&str> {
    let usual = |f: &str| {
        let lc = f.to_lowercase();
        lc.contains("\\windows\\system32\\") || lc.contains("\\windows\\syswow64\\") || lc.contains("\\windows\\winsxs\\") || lc.contains("\\windows\\globalization\\") || lc.ends_with(".mui")
    };
    files.iter().map(String::as_str).filter(|f| !usual(f)).collect()
}

fn detail(p: &Prefetch, newest: bool, n: usize, total: usize, file: &Entry) -> String {
    let mut parts = vec![format!("Run {n} of the {total} kept"), format!("Run count: {}", p.run_count), format!("Prefetch version: {}", p.version), format!("Path hash: {:08X}", p.path_hash)];
    if !newest {
        return parts.join("; ");
    }
    if let Some(path) = p.program_path() {
        parts.insert(0, format!("Program: {path}"));
    }
    for v in &p.volumes {
        let mut s = format!("Volume: {} serial {:04X}-{:04X}", v.device_path, v.serial >> 16, v.serial & 0xFFFF);
        if let Some(c) = v.created {
            s.push_str(&format!(", created {}", unix_text(c)));
        }
        parts.push(s);
    }
    if p.last_runs.len() > 1 {
        parts.push(format!("Run times: {}", p.last_runs.iter().map(|t| unix_text(*t)).collect::<Vec<_>>().join(", ")));
    }
    parts.push(format!("Touched {} file(s) and folder(s)", p.files.len()));
    let notable = notable_files(&p.files);
    if !notable.is_empty() {
        let shown: Vec<&str> = notable.iter().take(SHOWN_FILES).map(|f| &f[..]).collect();
        let more = notable.len().saturating_sub(SHOWN_FILES);
        parts.push(format!("Outside the Windows folders: {}{}", shown.join(" | "), if more > 0 { format!(" (+{more} more)") } else { String::new() }));
    }
    if file.deleted {
        parts.push("Prefetch file was deleted (recovered from its record)".into());
    }
    parts.join("; ")
}

pub(crate) fn rows(fs: &dyn FileSystem, entries: &[Entry], notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    for e in entries.iter().filter(|e| !e.is_dir) {
        let lc = e.path.to_lowercase();
        if !(lc.contains("/prefetch/") && lc.ends_with(".pf")) || lc.contains("/prefetch/readyboot/") {
            continue;
        }
        let mut raw = Vec::new();
        if let Err(err) = fs.copy_to(e.record, &mut raw) {
            notes.push(format!("{}: could not be read ({err})", e.path));
            continue;
        }
        let data = match decompress(raw) {
            Ok(d) => d,
            Err(why) => {
                notes.push(format!("{}: not read ({why})", e.path));
                continue;
            }
        };
        let p = match parse(&data) {
            Ok(p) => p,
            Err(why) => {
                notes.push(format!("{}: not read ({why})", e.path));
                continue;
            }
        };
        if p.last_runs.is_empty() {
            // Executed never or the times are damaged: still a trace that the program was known to Windows.
            out.push(Artifact { category: "Prefetch".into(), name: p.executable.clone(), detail: detail(&p, true, 0, 0, e), time: None, floating: false, time_note: "no run time recorded".into(), user: String::new(), source: e.path.clone() });
            continue;
        }
        let total = p.last_runs.len();
        for (i, t) in p.last_runs.iter().enumerate() {
            out.push(Artifact {
                category: "Prefetch".into(),
                name: p.program_path().map(path_on_volume).unwrap_or_else(|| p.executable.clone()),
                detail: detail(&p, i == 0, i + 1, total, e),
                time: Some(*t),
                floating: false,
                time_note: if i == 0 { "last run of the program (Prefetch)".into() } else { "an earlier run of the program (Prefetch)".into() },
                user: String::new(),
                source: format!("{}#run{}", e.path, i + 1),
            });
        }
    }
    out
}
