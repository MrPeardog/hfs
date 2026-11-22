//! Jump Lists and shortcut files of a volume as Artifacts rows: every item of each user's automatic and custom
//! Jump Lists (`jumplist.rs`) and every shortcut in the user's `Recent` folders (`lnk.rs`).
//!
//! Times: a Jump List item's time is the DestList "last used" time (UTC). A Recent shortcut's time is the
//! shortcut file's own modified time (Windows rewrites the shortcut each time the target is opened, so it is about
//! the last open) and its created time is about the first. Times inside shortcuts (target created / accessed /
//! written) are the target's, as they were when the shortcut was last written.

use hfs_analyze::jumplist::{app_name, known_folder_name, parse_automatic, parse_custom, DestEntry};
use hfs_analyze::lnk::{attribute_text, drive_type_text, Lnk};
use hfs_analyze::regviews::{unix_text, Artifact};
use hfs_fs::{Entry, FileSystem};

/// The user a profile path belongs to: the folder after `Users/` (or `Documents and Settings/`).
fn user_of(path: &str) -> String {
    let mut parts = path.split('/');
    match parts.next() {
        Some(p) if p.eq_ignore_ascii_case("users") || p.eq_ignore_ascii_case("documents and settings") => parts.next().unwrap_or("").to_string(),
        _ => String::new(),
    }
}

fn read(fs: &dyn FileSystem, e: &Entry, notes: &mut Vec<String>) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    match fs.copy_to(e.record, &mut data) {
        Ok(_) => Some(data),
        Err(err) => {
            notes.push(format!("{}: could not be read ({err})", e.path));
            None
        }
    }
}

/// Detail parts describing a shortcut's target (shared by both row kinds).
fn lnk_parts(l: &Lnk, tracker: bool) -> Vec<String> {
    let mut p = Vec::new();
    let t = |label: &str, v: Option<i64>, p: &mut Vec<String>| {
        if let Some(v) = v {
            p.push(format!("{label}: {}", unix_text(v)));
        }
    };
    t("Target created", l.target_created, &mut p);
    t("Target accessed", l.target_accessed, &mut p);
    t("Target written", l.target_written, &mut p);
    if l.target_size != 0 || l.target_created.is_some() {
        p.push(format!("Target size: {} bytes", l.target_size));
    }
    let attrs = attribute_text(l.attributes);
    if !attrs.is_empty() {
        p.push(format!("Attributes: {attrs}"));
    }
    if let Some(dt) = l.drive_type {
        let mut v = format!("Volume: {}", drive_type_text(dt));
        if let Some(s) = l.volume_serial {
            v.push_str(&format!(", serial {:04X}-{:04X}", s >> 16, s & 0xFFFF));
        }
        if !l.volume_label.is_empty() {
            v.push_str(&format!(", label \"{}\"", l.volume_label));
        }
        p.push(v);
    }
    if !l.network_share.is_empty() {
        p.push(format!("Network share: {}", l.network_share));
    }
    if !l.arguments.is_empty() {
        p.push(format!("Arguments: {}", l.arguments));
    }
    if !l.working_dir.is_empty() {
        p.push(format!("Working directory: {}", l.working_dir));
    }
    if let Some(tr) = l.tracker.as_ref().filter(|_| tracker) {
        if !tr.machine_id.is_empty() {
            p.push(format!("Computer (tracker): {}", tr.machine_id));
        }
        if !tr.mac.is_empty() {
            p.push(format!("MAC (file ID): {}", tr.mac));
        }
    }
    p
}

fn jump_row(app_id: &str, kind: &str, user: &str, source: &str, deleted: bool, d: &DestEntry) -> Artifact {
    let name = if d.path.is_empty() { format!("(no path) item {:x}", d.entry_id) } else { d.path.clone() };
    let mut parts = vec![format!("Application: {}", app_name(app_id).map(|n| format!("{n} ({app_id})")).unwrap_or_else(|| format!("AppID {app_id}"))), format!("List: {kind}"), format!("Item: {:x}", d.entry_id)];
    if let Some(k) = known_folder_name(&d.path) {
        parts.push(format!("Known folder: {k}"));
        if let Some(l) = d.lnk.as_ref().filter(|l| !l.target_path.is_empty()) {
            parts.push(format!("Resolves to: {}", l.target_path));
        }
    }
    if d.in_destlist {
        parts.push(format!("Used {} time(s)", d.access_count));
        parts.push(match d.pin {
            Some(p) => format!("Pinned (position {p})"),
            None => "Not pinned".into(),
        });
        if !d.host.is_empty() {
            parts.push(format!("Computer: {}", d.host));
        }
        if !d.mac.is_empty() {
            parts.push(format!("MAC (file ID): {}", d.mac));
        }
    } else if kind.starts_with("automatic") {
        parts.push("Not listed in the DestList (no time or count)".into());
    }
    if let Some(l) = &d.lnk {
        // The DestList already names the computer and MAC; the shortcut's tracker block adds them otherwise.
        parts.extend(lnk_parts(l, !d.in_destlist));
    } else if let Some(e) = &d.lnk_error {
        parts.push(format!("Shortcut not read: {e}"));
    }
    if deleted {
        parts.push("Jump List file was deleted (recovered from its record)".into());
    }
    Artifact { category: "Jump List".into(), name, detail: parts.join("; "), time: d.last_access, floating: false, time_note: if d.in_destlist { "last used from this application (DestList)".into() } else { String::new() }, user: user.to_string(), source: format!("{source}#{:x}", d.entry_id) }
}

pub(crate) fn rows(fs: &dyn FileSystem, entries: &[Entry], notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    for e in entries.iter().filter(|e| !e.is_dir) {
        let lc = e.path.to_lowercase();
        let leaf = lc.rsplit('/').next().unwrap_or("");
        let in_recent = lc.contains("/appdata/roaming/microsoft/windows/recent/") || lc.contains("/appdata/roaming/microsoft/office/recent/") || lc.starts_with("documents and settings/") && lc.contains("/recent/");
        let user = user_of(&e.path);
        if lc.contains("/recent/automaticdestinations/") && leaf.ends_with(".automaticdestinations-ms") {
            let Some(data) = read(fs, e, notes) else { continue };
            let app_id = leaf.trim_end_matches(".automaticdestinations-ms");
            match parse_automatic(&data) {
                Ok(list) => {
                    for n in &list.notes {
                        notes.push(format!("{}: {n}", e.path));
                    }
                    for d in &list.entries {
                        out.push(jump_row(app_id, "automatic", &user, &e.path, e.deleted, d));
                    }
                }
                Err(why) => notes.push(format!("{}: not read ({why})", e.path)),
            }
        } else if lc.contains("/recent/customdestinations/") && leaf.ends_with(".customdestinations-ms") {
            let Some(data) = read(fs, e, notes) else { continue };
            let app_id = leaf.trim_end_matches(".customdestinations-ms");
            for (off, l) in parse_custom(&data) {
                let d = DestEntry { entry_id: off as u32, path: l.target_path.clone(), lnk: Some(l), ..Default::default() };
                let mut row = jump_row(app_id, "custom (categories not decoded)", &user, &e.path, e.deleted, &d);
                row.name = if d.path.is_empty() { format!("(no path) shortcut at offset {off}") } else { d.path.clone() };
                row.detail = row.detail.replacen(&format!("Item: {:x}", off as u32), &format!("Shortcut at offset {off}"), 1);
                row.source = format!("{}@{off}", e.path);
                row.time = e.modified;
                row.floating = e.floating.modified;
                row.time_note = "list file last modified (custom lists keep no per-item time)".into();
                out.push(row);
            }
        } else if in_recent && leaf.ends_with(".lnk") {
            let Some(data) = read(fs, e, notes) else { continue };
            match hfs_analyze::lnk::parse(&data) {
                Ok(l) => {
                    let mut parts = vec![format!("Shortcut created (about the first open): {}", e.created.map(unix_text).unwrap_or_default())];
                    if l.path_source != "link info" && !l.path_source.is_empty() {
                        parts.push(format!("Path from: {}", l.path_source));
                    }
                    parts.extend(lnk_parts(&l, true));
                    if e.deleted {
                        parts.push("Shortcut file was deleted (recovered from its record)".into());
                    }
                    out.push(Artifact {
                        category: "LNK file".into(),
                        name: if l.target_path.is_empty() { format!("(no target) {}", e.name) } else { l.target_path.clone() },
                        detail: parts.join("; "),
                        time: e.modified,
                        floating: e.floating.modified,
                        time_note: "shortcut last modified (about the last open of the target)".into(),
                        user,
                        source: e.path.clone(),
                    });
                }
                Err(why) => notes.push(format!("{}: shortcut not read ({why})", e.path)),
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::path::{Path, PathBuf};

    struct Mem(Vec<Vec<u8>>);
    impl FileSystem for Mem {
        fn kind(&self) -> &'static str {
            "mem"
        }
        fn root_id(&self) -> u64 {
            0
        }
        fn entries(&self) -> io::Result<Vec<Entry>> {
            Ok(Vec::new())
        }
        fn cluster_size(&self) -> u64 {
            512
        }
        fn unallocated(&self) -> io::Result<Vec<hfs_fs::Extent>> {
            Ok(Vec::new())
        }
        fn copy_to(&self, id: u64, out: &mut dyn io::Write) -> io::Result<u64> {
            let d = &self.0[id as usize];
            out.write_all(d).map(|_| d.len() as u64)
        }
    }

    fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, base, out);
            } else {
                out.push((p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/"), std::fs::read(&p).unwrap()));
            }
        }
    }

    /// The laptop's exported Recent folders as a volume: 36 DestList items and 7 custom shortcuts become Jump List
    /// rows, the 24 Recent shortcuts LNK rows (the same counts `hfs case artifacts` gave on the real case).
    #[test]
    fn laptop_corpus_becomes_rows() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../_work/jumplist_corpus/laptop");
        if !base.join("Users").is_dir() {
            return;
        }
        let mut files = Vec::new();
        walk(&base, &base, &mut files);
        let entries: Vec<Entry> = files
            .iter()
            .enumerate()
            .map(|(i, (p, d))| Entry { record: i as u64, seq: 1, parent: 0, parent_seq: 0, name: p.rsplit('/').next().unwrap().to_string(), path: p.clone(), is_dir: false, deleted: false, size: d.len() as u64, created: Some(1_572_993_323), modified: Some(1_572_993_323), accessed: None, mft_modified: None, floating: Default::default(), streams: Vec::new() })
            .collect();
        let fs = Mem(files.into_iter().map(|(_, d)| d).collect());
        let mut notes = Vec::new();
        let rows = rows(&fs, &entries, &mut notes);
        let count = |c: &str| rows.iter().filter(|r| r.category == c).count();
        assert_eq!((count("Jump List"), count("LNK file")), (43, 24), "{notes:?}");
        assert!(rows.iter().all(|r| r.user == "AntiRenzik"));
        let n = rows.iter().find(|r| r.category == "Jump List" && r.name.ends_with("VCPW.txt")).unwrap();
        assert_eq!(n.time, Some(1_572_993_325));
        assert!(n.detail.contains("Application: Notepad (9b9cdc69c1c24e2b)") && n.detail.contains("serial EADF-4E9E") && n.detail.matches("MAC (file ID)").count() == 1, "{}", n.detail);
        let k = rows.iter().find(|r| r.name == "knownfolder:{374DE290-123F-4565-9164-39C4925E467B}").unwrap();
        assert!(k.detail.contains("Known folder: Downloads") && k.detail.contains("Resolves to: C:\\Users\\AntiRenzik\\Downloads"), "{}", k.detail);
        assert!(k.detail.contains("Pinned (position 1)"), "{}", k.detail);
        assert!(rows.iter().filter(|r| r.category == "Jump List" && r.source.contains('@')).all(|r| r.time_note.contains("custom lists keep no per-item time")));
    }
}
