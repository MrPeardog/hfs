//! Scheduled tasks of a volume as Artifacts rows: every file under `Windows/System32/Tasks` (parsed in
//! `hfs_analyze::tasks`). One row per task; its time is the registration date written in the file (the machine's
//! local clock), or the file's modified time when the file has none.

use hfs_analyze::regviews::Artifact;
use hfs_analyze::tasks::{date_to_unix, parse};
use hfs_fs::{Entry, FileSystem};

pub(crate) fn rows(fs: &dyn FileSystem, entries: &[Entry], notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    for e in entries.iter().filter(|e| !e.is_dir) {
        let lc = e.path.to_lowercase();
        let Some(rel) = lc.find("windows/system32/tasks/").and_then(|i| e.path.get(i + "windows/system32/tasks/".len()..)) else { continue };
        if rel.is_empty() || e.size > 4 << 20 {
            continue;
        }
        let mut raw = Vec::new();
        if let Err(err) = fs.copy_to(e.record, &mut raw) {
            notes.push(format!("{}: could not be read ({err})", e.path));
            continue;
        }
        let t = match parse(&raw) {
            Ok(t) => t,
            Err(why) => {
                notes.push(format!("{}: not read ({why})", e.path));
                continue;
            }
        };
        let mut parts = Vec::new();
        if !t.author.is_empty() {
            parts.push(format!("Author: {}", t.author));
        }
        if !t.date.is_empty() {
            parts.push(format!("Registered: {}", t.date));
        }
        for a in &t.actions {
            let mut s = format!("Runs ({}): {}", a.kind, a.command);
            if !a.arguments.is_empty() {
                s.push_str(&format!(" {}", a.arguments));
            }
            if !a.working_dir.is_empty() {
                s.push_str(&format!(" [in {}]", a.working_dir));
            }
            parts.push(s);
        }
        for tr in &t.triggers {
            let mut s = format!("Starts on: {}", tr.kind.trim_end_matches("Trigger"));
            if !tr.start.is_empty() {
                s.push_str(&format!(" from {}", tr.start));
            }
            if tr.enabled == Some(false) {
                s.push_str(" (trigger disabled)");
            }
            parts.push(s);
        }
        let who = [&t.user_id, &t.group_id].iter().find(|x| !x.is_empty()).map(|x| x.to_string()).unwrap_or_default();
        if !who.is_empty() {
            parts.push(format!("Runs as: {who}"));
        }
        if !t.run_level.is_empty() {
            parts.push(format!("Run level: {}", t.run_level));
        }
        if t.enabled == Some(false) {
            parts.push("Task disabled".into());
        }
        if t.hidden == Some(true) {
            parts.push("Hidden".into());
        }
        if !t.description.is_empty() {
            parts.push(format!("Description: {}", t.description.chars().take(200).collect::<String>()));
        }
        if e.deleted {
            parts.push("Task file was deleted (recovered from its record)".into());
        }
        let (time, floating, note) = match date_to_unix(&t.date) {
            Some((s, f)) => (Some(s), f, "task registered (date written in the task file)"),
            None => (e.modified, e.floating.modified, "task file last modified (no registration date)"),
        };
        out.push(Artifact { category: "Scheduled task".into(), name: format!("\\{}", rel.replace('/', "\\")), detail: parts.join("; "), time, floating, time_note: note.into(), user: String::new(), source: e.path.clone() });
    }
    out
}
