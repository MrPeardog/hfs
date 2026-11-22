//! Internet Explorer and legacy (EdgeHTML) Edge history from `WebCacheV01.dat`, an ESE database kept per user in
//! `AppData\Local\Microsoft\Windows\WebCache`. Its `Containers` table lists the caches; the ones named `History`,
//! `MSHist01<from><to>` (daily and weekly history) and `iedownload` are read from their `Container_<id>` tables and
//! become the same Artifacts rows as the Chromium and Firefox readers give ("Web history", "Web download").
//!
//! Limits: the transaction logs (`V01*.log`) are not replayed, so a database that was not shut down cleanly may lack
//! its newest entries (said in the notes); the cache containers (`Content`, `Cookies`, `DOMStore`) are not read.

use hfs_analyze::ese::{Database, Value};
use hfs_analyze::regviews::Artifact;
use hfs_fs::{Entry, FileSystem};

use crate::browser::user_of;

/// FILETIME ticks to Unix seconds (0 and out-of-range values are "no time").
fn unix_of(ft: i64) -> Option<i64> {
    if ft <= 0 {
        None
    } else {
        let secs = ft / 10_000_000 - 11_644_473_600;
        (secs > 0 && secs < 4_102_444_800).then_some(secs)
    }
}

/// "Visited: user@https://x/" or ":2019102820191104: user@https://x/" -> (user, address). `None` for host summary
/// entries (":Host: name") that are not page visits.
fn split_history_url(raw: &str) -> Option<(String, String)> {
    let rest = if let Some(r) = raw.strip_prefix("Visited: ") {
        r
    } else if let Some(r) = raw.strip_prefix(':') {
        // ":2019102820191104: user@..." (and ":Host: ..." which follows another rule)
        match r.split_once(": ") {
            Some((tag, after)) if tag.chars().all(|c| c.is_ascii_digit()) => after,
            _ => raw,
        }
    } else {
        raw
    };
    let (user, link) = match rest.split_once('@') {
        Some((u, l)) if !u.is_empty() && !u.contains([':', '/', '?', ' ']) => (u.to_string(), l.to_string()),
        _ => (String::new(), rest.to_string()),
    };
    if link.starts_with(":Host:") {
        return None;
    }
    Some((user, link))
}

fn stamp(ft: i64) -> String {
    unix_of(ft).map(hfs_analyze::regviews::unix_text).unwrap_or_default()
}

pub(crate) fn rows(fs: &dyn FileSystem, entries: &[Entry], notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    for e in entries.iter().filter(|e| !e.is_dir && e.size > 0 && e.name.eq_ignore_ascii_case("WebCacheV01.dat")) {
        let mut data = Vec::new();
        if let Err(err) = fs.copy_to(e.record, &mut data) {
            notes.push(format!("{}: could not be read ({err})", e.path));
            continue;
        }
        let db = match Database::open(&data) {
            Ok(d) => d,
            Err(err) => {
                notes.push(format!("{}: {err}", e.path));
                continue;
            }
        };
        if db.state() != 3 {
            notes.push(format!("{}: the database was not cleanly shut down (its log files V01*.log are not replayed), so the newest entries may be missing", e.path));
        }
        let before = out.len();
        out.extend(read_database(&db, e, notes));
        if out.len() == before {
            notes.push(format!("{}: no Internet Explorer / Edge history entries in it", e.path));
        }
    }
    out
}

fn read_database(db: &Database, e: &Entry, notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    let Some(containers) = db.table("Containers") else {
        notes.push(format!("{}: no Containers table", e.path));
        return out;
    };
    let (Some(i_id), Some(i_name), Some(i_dir)) = (containers.column_index("ContainerId"), containers.column_index("Name"), containers.column_index("Directory")) else {
        notes.push(format!("{}: the Containers table has unexpected columns", e.path));
        return out;
    };
    let win_user = user_of(&e.path);
    for c in db.rows(containers) {
        let (Some(id), Some(name)) = (c.0[i_id].as_i64(), c.0[i_name].as_text()) else { continue };
        let lname = name.to_lowercase();
        let kind = if lname == "history" || lname.starts_with("mshist") {
            "visit"
        } else if lname == "iedownload" {
            "download"
        } else {
            continue;
        };
        let dir = c.0[i_dir].as_text().unwrap_or("").to_string();
        let edge = dir.to_lowercase().contains("microsoftedge");
        let browser = if edge { "Edge (legacy)" } else { "Internet Explorer" };
        let Some(table) = db.table(&format!("Container_{id}")) else { continue };
        let col = |n: &str| table.column_index(n);
        let (Some(i_url), i_acc, i_mod, i_cnt, i_file, i_entry) = (col("Url"), col("AccessedTime"), col("ModifiedTime"), col("AccessCount"), col("Filename"), col("EntryId")) else { continue };
        for r in db.rows(table) {
            let Some(url) = r.0[i_url].as_text().filter(|u| !u.is_empty()) else { continue };
            let get_i = |i: Option<usize>| i.and_then(|i| r.0[i].as_i64()).unwrap_or(0);
            let (accessed, modified, count) = (get_i(i_acc), get_i(i_mod), get_i(i_cnt));
            let entry_id = get_i(i_entry);
            let mut d = vec![format!("Browser: {browser}"), format!("Profile: {name}")];
            let source = format!("{}#container{id}:{entry_id}", e.path);
            if kind == "visit" {
                let Some((url_user, link)) = split_history_url(url) else { continue };
                let user = if win_user.is_empty() { url_user } else { win_user.clone() };
                d.push(format!("Visited {count} time(s) (as the cache counts them)"));
                if modified > 0 && modified != accessed {
                    d.push(format!("Page last modified: {}", stamp(modified)));
                }
                if lname.starts_with("mshist") {
                    d.push(format!("History period {}", &name[6..]));
                }
                if e.deleted {
                    d.push("Database file was deleted (recovered from its record)".into());
                }
                let time = unix_of(accessed).or_else(|| unix_of(modified));
                out.push(Artifact { category: "Web history".into(), name: link, detail: d.join("; "), time, floating: false, time_note: "page last accessed".into(), user, source });
            } else {
                let file = i_file.and_then(|i| r.0[i].as_text().map(str::to_string)).unwrap_or_default();
                d.push(format!("From: {url}"));
                if matches!(i_file.map(|i| &r.0[i]), Some(Value::Text(_))) && !file.is_empty() {
                    d.push(format!("File name: {file}"));
                }
                let user = win_user.clone();
                let name = if file.is_empty() { url.to_string() } else { file };
                out.push(Artifact { category: "Web download".into(), name, detail: d.join("; "), time: unix_of(accessed), floating: false, time_note: "download recorded".into(), user, source });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_addresses_lose_their_prefix_and_user() {
        assert_eq!(split_history_url("Visited: admin@https://a.example/x?y=1@z"), Some(("admin".into(), "https://a.example/x?y=1@z".into())));
        assert_eq!(split_history_url(":2026101320261014: admin@https://massgrave.dev/"), Some(("admin".into(), "https://massgrave.dev/".into())));
        assert_eq!(split_history_url(":2026101320261014: admin@:Host: login.live.com"), None);
        assert_eq!(split_history_url("Visited: AntiRenzik@file:///C:/Windows/hosts"), Some(("AntiRenzik".into(), "file:///C:/Windows/hosts".into())));
    }

    #[test]
    fn filetimes_become_unix_seconds() {
        assert_eq!(unix_of(0), None);
        assert_eq!(unix_of(134_363_832_172_457_656), Some(1_791_909_617));
    }
}
