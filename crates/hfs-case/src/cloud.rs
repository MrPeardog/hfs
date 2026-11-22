//! Cloud-storage clients on a volume as Artifacts rows (category "Cloud storage"): what the file system and the
//! clients' own settings say about OneDrive, Dropbox and Google Drive (DriveFS and the older Backup and Sync).
//! The registry side of OneDrive (accounts, sign-in state) lives in `hfs_analyze::regcloud`.
//!
//! What is read:
//! * OneDrive: the sign-in id (`cid`) in `settings\*\global.ini`, the sync folders (`Users\X\OneDrive*`: files,
//!   folders, size, newest change, deleted records), the date range of the client's log files.
//! * Dropbox: `info.json` (account kind, sync folder, subscription, host id) and a summary of the sync folder.
//!   Dropbox's own file database (`filecache.dbx`) is encrypted with a DPAPI-protected key and is not read.
//! * Google Drive for desktop: every account folder under `Local\Google\DriveFS` with the item list of its
//!   `metadata_sqlite_db` / `mirror_metadata_sqlite.db`; Backup and Sync: `sync_config.db` (account, root folder)
//!   and the files of `snapshot.db`.
//!
//! The Dropbox and Google readers follow the published layouts and are NOT tested on a real installation (neither
//! image has one); their rows say so. SQLite files are copied (with `-wal`) to a private temp folder and opened there.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use hfs_analyze::regviews::Artifact;
use hfs_fs::{Entry, FileSystem};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value as Json;

const CAT: &str = "Cloud storage";
/// Most item rows made from one Google Drive / Backup and Sync database.
const MAX_ITEMS: usize = 20_000;
static COUNTER: AtomicU64 = AtomicU64::new(0);

fn user_of(path: &str) -> String {
    let mut parts = path.split('/');
    match parts.next() {
        Some(p) if p.eq_ignore_ascii_case("users") || p.eq_ignore_ascii_case("documents and settings") => parts.next().unwrap_or("").to_string(),
        _ => String::new(),
    }
}

fn row(name: String, parts: &[(&str, String)], time: Option<i64>, note: &str, user: &str, source: &str) -> Artifact {
    let detail = parts.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("; ");
    Artifact { category: CAT.into(), name, detail, time, floating: false, time_note: note.into(), user: user.into(), source: source.into() }
}

fn when(t: Option<i64>) -> String {
    t.map(hfs_analyze::regviews::unix_text).unwrap_or_default()
}

fn size_text(b: u64) -> String {
    const U: [&str; 4] = ["bytes", "KB", "MB", "GB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < 3 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} bytes") } else { format!("{v:.1} {}", U[i]) }
}

/// Text of a settings file: UTF-16 (with or without BOM) or UTF-8/ANSI.
fn text_of(b: &[u8]) -> String {
    if b.len() >= 2 && (b[..2] == [0xFF, 0xFE] || (b.len() > 3 && b[1] == 0 && b[3] == 0)) {
        let start = if b[..2] == [0xFF, 0xFE] { 2 } else { 0 };
        let u: Vec<u16> = b[start..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(b.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(b)).into_owned()
    }
}

/// `key = value` lines of an ini-style file.
fn ini_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        k.trim().eq_ignore_ascii_case(key).then(|| v.trim().to_string())
    })
}

/// Days since 1970-01-01 of a civil date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// The first `YYYY-MM-DD` in a file name (OneDrive log names carry one), as Unix seconds at midnight UTC.
fn date_in_name(name: &str) -> Option<i64> {
    let b = name.as_bytes();
    for i in 0..b.len().saturating_sub(9) {
        let w = &b[i..i + 10];
        if w[4] == b'-' && w[7] == b'-' && w.iter().enumerate().all(|(j, c)| j == 4 || j == 7 || c.is_ascii_digit()) {
            let n = |s: usize, e: usize| std::str::from_utf8(&w[s..e]).ok()?.parse::<i64>().ok();
            let (y, m, d) = (n(0, 4)?, n(5, 7)?, n(8, 10)?);
            if (2010..=2100).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) {
                return Some(days_from_civil(y, m, d) * 86_400);
            }
        }
    }
    None
}

struct Summary {
    files: usize,
    folders: usize,
    deleted: usize,
    bytes: u64,
    newest: Option<i64>,
    oldest: Option<i64>,
}

/// The entries below a folder (lower-case path, no trailing slash), skipping `desktop.ini`.
fn summarise(entries: &[Entry], folder_lc: &str) -> Summary {
    let prefix = format!("{folder_lc}/");
    let mut s = Summary { files: 0, folders: 0, deleted: 0, bytes: 0, newest: None, oldest: None };
    for e in entries.iter().filter(|e| e.path.to_lowercase().starts_with(&prefix)) {
        if e.deleted {
            s.deleted += 1;
            continue;
        }
        if e.is_dir {
            s.folders += 1;
            continue;
        }
        if e.name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        s.files += 1;
        s.bytes += e.size;
        if let Some(m) = e.modified {
            s.newest = Some(s.newest.map_or(m, |x| x.max(m)));
            s.oldest = Some(s.oldest.map_or(m, |x| x.min(m)));
        }
    }
    s
}

fn summary_row(title: &str, s: &Summary, user: &str, source: &str, note: &str) -> Artifact {
    let content = if s.files == 0 && s.folders == 0 {
        "empty (no files or folders)".to_string()
    } else {
        format!("{} file(s) in {} folder(s), {}", s.files, s.folders, size_text(s.bytes))
    };
    row(
        title.to_string(),
        &[
            ("Content", content),
            ("Oldest file change", when(s.oldest)),
            ("Newest file change", when(s.newest)),
            ("Deleted records below it", if s.deleted > 0 { s.deleted.to_string() } else { String::new() }),
            ("Note", note.to_string()),
        ],
        s.newest,
        "newest file change in the folder",
        user,
        source,
    )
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

// ---------------------------------------------------------------- OneDrive

fn onedrive(fs: &dyn FileSystem, entries: &[Entry], notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    let mut users: Vec<String> = entries.iter().filter(|e| !e.deleted).map(|e| user_of(&e.path)).filter(|u| !u.is_empty()).collect();
    users.sort_by_key(|u| u.to_lowercase());
    users.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    for user in &users {
        let ulc = user.to_lowercase();
        let base = format!("users/{ulc}/appdata/local/microsoft/onedrive");
        // Sign-in id: global.ini (and its backup) of each account folder.
        for e in entries.iter().filter(|e| !e.is_dir && !e.deleted && e.name.eq_ignore_ascii_case("global.ini")) {
            let lc = e.path.to_lowercase();
            if !lc.starts_with(&format!("{base}/settings/")) {
                continue;
            }
            let Some(b) = read(fs, e, notes) else { continue };
            let text = text_of(&b);
            let cid = ini_value(&text, "cid").unwrap_or_default();
            let account = e.path.rsplit('/').nth(1).unwrap_or("").to_string();
            out.push(row(
                format!("OneDrive settings ({account})"),
                &[
                    ("cid (sign-in id)", if cid.is_empty() { "empty: no account was ever signed in on this profile".into() } else { cid }),
                    ("Settings file modified", when(e.modified)),
                ],
                e.modified,
                "settings file modified",
                user,
                &e.path,
            ));
        }
        // Sync folders: Users\X\OneDrive and "OneDrive - Organisation".
        let mut folders: Vec<String> = entries
            .iter()
            .filter(|e| e.is_dir && !e.deleted)
            .filter_map(|e| {
                let lc = e.path.to_lowercase();
                let rest = lc.strip_prefix(&format!("users/{ulc}/"))?;
                (!rest.contains('/') && (rest == "onedrive" || rest.starts_with("onedrive - "))).then(|| e.path.clone())
            })
            .collect();
        folders.sort();
        for f in &folders {
            let s = summarise(entries, &f.to_lowercase());
            let note = if s.files == 0 { "nothing was ever synced here, or it was emptied" } else { "files here may be cloud-only placeholders; their size on disk can be small" };
            out.push(summary_row(&format!("OneDrive sync folder ({})", f.rsplit('/').next().unwrap_or("")), &s, user, f, note));
        }
        // Log files: when the client ran.
        let logs: Vec<(&Entry, i64)> = entries
            .iter()
            .filter(|e| !e.is_dir && !e.deleted && e.path.to_lowercase().starts_with(&format!("{base}/logs/")))
            .filter_map(|e| date_in_name(&e.name).map(|d| (e, d)))
            .collect();
        if let (Some(first), Some(last)) = (logs.iter().map(|l| l.1).min(), logs.iter().map(|l| l.1).max()) {
            out.push(row(
                "OneDrive client logs".into(),
                &[
                    ("Log files with a date in the name", logs.len().to_string()),
                    ("First", when(Some(first))),
                    ("Last", when(Some(last))),
                    ("Note", "dates come from the file names (UTC day); the logs are binary ODL or compressed and are not read".into()),
                ],
                Some(last),
                "date in the newest log file name",
                user,
                &logs.first().map(|(e, _)| e.path.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default()).unwrap_or_default(),
            ));
        }
    }
    out
}

// ---------------------------------------------------------------- SQLite helper

/// Open a copy of an SQLite database (with its write-ahead log) in a private temporary folder, run `f`, remove it.
fn with_db<T>(db: &[u8], wal: Option<&[u8]>, source: &str, notes: &mut Vec<String>, f: impl FnOnce(&Connection, &mut Vec<String>) -> Vec<T>) -> Vec<T> {
    let dir: PathBuf = std::env::temp_dir().join(format!("hfs_cloud_{}_{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        notes.push(format!("{source}: no temporary folder ({e})"));
        return Vec::new();
    }
    let file = dir.join("db.sqlite");
    let mut wrote = std::fs::write(&file, db);
    if let (Ok(()), Some(w)) = (&wrote, wal) {
        wrote = std::fs::write(dir.join("db.sqlite-wal"), w);
    }
    let rows = match wrote {
        Ok(()) => match Connection::open_with_flags(&file, OpenFlags::SQLITE_OPEN_READ_WRITE) {
            Ok(c) => f(&c, notes),
            Err(e) => {
                notes.push(format!("{source}: not a readable SQLite database ({e})"));
                Vec::new()
            }
        },
        Err(e) => {
            notes.push(format!("{source}: could not be copied for reading ({e})"));
            Vec::new()
        }
    };
    let _ = std::fs::remove_dir_all(&dir);
    rows
}

fn columns(c: &Connection, table: &str) -> Vec<String> {
    let Ok(mut st) = c.prepare(&format!("PRAGMA table_info(\"{table}\")")) else { return Vec::new() };
    st.query_map([], |r| r.get::<_, String>(1)).map(|m| m.flatten().collect()).unwrap_or_default()
}

fn pick<'a>(cols: &'a [String], names: &[&str]) -> Option<&'a str> {
    names.iter().find_map(|n| cols.iter().find(|c| c.eq_ignore_ascii_case(n)).map(String::as_str))
}

fn sql_text(v: rusqlite::types::Value) -> String {
    use rusqlite::types::Value::*;
    match v {
        Text(s) => s,
        Integer(i) => i.to_string(),
        Real(r) => r.to_string(),
        Blob(b) => String::from_utf8_lossy(&b).into_owned(),
        Null => String::new(),
    }
}

/// A database time that is Unix seconds or milliseconds.
fn unix_any(t: i64) -> Option<i64> {
    match t {
        t if t <= 0 => None,
        t if t > 100_000_000_000 => Some(t / 1000),
        t => Some(t),
    }
}

/// Rows `(title, size, modified, flag)` of a table, with the column names tolerated in different versions.
fn item_rows(c: &Connection, table: &str, title: &[&str], size: &[&str], modified: &[&str], flag: &[&str], folder: &[&str]) -> Vec<(String, String, Option<i64>, String, bool)> {
    let cols = columns(c, table);
    let Some(t) = pick(&cols, title) else { return Vec::new() };
    let sel = |names: &[&str]| pick(&cols, names).map(|n| format!("CAST(\"{n}\" AS TEXT)")).unwrap_or_else(|| "NULL".into());
    let sql = format!("SELECT {}, {}, {}, {}, {} FROM \"{table}\" LIMIT {MAX_ITEMS}", format!("CAST(\"{t}\" AS TEXT)"), sel(size), sel(modified), sel(flag), sel(folder));
    let Ok(mut st) = c.prepare(&sql) else { return Vec::new() };
    let mapped = st.query_map([], |r| {
        let g = |i: usize| r.get::<_, rusqlite::types::Value>(i).map(sql_text).unwrap_or_default();
        Ok((g(0), g(1), g(2).parse::<i64>().ok().and_then(unix_any), g(3), matches!(g(4).as_str(), "1" | "true")))
    });
    mapped.map(|m| m.flatten().collect()).unwrap_or_default()
}

// ---------------------------------------------------------------- Dropbox

/// Rows of a Dropbox `info.json`, with the sync folders it names (as lower-case volume paths).
pub(crate) fn dropbox_info(json: &[u8], user: &str, source: &str, modified: Option<i64>) -> (Vec<Artifact>, Vec<String>) {
    let mut rows = Vec::new();
    let mut folders = Vec::new();
    let Ok(Json::Object(map)) = serde_json::from_slice::<Json>(json) else { return (rows, folders) };
    for (kind, v) in &map {
        let s = |k: &str| v.get(k).map(|x| match x {
            Json::String(t) => t.clone(),
            Json::Null => String::new(),
            other => other.to_string(),
        }).unwrap_or_default();
        let path = s("path");
        if path.is_empty() && v.get("host").is_none() {
            continue;
        }
        let lc = path.replace('\\', "/").to_lowercase();
        folders.push(lc.split_once(":/").map(|(_, r)| r.to_string()).unwrap_or(lc));
        rows.push(row(
            format!("Dropbox {kind} account"),
            &[
                ("Sync folder", path),
                ("Team account", s("is_team")),
                ("Subscription", s("subscription_type")),
                ("Host id", s("host")),
                ("Root namespace", s("root_namespace")),
                ("Note", "layout from public descriptions; not checked against a real installation".into()),
            ],
            modified,
            "info.json modified",
            user,
            source,
        ));
    }
    (rows, folders)
}

fn dropbox(fs: &dyn FileSystem, entries: &[Entry], notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    for e in entries.iter().filter(|e| !e.is_dir && !e.deleted && e.name.eq_ignore_ascii_case("info.json")) {
        let lc = e.path.to_lowercase();
        if !(lc.contains("/appdata/local/dropbox/") || lc.contains("/appdata/roaming/dropbox/")) {
            continue;
        }
        let user = user_of(&e.path);
        let Some(b) = read(fs, e, notes) else { continue };
        let (rows, folders) = dropbox_info(&b, &user, &e.path, e.modified);
        out.extend(rows);
        for f in folders.iter().filter(|f| !f.is_empty()) {
            let s = summarise(entries, f.trim_end_matches('/'));
            out.push(summary_row("Dropbox sync folder", &s, &user, f, "folder named by info.json"));
        }
    }
    // The encrypted file database: said once per user so its presence is not lost.
    for e in entries.iter().filter(|e| !e.is_dir && e.name.eq_ignore_ascii_case("filecache.dbx")) {
        out.push(row(
            "Dropbox file database (filecache.dbx)".into(),
            &[("Size", size_text(e.size)), ("Deleted", if e.deleted { "yes (record only)".into() } else { String::new() }), ("Note", "encrypted with a key protected by the user's Windows login (DPAPI); not read".into())],
            e.modified,
            "file modified",
            &user_of(&e.path),
            &e.path,
        ));
    }
    out
}

// ---------------------------------------------------------------- Google Drive

pub(crate) fn drivefs_items(db: &[u8], wal: Option<&[u8]>, user: &str, account: &str, source: &str, notes: &mut Vec<String>) -> Vec<Artifact> {
    with_db(db, wal, source, notes, |c, notes| {
        let items = item_rows(c, "items", &["local_title", "title", "name"], &["file_size", "size"], &["modified_date", "modified_time", "last_modified"], &["trashed"], &["is_folder", "is_dir"]);
        if items.is_empty() {
            notes.push(format!("{source}: no item list in the expected form"));
        }
        let mut out = Vec::new();
        for (title, size, modified, trashed, folder) in items {
            out.push(row(
                if title.is_empty() { "(no name)".into() } else { title },
                &[
                    ("Account", account.to_string()),
                    ("Type", if folder { "folder".into() } else { "file".into() }),
                    ("Size", size),
                    ("Modified (Drive)", when(modified)),
                    ("In Drive trash", if trashed == "1" { "yes".into() } else { String::new() }),
                    ("Note", "Google Drive for desktop item; layout from public descriptions, not checked against a real installation".into()),
                ],
                modified,
                "item modified date",
                user,
                source,
            ));
        }
        out
    })
}

fn backup_and_sync(db_cfg: Option<&[u8]>, db_snap: Option<&[u8]>, user: &str, cfg_src: &str, snap_src: &str, notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    if let Some(b) = db_cfg {
        out.extend(with_db(b, None, cfg_src, notes, |c, _| {
            let Ok(mut st) = c.prepare("SELECT entry_key, CAST(data_value AS TEXT) FROM data") else { return Vec::new() };
            let pairs: Vec<(String, String)> = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default()))).map(|m| m.flatten().collect()).unwrap_or_default();
            let get = |k: &str| pairs.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone()).unwrap_or_default();
            vec![row(
                "Google Backup and Sync account".into(),
                &[("E-mail", get("user_email")), ("Sync folder", get("local_sync_root_path")), ("Note", "layout from public descriptions; not checked against a real installation".into())],
                None,
                "",
                user,
                cfg_src,
            )]
        }));
    }
    if let Some(b) = db_snap {
        for (table, label) in [("local_entry", "local"), ("cloud_entry", "cloud")] {
            out.extend(with_db(b, None, snap_src, notes, |c, _| {
                item_rows(c, table, &["filename"], &["size"], &["modified"], &["removed"], &["is_folder"])
                    .into_iter()
                    .map(|(name, size, modified, removed, folder)| {
                        row(
                            name,
                            &[
                                ("Seen by", format!("Backup and Sync ({label} side)")),
                                ("Type", if folder { "folder".into() } else { String::new() }),
                                ("Size", size),
                                ("Removed", if removed == "1" { "yes".into() } else { String::new() }),
                                ("Note", "layout from public descriptions; not checked against a real installation".into()),
                            ],
                            modified,
                            "modified time in snapshot.db",
                            user,
                            snap_src,
                        )
                    })
                    .collect()
            }));
        }
    }
    out
}

fn google(fs: &dyn FileSystem, entries: &[Entry], notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    // Drive for desktop: Local\Google\DriveFS\<account id>\metadata_sqlite_db
    for e in entries.iter().filter(|e| !e.is_dir && !e.deleted) {
        let lc = e.path.to_lowercase();
        let Some(i) = lc.find("/appdata/local/google/drivefs/") else { continue };
        let rest = &lc[i + "/appdata/local/google/drivefs/".len()..];
        let Some((acct, file)) = rest.split_once('/') else { continue };
        if !(file == "metadata_sqlite_db" || file == "mirror_metadata_sqlite.db") {
            continue;
        }
        let user = user_of(&e.path);
        let account = e.path[i + "/appdata/local/google/drivefs/".len()..].split('/').next().unwrap_or(acct).to_string();
        let Some(db) = read(fs, e, notes) else { continue };
        let wal = entries.iter().find(|x| !x.is_dir && !x.deleted && x.path.to_lowercase() == format!("{lc}-wal")).and_then(|w| read(fs, w, notes));
        let items = drivefs_items(&db, wal.as_deref(), &user, &account, &e.path, notes);
        out.push(row(
            format!("Google Drive account folder ({account})"),
            &[("Items in the metadata database", items.len().to_string()), ("Database modified", when(e.modified)), ("Note", "the folder name is Google's internal account id".into())],
            e.modified,
            "database modified",
            &user,
            &e.path,
        ));
        out.extend(items);
    }
    // Backup and Sync: Local\Google\Drive\user_default\sync_config.db and snapshot.db
    let find = |lc_suffix: &str, user: &str| entries.iter().find(|x| !x.is_dir && !x.deleted && user_of(&x.path) == user && x.path.to_lowercase().ends_with(lc_suffix));
    let mut users: Vec<String> = entries
        .iter()
        .filter(|e| !e.is_dir && !e.deleted && e.path.to_lowercase().ends_with("/appdata/local/google/drive/user_default/sync_config.db"))
        .map(|e| user_of(&e.path))
        .collect();
    users.dedup();
    for user in users {
        let cfg = find("/appdata/local/google/drive/user_default/sync_config.db", &user);
        let snap = find("/appdata/local/google/drive/user_default/snapshot.db", &user);
        let cfg_b = cfg.and_then(|e| read(fs, e, notes));
        let snap_b = snap.and_then(|e| read(fs, e, notes));
        out.extend(backup_and_sync(cfg_b.as_deref(), snap_b.as_deref(), &user, cfg.map(|e| e.path.as_str()).unwrap_or(""), snap.map(|e| e.path.as_str()).unwrap_or(""), notes));
    }
    out
}

/// All cloud-storage rows of a volume.
pub(crate) fn rows(fs: &dyn FileSystem, entries: &[Entry], notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = onedrive(fs, entries, notes);
    out.extend(dropbox(fs, entries, notes));
    out.extend(google(fs, entries, notes));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ini_and_utf16() {
        let text: Vec<u8> = "a = 1\r\ncid = \r\nb=2".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let t = text_of(&text);
        assert_eq!(ini_value(&t, "cid").as_deref(), Some(""));
        assert_eq!(ini_value(&t, "b").as_deref(), Some("2"));
        assert_eq!(ini_value(&t, "zz"), None);
        let mut with_bom = vec![0xFF, 0xFE];
        with_bom.extend(text);
        assert_eq!(ini_value(&text_of(&with_bom), "a").as_deref(), Some("1"));
    }

    #[test]
    fn dates_in_log_names() {
        assert_eq!(date_in_name("SyncEngine-2019-11-12.2041.3336.1.aodl"), Some(1573516800));
        assert_eq!(date_in_name("Install_2026-10-13_161334_3e8-1b34.loggz"), Some(1791849600));
        assert_eq!(date_in_name("TraceCurrent.0902.0013.etl"), None);
    }

    #[test]
    fn dropbox_info_json() {
        let j = br#"{"personal": {"path": "C:\\Users\\bob\\Dropbox", "host": 12345, "is_team": false, "subscription_type": "Basic"}}"#;
        let (rows, folders) = dropbox_info(j, "bob", "x/info.json", Some(5));
        assert_eq!(rows.len(), 1);
        assert!(rows[0].detail.contains("Sync folder: C:\\Users\\bob\\Dropbox") && rows[0].detail.contains("Subscription: Basic") && rows[0].detail.contains("Host id: 12345"), "{}", rows[0].detail);
        assert_eq!(folders, vec!["users/bob/dropbox".to_string()]);
    }

    #[test]
    fn drivefs_hand_made() {
        let dir = std::env::temp_dir().join(format!("hfs_cloud_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("m.db");
        let c = Connection::open(&f).unwrap();
        c.execute_batch(
            "CREATE TABLE items (stable_id INTEGER, id TEXT, local_title TEXT, file_size INTEGER, modified_date INTEGER, trashed INTEGER, is_folder INTEGER);
             INSERT INTO items VALUES (1, 'a', 'plan.docx', 2048, 1572494047000, 0, 0);
             INSERT INTO items VALUES (2, 'b', 'old', 0, 1572494048, 1, 1);",
        )
        .unwrap();
        drop(c);
        let db = std::fs::read(&f).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let mut notes = Vec::new();
        let rows = drivefs_items(&db, None, "bob", "acct", "x/metadata_sqlite_db", &mut notes);
        assert_eq!(rows.len(), 2, "{notes:?}");
        assert_eq!(rows[0].time, Some(1572494047));
        assert!(rows[1].detail.contains("In Drive trash: yes") && rows[1].detail.contains("Type: folder"), "{}", rows[1].detail);
    }

    #[test]
    fn garbage_database_is_a_note() {
        let mut notes = Vec::new();
        assert!(drivefs_items(b"nope", None, "", "", "p", &mut notes).is_empty());
        assert!(!notes.is_empty());
    }
}
