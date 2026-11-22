//! Windows Timeline (`ActivitiesCache.db`) of a volume as Artifacts rows: the activities Windows 10/11 recorded for a
//! user (applications opened, files and pages they opened, time in focus, copy and paste, synced settings).
//!
//! The database is SQLite in WAL mode, so it is copied (with its `-wal`) into a private temporary folder and opened
//! there; the evidence is never touched and the log is replayed on the copy. All times in the database are Unix
//! seconds (UTC). A row's time is the activity's `StartTime` (its `LastModifiedTime` when there is none).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use hfs_analyze::regviews::{unix_text, Artifact};
use hfs_fs::{Entry, FileSystem};
use rusqlite::types::Value;
use rusqlite::{Connection, OpenFlags};
use serde_json::Value as Json;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn user_of(path: &str) -> String {
    let mut parts = path.split('/');
    match parts.next() {
        Some(p) if p.eq_ignore_ascii_case("users") || p.eq_ignore_ascii_case("documents and settings") => parts.next().unwrap_or("").to_string(),
        _ => String::new(),
    }
}

fn bytes_of(v: &Value) -> Vec<u8> {
    match v {
        Value::Text(s) => s.as_bytes().to_vec(),
        Value::Blob(b) => b.clone(),
        _ => Vec::new(),
    }
}

fn text_of(v: &Value) -> String {
    match v {
        Value::Text(s) => s.clone(),
        Value::Integer(i) => i.to_string(),
        Value::Blob(b) => String::from_utf8_lossy(b).into_owned(),
        _ => String::new(),
    }
}

fn int_of(v: &Value) -> i64 {
    match v {
        Value::Integer(i) => *i,
        Value::Real(r) => *r as i64,
        Value::Text(s) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Standard base64 (padding optional); `None` on any other character.
fn base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace()) {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn type_text(t: i64) -> String {
    match t {
        5 => "Opened (application, file or page)".into(),
        6 => "In use (user engaged)".into(),
        10 | 16 => "Clipboard (copy or paste)".into(),
        11 => "Synced setting".into(),
        n => format!("Activity type {n}"),
    }
}

fn status_text(s: i64) -> String {
    match s {
        1 => "Active".into(),
        2 => "Updated".into(),
        3 => "Deleted".into(),
        4 => "Ignored".into(),
        n => format!("Status {n}"),
    }
}

/// Windows' KNOWNFOLDERID values that appear in front of program paths.
const PROGRAM_FOLDERS: &[(&str, &str)] = &[
    ("1AC14E77-02E7-4E5D-B744-2EB1AE5198B7", "System32"),
    ("D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27", "SysWOW64"),
    ("F38BF404-1D43-42F2-9305-67DE0B28FC23", "Windows"),
    ("905E63B6-C1BF-494E-B29C-65B732D3D21A", "Program Files"),
    ("7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E", "Program Files (x86)"),
    ("6D809377-6AF0-444B-8957-A3773F02200E", "Program Files (64-bit)"),
];

/// A known-folder GUID in front of a program path becomes the folder's name (`{GUID}\notepad.exe` is in System32).
fn app_path(s: &str) -> String {
    if let Some(rest) = s.strip_prefix('{') {
        if let Some((guid, tail)) = rest.split_once("}\\") {
            if let Some((_, n)) = PROGRAM_FOLDERS.iter().find(|(g, _)| g.eq_ignore_ascii_case(guid)) {
                return format!("{n}\\{tail}");
            }
        }
    }
    s.to_string()
}

/// The application an activity belongs to: the first `AppId` entry that is not a package or alternate id, with
/// its platform.
fn application(app_id: &str) -> Option<(String, String)> {
    let Json::Array(list) = serde_json::from_str::<Json>(app_id).ok()? else { return None };
    list.iter().find_map(|e| {
        let platform = e.get("platform")?.as_str()?;
        let app = e.get("application")?.as_str()?;
        if app.is_empty() || platform == "packageId" || platform == "alternateId" {
            None
        } else {
            Some((app_path(app), platform.to_string()))
        }
    })
}

/// Text copied to the clipboard, when the user's clipboard history was synced: base64 of a JSON list of
/// `{content (base64), formatName}`. Only text formats are shown.
fn clipboard_text(payload: &[u8]) -> Option<String> {
    let json: Json = serde_json::from_slice(&base64(std::str::from_utf8(payload).ok()?)?).ok()?;
    let items = json.as_array()?;
    items.iter().find_map(|i| {
        let format = i.get("formatName")?.as_str()?;
        if !format.eq_ignore_ascii_case("text") && !format.eq_ignore_ascii_case("unicodetext") && !format.eq_ignore_ascii_case("html format") {
            return None;
        }
        let raw = base64(i.get("content")?.as_str()?)?;
        let s = String::from_utf8_lossy(&raw).trim_end_matches('\0').to_string();
        Some(s.chars().take(300).collect())
    })
}

fn duration_text(secs: i64) -> String {
    let (h, m, s) = (secs / 3600, secs % 3600 / 60, secs % 60);
    match (h, m) {
        (0, 0) => format!("{s} s"),
        (0, _) => format!("{m} min {s} s"),
        _ => format!("{h} h {m} min {s} s"),
    }
}

/// Rows of one `ActivitiesCache.db` (and its `-wal`, when it has data). `source` is the database's path in the volume.
pub(crate) fn parse_db(db: &[u8], wal: Option<&[u8]>, user: &str, source: &str, deleted: bool, notes: &mut Vec<String>) -> Vec<Artifact> {
    let dir: PathBuf = std::env::temp_dir().join(format!("hfs_activities_{}_{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        notes.push(format!("{source}: no temporary folder ({e})"));
        return Vec::new();
    }
    let file = dir.join("ActivitiesCache.db");
    let mut wrote = std::fs::write(&file, db);
    if let (Ok(()), Some(w)) = (&wrote, wal) {
        wrote = std::fs::write(dir.join("ActivitiesCache.db-wal"), w);
    }
    let rows = match wrote {
        Ok(()) => read_db(&file, user, source, deleted, wal.is_some_and(|w| !w.is_empty()), notes),
        Err(e) => {
            notes.push(format!("{source}: could not be copied for reading ({e})"));
            Vec::new()
        }
    };
    let _ = std::fs::remove_dir_all(&dir);
    rows
}

fn read_db(file: &std::path::Path, user: &str, source: &str, deleted: bool, has_wal: bool, notes: &mut Vec<String>) -> Vec<Artifact> {
    let conn = match Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_WRITE) {
        Ok(c) => c,
        Err(e) => {
            notes.push(format!("{source}: not a readable SQLite database ({e})"));
            return Vec::new();
        }
    };
    let mut stmt = match conn.prepare(
        r#"SELECT Id, AppId, AppActivityId, ActivityType, ActivityStatus, "Group", Tag, LastModifiedTime, ExpirationTime,
                  Payload, Priority, IsLocalOnly, PlatformDeviceId, StartTime, EndTime, ETag, ClipboardPayload
           FROM Activity ORDER BY StartTime, ETag"#,
    ) {
        Ok(s) => s,
        Err(e) => {
            notes.push(format!("{source}: no Activity table in the expected form ({e})"));
            return Vec::new();
        }
    };
    let mapped = stmt.query_map([], |r| (0..17).map(|i| r.get::<_, Value>(i)).collect::<Result<Vec<Value>, _>>());
    let all: Vec<Vec<Value>> = match mapped {
        Ok(m) => m.filter_map(|r| r.ok()).collect(),
        Err(e) => {
            notes.push(format!("{source}: Activity could not be read ({e})"));
            return Vec::new();
        }
    };
    if has_wal {
        notes.push(format!("{source}: the write-ahead log held data and was replayed on a copy"));
    }
    let mut out = Vec::new();
    for v in &all {
        let id = bytes_of(&v[0]);
        let app_id = text_of(&v[1]);
        let activity_id = text_of(&v[2]);
        let kind = int_of(&v[3]);
        let status = int_of(&v[4]);
        let group = text_of(&v[5]);
        let tag = text_of(&v[6]);
        let modified = int_of(&v[7]);
        let expires = int_of(&v[8]);
        let payload = bytes_of(&v[9]);
        let priority = int_of(&v[10]);
        let local_only = int_of(&v[11]);
        let device = text_of(&v[12]);
        let start = int_of(&v[13]);
        let end = int_of(&v[14]);
        let etag = int_of(&v[15]);
        let clipboard = bytes_of(&v[16]);

        let app = application(&app_id);
        let json: Option<Json> = serde_json::from_slice(&payload).ok();
        let field = |k: &str| json.as_ref().and_then(|j| j.get(k)).and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(str::to_string);

        let app_name = field("appDisplayName").or_else(|| app.as_ref().map(|a| a.0.clone())).unwrap_or_default();
        let mut parts = vec![format!("Type: {}", type_text(kind))];
        if let Some((a, platform)) = &app {
            parts.push(format!("Application: {a} ({platform})"));
        }
        if let Some(n) = field("appDisplayName") {
            parts.push(format!("Program name: {n}"));
        }
        if let Some(d) = field("description") {
            parts.push(format!("Description: {d}"));
        }
        if let Some(u) = field("contentUri") {
            parts.push(format!("Content: {u}"));
        }
        if let Some(u) = field("activationUri").filter(|u| u != "ms-shellactivity:") {
            parts.push(format!("Opens with: {u}"));
        }
        let active = json.as_ref().and_then(|j| j.get("activeDurationSeconds")).and_then(|x| x.as_i64());
        if kind == 6 {
            if let Some(a) = active {
                parts.push(format!("Active for {}", duration_text(a)));
            }
            if end > 0 && start > 0 && end >= start {
                parts.push(format!("Span: {} to {} ({})", unix_text(start), unix_text(end), duration_text(end - start)));
            }
        } else if end > 0 && end != start {
            parts.push(format!("Ended: {}", unix_text(end)));
        }
        if let Some(z) = field("userTimezone") {
            parts.push(format!("Device time zone: {z}"));
        }
        if let Some(id) = field("clipboardDataId") {
            parts.push(format!("Clipboard data id: {id}"));
        }
        if let Some(t) = clipboard_text(&clipboard) {
            parts.push(format!("Clipboard text: {t}"));
        }
        if !group.is_empty() {
            parts.push(format!("Group: {group}"));
        }
        if !activity_id.is_empty() {
            parts.push(format!("Activity id: {activity_id}"));
        }
        parts.push(format!("Status: {}", status_text(status)));
        if modified > 0 {
            parts.push(format!("Last modified: {}", unix_text(modified)));
        }
        if expires > 0 {
            parts.push(format!("Expires: {}", unix_text(expires)));
        }
        if !device.is_empty() {
            parts.push(format!("Device: {device}"));
        }
        if local_only != 0 {
            parts.push("Local only (not synced)".into());
        }
        parts.push(format!("Priority {priority}, ETag {etag}"));
        if deleted {
            parts.push("Database was deleted (recovered from its record)".into());
        }

        let name = match kind {
            5 => field("displayText").unwrap_or_else(|| app_name.clone()),
            6 => format!("{app_name} in use"),
            10 | 16 => format!("{}{}{}", if group.is_empty() { "Clipboard" } else { &group }, if app_name.is_empty() { "" } else { " in " }, app_name),
            11 => if tag.is_empty() { activity_id.clone() } else { tag.clone() },
            _ => app_name.clone(),
        };
        let (time, note) = if start > 0 { (start, "activity start") } else { (modified, "last modified (no start time)") };
        out.push(Artifact {
            category: "Windows Timeline".into(),
            name: if name.is_empty() { format!("(activity {})", hex(&id)) } else { name },
            detail: parts.join("; "),
            time: (time > 0).then_some(time),
            floating: false,
            time_note: note.into(),
            user: user.to_string(),
            source: format!("{source}#{}", hex(&id)),
        });
    }
    out
}

pub(crate) fn rows(fs: &dyn FileSystem, entries: &[Entry], notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    for e in entries.iter().filter(|e| !e.is_dir) {
        let lc = e.path.to_lowercase();
        if !lc.contains("/appdata/local/connecteddevicesplatform/") || !lc.ends_with("/activitiescache.db") {
            continue;
        }
        let mut db = Vec::new();
        if let Err(err) = fs.copy_to(e.record, &mut db) {
            notes.push(format!("{}: could not be read ({err})", e.path));
            continue;
        }
        let wal_path = format!("{lc}-wal");
        let mut wal = None;
        if let Some(w) = entries.iter().find(|x| !x.is_dir && x.deleted == e.deleted && x.path.to_lowercase() == wal_path) {
            let mut data = Vec::new();
            match fs.copy_to(w.record, &mut data) {
                Ok(_) => wal = Some(data),
                Err(err) => notes.push(format!("{}: could not be read ({err})", w.path)),
            }
        }
        out.extend(parse_db(&db, wal.as_deref(), &user_of(&e.path), &e.path, e.deleted, notes));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make(dir: &std::path::Path) -> Vec<u8> {
        let f = dir.join("made.db");
        let c = Connection::open(&f).unwrap();
        c.execute_batch(
            r#"CREATE TABLE Activity (Id BLOB, AppId TEXT, AppActivityId TEXT, ActivityType INTEGER, ActivityStatus INTEGER,
                   "Group" TEXT, Tag TEXT, LastModifiedTime INTEGER, ExpirationTime INTEGER, Payload BLOB, Priority INTEGER,
                   IsLocalOnly INTEGER, PlatformDeviceId TEXT, StartTime INTEGER, EndTime INTEGER, ETag INTEGER, ClipboardPayload BLOB);
               INSERT INTO Activity VALUES (x'0102', '[{"application":"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\notepad.exe","platform":"windows_win32"},{"application":"x","platform":"packageId"}]',
                   'A\Z:\f.txt', 5, 1, NULL, NULL, 1572494047, 1575086047,
                   '{"displayText":"f.txt","activationUri":"ms-shellactivity:","appDisplayName":"Notepad","description":"Z:\\f.txt","contentUri":"file:///Z:/f.txt"}', 1, 0, 'dev', 1572494047, 0, 104, NULL);
               INSERT INTO Activity VALUES (x'0304', '[{"application":"Chrome","platform":"x_exe_path"}]', 'A', 6, 1, NULL, NULL, 1572493020, 1575085879,
                   '{"type":"UserEngaged","activeDurationSeconds":1371,"userTimezone":"America/Los_Angeles"}', 3, 0, 'dev', 1572492138, 1572493879, 82, NULL);
               INSERT INTO Activity VALUES (x'0506', '[{"application":"Chrome","platform":"windows_win32"}]', 'A', 16, 1, 'Paste', NULL, 5, 6,
                   '{"clipboardDataId":"{X}"}', 3, 0, 'dev', 0, 0, 117, 'W3siY29udGVudCI6IllXSmoiLCJmb3JtYXROYW1lIjoiVGV4dCJ9XQ==');"#,
        )
        .unwrap();
        drop(c);
        std::fs::read(f).unwrap()
    }

    #[test]
    fn base64_decodes() {
        assert_eq!(base64("YWJj").unwrap(), b"abc");
        assert_eq!(base64("YWJjZA==").unwrap(), b"abcd");
        assert!(base64("a!b").is_none());
    }

    #[test]
    fn hand_made_database_becomes_rows() {
        let dir = std::env::temp_dir().join(format!("hfs_act_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = make(&dir);
        let mut notes = Vec::new();
        let rows = parse_db(&db, None, "bob", "Users/bob/x/ActivitiesCache.db", false, &mut notes);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(rows.len(), 3, "{notes:?}");
        let open = rows.iter().find(|r| r.name == "f.txt").unwrap();
        assert_eq!(open.time, Some(1572494047));
        assert!(open.detail.contains("Content: file:///Z:/f.txt") && open.detail.contains("Notepad"), "{}", open.detail);
        let used = rows.iter().find(|r| r.name == "Chrome in use").unwrap();
        assert!(used.detail.contains("Active for 22 min 51 s") && used.detail.contains("America/Los_Angeles"), "{}", used.detail);
        let paste = rows.iter().find(|r| r.name.starts_with("Paste")).unwrap();
        assert_eq!(paste.time, Some(5), "no start time falls back to the modified time");
        assert!(paste.detail.contains("Clipboard text: abc"), "{}", paste.detail);
        assert_eq!(open.user, "bob");
    }

    #[test]
    fn garbage_is_a_note_not_a_panic() {
        let mut notes = Vec::new();
        assert!(parse_db(b"not a database at all", None, "", "p", false, &mut notes).is_empty());
        assert!(!notes.is_empty());
    }
}

#[cfg(test)]
mod real {
    use super::*;

    fn corpus(dir: &str) -> Option<(Vec<u8>, usize)> {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../_work/activities_corpus").join(dir);
        let f = std::fs::read_dir(&base).ok()?.flatten().find(|d| d.path().is_dir())?.path().join("ActivitiesCache.db");
        let db = std::fs::read(f).ok()?;
        Some((db, 0))
    }

    /// Real caches of the laptop (120 activities) and the clean install (57): one row per activity, no notes, and
    /// the facts found by hand in the data.
    #[test]
    fn real_caches_become_rows() {
        for (dir, count) in [("laptop", 120usize), ("clean", 57)] {
            let Some((db, _)) = corpus(dir) else { return };
            let mut notes = Vec::new();
            let rows = parse_db(&db, None, "u", "x/ActivitiesCache.db", false, &mut notes);
            assert_eq!(rows.len(), count, "{dir}: {notes:?}");
            assert!(notes.is_empty(), "{notes:?}");
            assert!(rows.iter().all(|r| r.time.is_some()));
            if dir == "laptop" {
                let f = rows.iter().find(|r| r.name == "ImportantFile.txt.txt").expect("notepad row");
                assert!(f.detail.contains("Content: file:///Z:/"), "{}", f.detail);
                assert!(f.detail.contains("System32\\notepad.exe") || f.detail.contains("SysWOW64\\notepad.exe"), "{}", f.detail);
                assert_eq!(f.time, Some(1572494047));
            }
        }
    }
}
