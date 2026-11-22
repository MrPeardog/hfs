//! Web browser history of a volume as Artifacts rows: Chromium-family browsers (Chrome, Edge, Brave, Opera,
//! Vivaldi: the `History` file of each profile) and Firefox (`places.sqlite`).
//!
//! Categories: "Web history" (one row per visit), "Web download" and "Web search" (terms typed into a search
//! engine, Chromium only). The databases are copied (with any `-wal`) into a private temporary folder and opened
//! there, so the evidence is never touched and a Firefox write-ahead log is replayed on the copy.
//!
//! Times: Chromium stores microseconds since 1601 (WebKit time); Firefox microseconds since 1970. Both are UTC.
//! A closed browser has merged its journal; a database copied while the browser was running may lack the newest
//! visits, which is a property of the evidence, not of this reader. Rows of deleted history entries are not
//! recovered (only what the database still holds is read). Private-browsing sessions are not stored by browsers.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use hfs_analyze::regviews::Artifact;
use hfs_fs::{Entry, FileSystem};
use rusqlite::types::Value;
use rusqlite::{Connection, OpenFlags};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Rows kept per history file (the rest are counted in a note).
const MAX_VISITS: usize = 300_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Chromium,
    Firefox,
    /// Another database in a Firefox profile (form history, cookies, logins).
    FirefoxSide(&'static str),
}

const FIREFOX_SIDE: [&str; 3] = ["formhistory.sqlite", "cookies.sqlite", "logins.db"];

pub(crate) fn user_of(path: &str) -> String {
    let mut parts = path.split('/');
    match parts.next() {
        Some(p) if p.eq_ignore_ascii_case("users") || p.eq_ignore_ascii_case("documents and settings") => parts.next().unwrap_or("").to_string(),
        _ => String::new(),
    }
}

/// Which browser history file is this path? `(kind, browser name, profile)`.
fn identify(path: &str) -> Option<(Kind, String, String)> {
    let lc = path.to_lowercase();
    let parts: Vec<&str> = path.split('/').collect();
    let parent = |n: usize| parts.len().checked_sub(n + 1).and_then(|i| parts.get(i)).copied().unwrap_or("");
    if lc.contains("/firefox/profiles/") || lc.contains("/mozilla/") {
        if lc.ends_with("/places.sqlite") {
            return Some((Kind::Firefox, "Firefox".into(), parent(1).to_string()));
        }
        for side in FIREFOX_SIDE {
            if lc.ends_with(&format!("/{side}")) {
                return Some((Kind::FirefoxSide(side), "Firefox".into(), parent(1).to_string()));
            }
        }
    }
    if lc.ends_with("/history") {
        let name = if lc.contains("/google/chrome") {
            "Chrome"
        } else if lc.contains("/microsoft/edge") {
            "Edge"
        } else if lc.contains("/bravesoftware/") {
            "Brave"
        } else if lc.contains("/opera software/") {
            "Opera"
        } else if lc.contains("/vivaldi/") {
            "Vivaldi"
        } else if lc.contains("/chromium/") {
            "Chromium"
        } else if lc.contains("/user data/") {
            "Chromium-based browser"
        } else {
            return None;
        };
        // Opera keeps History directly in its profile folder; the others one level down in `Default` or `Profile N`.
        return Some((Kind::Chromium, name.into(), parent(1).to_string()));
    }
    None
}

fn webkit_time(t: i64) -> Option<i64> {
    if t <= 0 {
        return None;
    }
    let s = t / 1_000_000 - 11_644_473_600;
    (631_152_000..=4_102_444_800).contains(&s).then_some(s)
}

fn unix_micro(t: i64) -> Option<i64> {
    if t <= 0 {
        return None;
    }
    let s = t / 1_000_000;
    (631_152_000..=4_102_444_800).contains(&s).then_some(s)
}

fn text(v: &Value) -> String {
    match v {
        Value::Text(s) => s.clone(),
        Value::Integer(i) => i.to_string(),
        Value::Real(r) => r.to_string(),
        Value::Blob(b) => String::from_utf8_lossy(b).into_owned(),
        Value::Null => String::new(),
    }
}

fn int(v: &Value) -> i64 {
    match v {
        Value::Integer(i) => *i,
        Value::Real(r) => *r as i64,
        Value::Text(s) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

fn query(conn: &Connection, sql: &str) -> Result<Vec<Vec<Value>>, String> {
    let mut st = conn.prepare(sql).map_err(|e| e.to_string())?;
    let n = st.column_count();
    let m = st.query_map([], |r| (0..n).map(|i| r.get::<_, Value>(i)).collect::<Result<Vec<Value>, _>>()).map_err(|e| e.to_string())?;
    Ok(m.filter_map(|r| r.ok()).collect())
}

fn transition_text(t: i64) -> &'static str {
    match t & 0xFF {
        0 => "link",
        1 => "typed in the address bar",
        2 => "bookmark or suggestion",
        3 => "link inside a frame",
        4 => "link inside a frame (manual)",
        5 => "address bar, generated",
        6 => "start page",
        7 => "form submission",
        8 => "reload",
        9 => "keyword search",
        10 => "keyword, generated",
        _ => "other",
    }
}

fn firefox_visit_text(t: i64) -> &'static str {
    match t {
        1 => "link",
        2 => "typed in the address bar",
        3 => "bookmark",
        4 => "embedded content",
        5 => "permanent redirect",
        6 => "temporary redirect",
        7 => "download",
        8 => "link inside a frame",
        9 => "reload",
        _ => "other",
    }
}

fn download_state(n: i64) -> &'static str {
    match n {
        0 => "in progress",
        1 => "complete",
        2 => "cancelled",
        3 => "interrupted",
        4 => "dangerous",
        _ => "",
    }
}

fn danger_text(n: i64) -> &'static str {
    match n {
        0 => "",
        1 => "dangerous file",
        2 => "dangerous URL",
        3 => "dangerous content",
        4 => "uncommon content",
        5 => "dangerous host",
        6 => "potentially unwanted",
        7 => "allowlisted by policy",
        8 => "pending scan",
        9 => "blocked: password protected",
        10 => "blocked: too large",
        11 => "sensitive content warning",
        12 => "sensitive content blocked",
        13 => "deep scanned (safe)",
        14 => "deep scanned (opened dangerous)",
        15 => "prompt for scanning",
        16 => "blocked: unsupported type",
        17 => "dangerous account compromise",
        _ => "flagged",
    }
}

fn row(category: &str, name: String, detail: Vec<String>, time: Option<i64>, note: &str, user: &str, source: String) -> Artifact {
    Artifact { category: category.into(), name, detail: detail.join("; "), time, floating: false, time_note: note.into(), user: user.into(), source }
}

struct Ctx<'a> {
    browser: &'a str,
    profile: &'a str,
    user: &'a str,
    source: &'a str,
    deleted: bool,
}

fn base(c: &Ctx) -> Vec<String> {
    let mut d = vec![format!("Browser: {}", c.browser)];
    if !c.profile.is_empty() {
        d.push(format!("Profile: {}", c.profile));
    }
    d
}

fn read_chromium(conn: &Connection, c: &Ctx, notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    // Visits (one row each) joined to the page they were of.
    match query(conn, "SELECT v.id, v.visit_time, v.transition, v.visit_duration, v.from_visit, u.url, u.title, u.visit_count, u.typed_count FROM visits v JOIN urls u ON u.id = v.url ORDER BY v.visit_time") {
        Ok(rows) => {
            if rows.len() > MAX_VISITS {
                notes.push(format!("{}: {} visits; the newest {MAX_VISITS} are kept", c.source, rows.len()));
            }
            let skip = rows.len().saturating_sub(MAX_VISITS);
            for r in rows.into_iter().skip(skip) {
                let mut d = base(c);
                let title = text(&r[6]);
                if !title.is_empty() {
                    d.push(format!("Title: {title}"));
                }
                d.push(format!("Page visited {} time(s), typed {}", int(&r[7]), int(&r[8])));
                d.push(format!("Reached by: {}", transition_text(int(&r[2]))));
                let dur = int(&r[3]);
                if dur > 0 {
                    d.push(format!("Time on page: {} s", dur / 1_000_000));
                }
                if c.deleted {
                    d.push("History file was deleted (recovered from its record)".into());
                }
                out.push(row("Web history", text(&r[5]), d, webkit_time(int(&r[1])), "page visited", c.user, format!("{}#visit{}", c.source, int(&r[0]))));
            }
        }
        Err(e) => notes.push(format!("{}: visits could not be read ({e})", c.source)),
    }
    // Downloads: the full form first, a smaller one for older browsers.
    let full = "SELECT id, target_path, start_time, end_time, total_bytes, state, danger_type, referrer, tab_url, current_path, opened FROM downloads ORDER BY start_time";
    let small = "SELECT id, target_path, start_time, end_time, total_bytes, state, danger_type, referrer, '', '', 0 FROM downloads ORDER BY start_time";
    let downloads = query(conn, full).or_else(|_| query(conn, small));
    match downloads {
        Ok(rows) => {
            for r in rows {
                let id = int(&r[0]);
                let url = query(conn, &format!("SELECT url FROM downloads_url_chains WHERE id = {id} ORDER BY chain_index DESC LIMIT 1")).ok().and_then(|v| v.into_iter().next()).map(|v| text(&v[0])).unwrap_or_default();
                let mut d = base(c);
                if !url.is_empty() {
                    d.push(format!("From: {url}"));
                }
                let state = download_state(int(&r[5]));
                if !state.is_empty() {
                    d.push(format!("State: {state}"));
                }
                let danger = danger_text(int(&r[6]));
                if !danger.is_empty() {
                    d.push(format!("Browser warning: {danger}"));
                }
                d.push(format!("Size: {} bytes", int(&r[4])));
                if let Some(e) = webkit_time(int(&r[3])) {
                    d.push(format!("Finished: {}", hfs_analyze::regviews::unix_text(e)));
                }
                for (label, i) in [("Referrer", 7usize), ("Opened from page", 8)] {
                    let v = text(&r[i]);
                    if !v.is_empty() {
                        d.push(format!("{label}: {v}"));
                    }
                }
                if int(&r[10]) != 0 {
                    d.push("Opened after download".into());
                }
                let cur = text(&r[9]);
                let tgt = text(&r[1]);
                if !cur.is_empty() && cur != tgt {
                    d.push(format!("Saved first as: {cur}"));
                }
                out.push(row("Web download", tgt, d, webkit_time(int(&r[2])), "download started", c.user, format!("{}#download{id}", c.source)));
            }
        }
        Err(e) => notes.push(format!("{}: downloads could not be read ({e})", c.source)),
    }
    // Terms typed into search engines.
    if let Ok(rows) = query(conn, "SELECT k.term, u.url, u.last_visit_time FROM keyword_search_terms k JOIN urls u ON u.id = k.url_id ORDER BY u.last_visit_time") {
        for (i, r) in rows.iter().enumerate() {
            let mut d = base(c);
            d.push(format!("Search page: {}", text(&r[1])));
            out.push(row("Web search", text(&r[0]), d, webkit_time(int(&r[2])), "search page last visited", c.user, format!("{}#search{i}", c.source)));
        }
    }
    out
}

fn read_firefox(conn: &Connection, c: &Ctx, notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    match query(conn, "SELECT h.id, h.visit_date, h.visit_type, p.url, p.title, p.visit_count FROM moz_historyvisits h JOIN moz_places p ON p.id = h.place_id ORDER BY h.visit_date") {
        Ok(rows) => {
            if rows.len() > MAX_VISITS {
                notes.push(format!("{}: {} visits; the newest {MAX_VISITS} are kept", c.source, rows.len()));
            }
            let skip = rows.len().saturating_sub(MAX_VISITS);
            for r in rows.into_iter().skip(skip) {
                let mut d = base(c);
                let title = text(&r[4]);
                if !title.is_empty() {
                    d.push(format!("Title: {title}"));
                }
                d.push(format!("Page visited {} time(s)", int(&r[5])));
                d.push(format!("Reached by: {}", firefox_visit_text(int(&r[2]))));
                if c.deleted {
                    d.push("History file was deleted (recovered from its record)".into());
                }
                out.push(row("Web history", text(&r[3]), d, unix_micro(int(&r[1])), "page visited", c.user, format!("{}#visit{}", c.source, int(&r[0]))));
            }
        }
        Err(e) => notes.push(format!("{}: visits could not be read ({e})", c.source)),
    }
    // Bookmarks, with the folder path they sit in. Firefox's own built-in bookmarks (added when the profile is
    // made, all with the profile's creation time) are marked so they are not mistaken for the user's.
    let bm = "SELECT b.id, b.title, p.url, b.dateAdded, b.lastModified, b.parent FROM moz_bookmarks b JOIN moz_places p ON p.id = b.fk WHERE b.type = 1 ORDER BY b.dateAdded";
    if let Ok(rows) = query(conn, bm) {
        let folders: std::collections::HashMap<i64, (String, i64)> = query(conn, "SELECT id, title, parent FROM moz_bookmarks WHERE type = 2")
            .unwrap_or_default()
            .into_iter()
            .map(|r| (int(&r[0]), (text(&r[1]), int(&r[2]))))
            .collect();
        let path_of = |mut id: i64| {
            let mut parts = Vec::new();
            while let Some((t, p)) = folders.get(&id) {
                if !t.is_empty() {
                    parts.push(t.clone());
                }
                if *p == id || parts.len() > 20 {
                    break;
                }
                id = *p;
            }
            parts.reverse();
            parts.join(" / ")
        };
        // The profile's creation time is the earliest folder date.
        let first = query(conn, "SELECT MIN(dateAdded) FROM moz_bookmarks WHERE type = 2").ok().and_then(|v| v.first().map(|r| int(&r[0]))).unwrap_or(0);
        for r in rows {
            let mut d = base(c);
            let title = text(&r[1]);
            if !title.is_empty() {
                d.push(format!("Title: {title}"));
            }
            let f = path_of(int(&r[5]));
            if !f.is_empty() {
                d.push(format!("Folder: {f}"));
            }
            if let Some(m) = unix_micro(int(&r[4])) {
                d.push(format!("Last changed: {}", hfs_analyze::regviews::unix_text(m)));
            }
            if first > 0 && (int(&r[3]) - first).abs() < 5_000_000 && f.starts_with("Mozilla Firefox") {
                d.push("Added by Firefox when the profile was made".into());
            }
            out.push(row("Web bookmark", text(&r[2]), d, unix_micro(int(&r[3])), "bookmark added", c.user, format!("{}#bookmark{}", c.source, int(&r[0]))));
        }
    }
    // Downloads are annotations on the place: the target file, and a JSON blob with state and size.
    let sql = "SELECT p.id, p.url, a.content, a.dateAdded, (SELECT m.content FROM moz_annos m JOIN moz_anno_attributes ma ON ma.id = m.anno_attribute_id WHERE m.place_id = p.id AND ma.name = 'downloads/metaData' LIMIT 1) FROM moz_annos a JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id JOIN moz_places p ON p.id = a.place_id WHERE n.name = 'downloads/destinationFileURI' ORDER BY a.dateAdded";
    if let Ok(rows) = query(conn, sql) {
        for r in rows {
            let mut d = base(c);
            d.push(format!("From: {}", text(&r[1])));
            let meta = text(&r[4]);
            if !meta.is_empty() {
                d.push(format!("Details: {meta}"));
            }
            let target = text(&r[2]);
            let target = target.strip_prefix("file:///").map(|t| t.replace('/', "\\")).unwrap_or(target);
            out.push(row("Web download", target, d, unix_micro(int(&r[3])), "download recorded", c.user, format!("{}#download{}", c.source, int(&r[0]))));
        }
    }
    out
}

/// Firefox's other databases in a profile: search-bar and form history, cookies, saved-login records. Cookie
/// values and passwords are not read: the rows say that a cookie or login exists, for which site, and when.
fn read_firefox_side(file: &str, conn: &Connection, c: &Ctx, notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    match file {
        "formhistory.sqlite" => match query(conn, "SELECT id, fieldname, value, timesUsed, firstUsed, lastUsed FROM moz_formhistory ORDER BY lastUsed") {
            Ok(rows) => {
                for r in rows {
                    let field = text(&r[1]);
                    let mut d = base(c);
                    d.push(format!("Field: {field}"));
                    d.push(format!("Used {} time(s)", int(&r[3])));
                    if let Some(f) = unix_micro(int(&r[4])) {
                        d.push(format!("First used: {}", hfs_analyze::regviews::unix_text(f)));
                    }
                    // The search bar's remembered terms are searches; anything else is a form field.
                    let (cat, note) = if field == "searchbar-history" { ("Web search", "search last used") } else { ("Web form entry", "entry last used") };
                    out.push(row(cat, text(&r[2]), d, unix_micro(int(&r[5])), note, c.user, format!("{}#form{}", c.source, int(&r[0]))));
                }
            }
            Err(e) => notes.push(format!("{}: form history could not be read ({e})", c.source)),
        },
        "cookies.sqlite" => match query(conn, "SELECT id, host, name, path, creationTime, lastAccessed, expiry, isSecure, isHttpOnly, originAttributes FROM moz_cookies ORDER BY creationTime") {
            Ok(rows) => {
                for r in rows {
                    let mut d = base(c);
                    d.push(format!("Site: {}", text(&r[1]).trim_start_matches('.')));
                    d.push(format!("Path: {}", text(&r[3])));
                    if let Some(a) = unix_micro(int(&r[5])) {
                        d.push(format!("Last sent: {}", hfs_analyze::regviews::unix_text(a)));
                    }
                    let exp = int(&r[6]);
                    if exp > 0 {
                        // Expiry is in seconds (older profiles) or milliseconds.
                        let s = if exp > 100_000_000_000 { exp / 1000 } else { exp };
                        d.push(format!("Expires: {}", hfs_analyze::regviews::unix_text(s)));
                    }
                    if int(&r[7]) != 0 {
                        d.push("Secure only".into());
                    }
                    let oa = text(&r[9]);
                    if oa.contains("privateBrowsingId=1") {
                        d.push("From a private window".into());
                    }
                    out.push(row("Web cookie", format!("{} : {}", text(&r[1]).trim_start_matches('.'), text(&r[2])), d, unix_micro(int(&r[4])), "cookie set", c.user, format!("{}#cookie{}", c.source, int(&r[0]))));
                }
            }
            Err(e) => notes.push(format!("{}: cookies could not be read ({e})", c.source)),
        },
        "logins.db" => {
            // Firefox 138 and later keep logins in this database; older profiles use logins.json (not read yet).
            match query(conn, "SELECT id, origin, formActionOrigin, httpRealm, timesUsed, timeCreated, timeLastUsed, timePasswordChanged FROM loginsL WHERE COALESCE(is_deleted, 0) = 0 ORDER BY timeCreated") {
                Ok(rows) => {
                    for r in rows {
                        let mut d = base(c);
                        d.push("User name and password are stored encrypted and were not read".into());
                        d.push(format!("Used {} time(s)", int(&r[4])));
                        for (label, i) in [("Last used", 6usize), ("Password changed", 7)] {
                            if let Some(t) = unix_micro(int(&r[i]) * 1000) {
                                d.push(format!("{label}: {}", hfs_analyze::regviews::unix_text(t)));
                            }
                        }
                        let fa = text(&r[2]);
                        if !fa.is_empty() {
                            d.push(format!("Form posts to: {fa}"));
                        }
                        out.push(row("Web saved login", text(&r[1]), d, unix_micro(int(&r[5]) * 1000), "login saved", c.user, format!("{}#login{}", c.source, int(&r[0]))));
                    }
                }
                Err(e) => notes.push(format!("{}: saved logins could not be read ({e})", c.source)),
            }
        }
        _ => {}
    }
    out
}

fn temp_dir() -> Option<PathBuf> {
    let dir = std::env::temp_dir().join(format!("hfs_browser_{}_{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&dir).ok().map(|_| dir)
}

fn parse_db(kind: Kind, db: &[u8], wal: Option<&[u8]>, c: &Ctx, notes: &mut Vec<String>) -> Vec<Artifact> {
    let Some(dir) = temp_dir() else {
        notes.push(format!("{}: no temporary folder", c.source));
        return Vec::new();
    };
    let name = match kind {
        Kind::Firefox => "places.sqlite",
        Kind::FirefoxSide(n) => n,
        Kind::Chromium => "History",
    };
    let file = dir.join(name);
    let mut wrote = std::fs::write(&file, db);
    if let (Ok(()), Some(w)) = (&wrote, wal) {
        wrote = std::fs::write(dir.join(format!("{name}-wal")), w);
    }
    let rows = match wrote {
        Ok(()) => open_and_read(kind, &file, c, notes),
        Err(e) => {
            notes.push(format!("{}: could not be copied for reading ({e})", c.source));
            Vec::new()
        }
    };
    let _ = std::fs::remove_dir_all(&dir);
    rows
}

fn open_and_read(kind: Kind, file: &Path, c: &Ctx, notes: &mut Vec<String>) -> Vec<Artifact> {
    match Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_WRITE) {
        Ok(conn) => match kind {
            Kind::Chromium => read_chromium(&conn, c, notes),
            Kind::Firefox => read_firefox(&conn, c, notes),
            Kind::FirefoxSide(n) => read_firefox_side(n, &conn, c, notes),
        },
        Err(e) => {
            notes.push(format!("{}: not a readable SQLite database ({e})", c.source));
            Vec::new()
        }
    }
}

pub(crate) fn rows(fs: &dyn FileSystem, entries: &[Entry], notes: &mut Vec<String>) -> Vec<Artifact> {
    let mut out = Vec::new();
    for e in entries.iter().filter(|e| !e.is_dir && e.size > 0) {
        let Some((kind, browser, profile)) = identify(&e.path) else { continue };
        let mut db = Vec::new();
        if let Err(err) = fs.copy_to(e.record, &mut db) {
            notes.push(format!("{}: could not be read ({err})", e.path));
            continue;
        }
        if !db.starts_with(b"SQLite format 3\0") {
            notes.push(format!("{}: not a SQLite database", e.path));
            continue;
        }
        let wal_path = format!("{}-wal", e.path.to_lowercase());
        let mut wal = None;
        if let Some(w) = entries.iter().find(|x| !x.is_dir && x.deleted == e.deleted && x.path.to_lowercase() == wal_path) {
            let mut data = Vec::new();
            match fs.copy_to(w.record, &mut data) {
                Ok(_) => wal = Some(data),
                Err(err) => notes.push(format!("{}: could not be read ({err})", w.path)),
            }
        }
        let user = user_of(&e.path);
        let ctx = Ctx { browser: &browser, profile: &profile, user: &user, source: &e.path, deleted: e.deleted };
        out.extend(parse_db(kind, &db, wal.as_deref(), &ctx, notes));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make(sql: &str, name: &str) -> Vec<u8> {
        let dir = std::env::temp_dir().join(format!("hfs_browser_test_{}_{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join(name);
        let c = Connection::open(&f).unwrap();
        c.execute_batch(sql).unwrap();
        drop(c);
        let b = std::fs::read(&f).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        b
    }

    #[test]
    fn browsers_are_told_apart_by_path() {
        let c = identify("Users/bob/AppData/Local/Google/Chrome/User Data/Profile 1/History").unwrap();
        assert_eq!((c.0, c.1.as_str(), c.2.as_str()), (Kind::Chromium, "Chrome", "Profile 1"));
        assert_eq!(identify("Users/bob/AppData/Local/Microsoft/Edge/User Data/Default/History").unwrap().1, "Edge");
        let f = identify("Users/bob/AppData/Roaming/Mozilla/Firefox/Profiles/abc.default/places.sqlite").unwrap();
        assert_eq!((f.0, f.2.as_str()), (Kind::Firefox, "abc.default"));
        assert!(identify("Users/bob/Documents/History").is_none());
    }

    #[test]
    fn times_convert_from_webkit_and_unix_microseconds() {
        // 2019-11-01 22:00:00 UTC
        assert_eq!(webkit_time((1_572_645_600 + 11_644_473_600) * 1_000_000), Some(1_572_645_600));
        assert_eq!(unix_micro(1_572_645_600 * 1_000_000), Some(1_572_645_600));
        assert_eq!(webkit_time(0), None);
        assert_eq!(unix_micro(-5), None);
    }

    #[test]
    fn a_chromium_history_gives_visits_downloads_and_searches() {
        let wk = (1_572_645_600i64 + 11_644_473_600) * 1_000_000;
        let sql = format!(
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER);
             CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER, visit_duration INTEGER);
             CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, current_path TEXT, start_time INTEGER, end_time INTEGER, total_bytes INTEGER, state INTEGER, danger_type INTEGER, referrer TEXT, tab_url TEXT, opened INTEGER);
             CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT);
             CREATE TABLE keyword_search_terms (keyword_id INTEGER, url_id INTEGER, term TEXT, normalized_term TEXT);
             INSERT INTO urls VALUES (1, 'https://example.com/a', 'Example', 3, 1, {wk});
             INSERT INTO urls VALUES (2, 'https://www.google.com/search?q=how+to+wipe', 'wipe - Google', 1, 0, {wk});
             INSERT INTO visits VALUES (10, 1, {wk}, 0, 1, 5000000);
             INSERT INTO visits VALUES (11, 2, {wk}, 0, 0, 0);
             INSERT INTO downloads VALUES (1, 'C:\\\\Users\\\\bob\\\\Downloads\\\\tool.exe', 'C:\\\\Users\\\\bob\\\\Downloads\\\\x.crdownload', {wk}, {wk}, 1234, 1, 4, 'https://example.com/', 'https://example.com/a', 1);
             INSERT INTO downloads_url_chains VALUES (1, 0, 'http://redir/x');
             INSERT INTO downloads_url_chains VALUES (1, 1, 'https://cdn.example.com/tool.exe');
             INSERT INTO keyword_search_terms VALUES (2, 2, 'how to wipe', 'how to wipe');"
        );
        let db = make(&sql, "History");
        let ctx = Ctx { browser: "Chrome", profile: "Default", user: "bob", source: "Users/bob/History", deleted: false };
        let mut notes = Vec::new();
        let rows = parse_db(Kind::Chromium, &db, None, &ctx, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        let visit = rows.iter().find(|r| r.category == "Web history" && r.name.ends_with("/a")).unwrap();
        assert_eq!(visit.time, Some(1_572_645_600));
        assert!(visit.detail.contains("typed in the address bar") && visit.detail.contains("Time on page: 5 s") && visit.detail.contains("Title: Example"), "{}", visit.detail);
        let dl = rows.iter().find(|r| r.category == "Web download").unwrap();
        assert!(dl.name.ends_with("tool.exe"), "{}", dl.name);
        assert!(dl.detail.contains("From: https://cdn.example.com/tool.exe") && dl.detail.contains("Browser warning: uncommon content") && dl.detail.contains("Opened after download"), "{}", dl.detail);
        let s = rows.iter().find(|r| r.category == "Web search").unwrap();
        assert_eq!(s.name, "how to wipe");
        assert_eq!(rows.iter().filter(|r| r.category == "Web history").count(), 2);
    }

    #[test]
    fn a_firefox_places_file_gives_visits() {
        let us = 1_572_645_600i64 * 1_000_000;
        let sql = format!(
            "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);
             CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER);
             CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT);
             CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER, content TEXT, dateAdded INTEGER);
             INSERT INTO moz_places VALUES (1, 'https://example.org/f.zip', 'f', 2, {us});
             INSERT INTO moz_historyvisits VALUES (1, 0, 1, {us}, 7);
             INSERT INTO moz_anno_attributes VALUES (1, 'downloads/destinationFileURI');
             INSERT INTO moz_anno_attributes VALUES (2, 'downloads/metaData');
             INSERT INTO moz_annos VALUES (1, 1, 1, 'file:///C:/Users/bob/Downloads/f.zip', {us});
             INSERT INTO moz_annos VALUES (2, 1, 2, '{{\"state\":1,\"fileSize\":99}}', {us});"
        );
        let db = make(&sql, "places.sqlite");
        let ctx = Ctx { browser: "Firefox", profile: "abc.default", user: "bob", source: "Users/bob/places.sqlite", deleted: false };
        let mut notes = Vec::new();
        let rows = parse_db(Kind::Firefox, &db, None, &ctx, &mut notes);
        let v = rows.iter().find(|r| r.category == "Web history").unwrap();
        assert_eq!(v.time, Some(1_572_645_600));
        assert!(v.detail.contains("Reached by: download"), "{}", v.detail);
        let d = rows.iter().find(|r| r.category == "Web download").unwrap();
        assert_eq!(d.name, "C:\\Users\\bob\\Downloads\\f.zip");
        assert!(d.detail.contains("fileSize"), "{}", d.detail);
    }

    #[test]
    fn firefox_bookmarks_cookies_forms_and_logins() {
        let us = 1_700_000_000_000_000i64;
        let ctx = Ctx { browser: "Firefox", profile: "abc.default", user: "bob", source: "Users/bob/places.sqlite", deleted: false };
        let mut notes = Vec::new();
        // Bookmarks: one user bookmark inside a folder.
        let sql = format!(
            "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);
             CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER, visit_type INTEGER);
             CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER, title TEXT, dateAdded INTEGER, lastModified INTEGER);
             INSERT INTO moz_places VALUES (1, 'https://shop.example/', 's', 0, NULL);
             INSERT INTO moz_bookmarks VALUES (1, 2, NULL, 0, '', {us}, {us});
             INSERT INTO moz_bookmarks VALUES (2, 2, NULL, 1, 'TEST FOLDER', {us}, {us});
             INSERT INTO moz_bookmarks VALUES (3, 1, 1, 2, 'Shop', {us}, {us});"
        );
        let rows = parse_db(Kind::Firefox, &make(&sql, "places.sqlite"), None, &ctx, &mut notes);
        let b = rows.iter().find(|r| r.category == "Web bookmark").unwrap();
        assert_eq!(b.name, "https://shop.example/");
        assert!(b.detail.contains("Folder: TEST FOLDER") && b.detail.contains("Title: Shop"), "{}", b.detail);
        // Form history: a search-bar term is a search, another field is a form entry.
        let f = make(
            &format!("CREATE TABLE moz_formhistory (id INTEGER PRIMARY KEY, fieldname TEXT, value TEXT, timesUsed INTEGER, firstUsed INTEGER, lastUsed INTEGER);
                      INSERT INTO moz_formhistory VALUES (1, 'searchbar-history', 'frogs', 1, {us}, {us});
                      INSERT INTO moz_formhistory VALUES (2, 'email', 'a@b.c', 3, {us}, {us});"),
            "formhistory.sqlite",
        );
        let rows = parse_db(Kind::FirefoxSide("formhistory.sqlite"), &f, None, &ctx, &mut notes);
        assert!(rows.iter().any(|r| r.category == "Web search" && r.name == "frogs"));
        assert!(rows.iter().any(|r| r.category == "Web form entry" && r.name == "a@b.c"));
        // Cookies: the value is never read.
        let k = make(
            &format!("CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, host TEXT, name TEXT, value TEXT, path TEXT, creationTime INTEGER, lastAccessed INTEGER, expiry INTEGER, isSecure INTEGER, isHttpOnly INTEGER, originAttributes TEXT);
                      INSERT INTO moz_cookies VALUES (1, '.shop.example', 'sid', 'SECRET', '/', {us}, {us}, 1800000000000, 1, 0, '^privateBrowsingId=1');"),
            "cookies.sqlite",
        );
        let rows = parse_db(Kind::FirefoxSide("cookies.sqlite"), &k, None, &ctx, &mut notes);
        let c = rows.iter().find(|r| r.category == "Web cookie").unwrap();
        assert_eq!(c.name, "shop.example : sid");
        assert!(c.detail.contains("private window") && !c.detail.contains("SECRET"), "{}", c.detail);
        assert_eq!(c.time, Some(1_700_000_000));
        // Logins.
        let l = make(
            "CREATE TABLE loginsL (id INTEGER PRIMARY KEY, origin TEXT, formActionOrigin TEXT, httpRealm TEXT, timesUsed INTEGER, timeCreated INTEGER, timeLastUsed INTEGER, timePasswordChanged INTEGER, is_deleted INTEGER);
             INSERT INTO loginsL VALUES (1, 'https://shop.example', 'https://shop.example', NULL, 2, 1700000000000, 1700000100000, 1700000000000, 0);",
            "logins.db",
        );
        let rows = parse_db(Kind::FirefoxSide("logins.db"), &l, None, &ctx, &mut notes);
        let g = rows.iter().find(|r| r.category == "Web saved login").unwrap();
        assert_eq!((g.name.as_str(), g.time), ("https://shop.example", Some(1_700_000_000)));
    }

    #[test]
    fn a_file_that_is_not_a_database_is_noted_not_fatal() {
        let ctx = Ctx { browser: "Chrome", profile: "Default", user: "", source: "x/History", deleted: false };
        let mut notes = Vec::new();
        let rows = parse_db(Kind::Chromium, b"this is not sqlite at all, just text padding padding", None, &ctx, &mut notes);
        assert!(rows.is_empty());
        assert!(!notes.is_empty());
    }
}
