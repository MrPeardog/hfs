//! Hash sets: a library of set files on this computer (`%APPDATA%\hfs\hashsets`, or `$HFS_HASHSETS`), importers for
//! the common list formats, and matching a case's stored hashes against chosen sets. Each match is recorded
//! (`hash_hits`, `carved_hits`) with the name, kind, size and SHA-256 of the set that produced it, and the audit
//! log says which sets were used, so a result can always be traced to the exact list.
//!
//! Importers: plain lists and CSV files with `md5` / `sha1` / `sha256` columns (including this program's own scan
//! CSV and NSRL RDS 2.x `NSRLFile.txt`), NSRL RDS 3.x SQLite databases (the `DISTINCT_HASH` or `FILE` table), and
//! JSON lists (Project VIC / VICS and similar: any object with `MD5`, `SHA1` or `SHA256` members).

use std::io::Read;
use std::path::{Path, PathBuf};

use hfs_analyze::hashlib::{Builder, HashSet, Kind, Meta};
use hfs_analyze::hashset::read_hashes;
use rusqlite::params;

use crate::ops::{check_cancel, Progress};
use crate::{now_utc, other, Case, Error, Result};

/// Where the sets live: `$HFS_HASHSETS`, else `%APPDATA%\hfs\hashsets` (`~/.config/hfs/hashsets` elsewhere).
pub fn library_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("HFS_HASHSETS") {
        return PathBuf::from(d);
    }
    let base = std::env::var_os("APPDATA").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))).unwrap_or_else(|| PathBuf::from("."));
    base.join("hfs").join("hashsets")
}

#[derive(Debug, Clone)]
pub struct LibraryEntry {
    pub path: PathBuf,
    pub meta: Meta,
}

/// Every readable set in `dir`, by name. Files that are not valid sets are skipped.
pub fn library_in(dir: &Path) -> Vec<LibraryEntry> {
    let mut v: Vec<LibraryEntry> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "hfshs"))
        .filter_map(|e| HashSet::open(&e.path()).ok().map(|s| LibraryEntry { path: e.path(), meta: s.meta.clone() }))
        .collect();
    v.sort_by_key(|e| e.meta.name.to_lowercase());
    v
}

pub fn library() -> Vec<LibraryEntry> {
    library_in(&library_dir())
}

pub(crate) fn file_stem_for(name: &str) -> String {
    let s: String = name.chars().map(|c| if c.is_alphanumeric() || matches!(c, '-' | '_' | ' ' | '.') { c } else { '_' }).collect();
    let s = s.trim().trim_matches('.').to_string();
    if s.is_empty() {
        "set".into()
    } else {
        s
    }
}

/// Resolve a set named on the command line: a path to a `.hfshs` file, or a name in the library.
pub fn find(name_or_path: &str) -> Result<PathBuf> {
    let p = Path::new(name_or_path);
    if p.is_file() {
        return Ok(p.to_path_buf());
    }
    library().into_iter().find(|e| e.meta.name.eq_ignore_ascii_case(name_or_path)).map(|e| e.path).ok_or_else(|| Error::Other(format!("no hash set called \"{name_or_path}\" (see `hfs hashset list`)")))
}

/// Delete a set from the library by name; false if there is none of that name.
pub fn remove(name: &str) -> Result<bool> {
    remove_from(&library_dir(), name)
}

pub fn remove_from(dir: &Path, name: &str) -> Result<bool> {
    match library_in(dir).into_iter().find(|e| e.meta.name.eq_ignore_ascii_case(name)) {
        Some(e) => {
            std::fs::remove_file(e.path)?;
            Ok(true)
        }
        None => Ok(false),
    }
}

#[derive(Debug, Clone)]
pub struct ImportReport {
    pub path: PathBuf,
    pub meta: Meta,
    /// Source files read, with how many hashes each contributed (before duplicates were removed).
    pub sources: Vec<(String, u64)>,
}

fn sniff(path: &Path) -> std::io::Result<&'static str> {
    let mut head = [0u8; 16];
    let n = std::fs::File::open(path)?.read(&mut head)?;
    let head = &head[..n];
    if head.starts_with(b"SQLite format 3\0") {
        return Ok("sqlite");
    }
    let t = head.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(head);
    Ok(match t.iter().find(|b| !b.is_ascii_whitespace()) {
        Some(b'{') | Some(b'[') => "json",
        _ => "text",
    })
}

fn add_json(v: &serde_json::Value, b: &mut Builder, n: &mut u64) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, x) in m {
                match (k.to_ascii_lowercase().replace(['-', '_'], "").as_str(), x) {
                    ("md5" | "sha1" | "sha256", serde_json::Value::String(s)) => *n += u64::from(b.add_hex(s)),
                    _ => add_json(x, b, n),
                }
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| add_json(x, b, n)),
        _ => {}
    }
}

fn add_nsrl_sqlite(path: &Path, b: &mut Builder) -> Result<u64> {
    let db = rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tables: Vec<String> = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    // The minimal RDS has DISTINCT_HASH; the full one has FILE (with many repeated hashes).
    let table = ["DISTINCT_HASH", "FILE"].iter().find_map(|w| tables.iter().find(|t| t.eq_ignore_ascii_case(w)).cloned());
    let Some(table) = table else { return other(format!("{}: a SQLite database without a DISTINCT_HASH or FILE table", path.display())) };
    let cols: Vec<String> = db.prepare(&format!("PRAGMA table_info(\"{table}\")"))?.query_map([], |r| r.get::<_, String>(1))?.collect::<rusqlite::Result<_>>()?;
    let hash_cols: Vec<&String> = cols.iter().filter(|c| matches!(c.to_ascii_lowercase().as_str(), "md5" | "sha1" | "sha256")).collect();
    if hash_cols.is_empty() {
        return other(format!("{}: table {table} has no md5, sha1 or sha256 column", path.display()));
    }
    let sql = format!("SELECT {} FROM \"{table}\"", hash_cols.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(", "));
    let mut st = db.prepare(&sql)?;
    let mut rows = st.query([])?;
    let mut n = 0u64;
    let mut since_check = 0u32;
    while let Some(r) = rows.next()? {
        for i in 0..hash_cols.len() {
            if let Some(h) = r.get::<_, Option<String>>(i)? {
                n += u64::from(b.add_hex(&h));
            }
        }
        since_check += 1;
        if since_check == 100_000 {
            since_check = 0;
            check_cancel()?;
        }
    }
    Ok(n)
}

/// Read one or more source files into a new set named `name` and store it in `dir` (replacing a set of that name).
pub fn import_into(dir: &Path, sources: &[PathBuf], name: &str, kind: Kind) -> Result<ImportReport> {
    if sources.is_empty() {
        return other("no files to import");
    }
    if name.trim().is_empty() {
        return other("a hash set needs a name");
    }
    let names = sources.iter().map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()).collect::<Vec<_>>().join(", ");
    let mut b = Builder::new(name.trim(), kind, &names);
    let mut report = Vec::new();
    for src in sources {
        let label = src.display().to_string();
        let n = match sniff(src).map_err(|e| Error::Other(format!("{label}: {e}")))? {
            "sqlite" => add_nsrl_sqlite(src, &mut b)?,
            "json" => {
                let f = std::fs::File::open(src)?;
                let v: serde_json::Value = serde_json::from_reader(std::io::BufReader::new(f)).map_err(|e| Error::Other(format!("{label}: {e}")))?;
                let mut n = 0;
                add_json(&v, &mut b, &mut n);
                n
            }
            _ => {
                let mut n = 0u64;
                read_hashes(src, &mut |h| {
                    let ok = b.add_hex(h);
                    n += u64::from(ok);
                    ok
                })?;
                n
            }
        };
        check_cancel()?;
        if n == 0 {
            return other(format!("{label}: no MD5, SHA-1 or SHA-256 hashes found in it"));
        }
        report.push((label, n));
    }
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{}.hfshs", file_stem_for(name)));
    // A different set that happens to map to the same file name must not be overwritten silently.
    if let Ok(existing) = HashSet::open(&path) {
        if !existing.meta.name.eq_ignore_ascii_case(name.trim()) {
            return other(format!("{} already holds the set \"{}\"; choose another name", path.display(), existing.meta.name));
        }
    }
    let meta = b.write(&path, &now_utc())?;
    Ok(ImportReport { path, meta, sources: report })
}

/// [`import_into`] the default library.
pub fn import(sources: &[PathBuf], name: &str, kind: Kind) -> Result<ImportReport> {
    import_into(&library_dir(), sources, name, kind)
}

fn file_sha256(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hfs_analyze::hashlib::hex_encode(&h.finalize()))
}

/// Result of matching one set.
#[derive(Debug, Clone)]
pub struct SetMatch {
    pub name: String,
    pub kind: Kind,
    pub hashes: u64,
    /// Hashed files (or streams) found in the set, and carved files found in it.
    pub files: u64,
    pub carved: u64,
}

#[derive(Debug, Clone, Default)]
pub struct MatchReport {
    pub sets: Vec<SetMatch>,
    /// Hash rows and carved files examined.
    pub examined: u64,
    pub seconds: f64,
}

/// A set recorded in a case.
#[derive(Debug, Clone)]
pub struct CaseSet {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub hashes: u64,
    pub file_sha256: String,
    pub matched_at: String,
    pub files: u64,
    pub carved: u64,
}

impl Case {
    /// The sets this case was matched against, with how many files each matched.
    pub fn hash_sets(&self) -> Result<Vec<CaseSet>> {
        let mut st = self.conn.prepare(
            "SELECT s.id, s.name, s.kind, s.hashes, s.file_sha256, s.matched_at,
                    (SELECT COUNT(*) FROM hash_hits h WHERE h.set_id = s.id), (SELECT COUNT(*) FROM carved_hits c WHERE c.set_id = s.id)
             FROM hashsets s ORDER BY s.name COLLATE NOCASE",
        )?;
        let rows = st.query_map([], |r| {
            Ok(CaseSet {
                id: r.get(0)?,
                name: r.get(1)?,
                kind: r.get(2)?,
                hashes: r.get::<_, i64>(3)? as u64,
                file_sha256: r.get(4)?,
                matched_at: r.get(5)?,
                files: r.get::<_, i64>(6)? as u64,
                carved: r.get::<_, i64>(7)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Forget a set's matches (and the set's record) from this case.
    pub fn remove_hash_set(&mut self, name: &str) -> Result<bool> {
        let n = self.conn.execute("DELETE FROM hashsets WHERE name = ? COLLATE NOCASE", [name])?;
        if n > 0 {
            self.refresh_known()?;
            self.log("hashset-remove", &format!("set \"{name}\" removed from the case"))?;
        }
        Ok(n > 0)
    }

    /// `known` = found in at least one matched set, for every hashed or carved file.
    fn refresh_known(&self) -> Result<()> {
        self.conn.execute_batch(
            "UPDATE hashes SET known = EXISTS(SELECT 1 FROM hash_hits h WHERE h.file_id = hashes.file_id AND h.stream = hashes.stream) WHERE md5 IS NOT NULL;
             UPDATE carved SET known = EXISTS(SELECT 1 FROM carved_hits c WHERE c.carved_id = carved.id);",
        )?;
        Ok(())
    }
}

/// Match every stored hash and carved file of the case against the sets (set files, see [`find`]). The matches of
/// a set replace its earlier ones. Nothing is read from the evidence: only the hashes the scan stored are used.
/// Empty (zero-byte) files are skipped: they share one hash that every list of common files contains.
pub fn match_case(case: &mut Case, set_paths: &[PathBuf], progress: &mut dyn FnMut(Progress)) -> Result<MatchReport> {
    let start = std::time::Instant::now();
    let mut opened = Vec::new();
    for p in set_paths {
        opened.push((p.clone(), HashSet::open(p).map_err(|e| Error::Other(format!("{}: {e}", p.display())))?));
    }
    if opened.is_empty() {
        return other("no hash sets chosen");
    }
    let total: u64 = case.conn.query_row("SELECT (SELECT COUNT(*) FROM hashes WHERE md5 IS NOT NULL AND status <> 'Empty') + (SELECT COUNT(*) FROM carved)", [], |r| r.get::<_, i64>(0))? as u64;
    if total == 0 {
        return other("the case has no hashes yet: run a hash scan (Process > Hash and signature scan) before matching hash sets");
    }
    let mut report = MatchReport { examined: total, ..Default::default() };
    let mut done = 0u64;
    progress(Progress::Note("matching hash sets"));
    let mut ids = Vec::new();
    {
        let tx = case.conn.transaction()?;
        for (path, set) in &opened {
            let m = &set.meta;
            let sha = file_sha256(path)?;
            tx.execute("DELETE FROM hashsets WHERE name = ? COLLATE NOCASE", [&m.name])?;
            tx.execute(
                "INSERT INTO hashsets(name, kind, hashes, file_sha256, source, matched_at) VALUES (?, ?, ?, ?, ?, ?)",
                params![m.name, m.kind.key(), m.total() as i64, sha, m.source, now_utc()],
            )?;
            ids.push((tx.last_insert_rowid(), sha));
        }
        // One pass over the hashes, asking every set about each row.
        {
            let mut files = tx.prepare("SELECT file_id, stream, md5, sha1, sha256 FROM hashes WHERE md5 IS NOT NULL AND status <> 'Empty'")?;
            let mut hit = tx.prepare("INSERT OR IGNORE INTO hash_hits(set_id, file_id, stream) VALUES (?, ?, ?)")?;
            let mut rows = files.query([])?;
            while let Some(r) = rows.next()? {
                let (fid, stream): (i64, String) = (r.get(0)?, r.get(1)?);
                let (a, b, c): (Option<String>, Option<String>, Option<String>) = (r.get(2)?, r.get(3)?, r.get(4)?);
                for (i, (_, set)) in opened.iter().enumerate() {
                    if set.matches(a.as_deref(), b.as_deref(), c.as_deref()) {
                        hit.execute(params![ids[i].0, fid, stream])?;
                    }
                }
                done += 1;
                if done.is_multiple_of(20_000) {
                    check_cancel()?;
                    progress(Progress::Scanning { done: done as usize, total: total as usize });
                }
            }
        }
        {
            let mut carved = tx.prepare("SELECT id, md5, sha1, sha256 FROM carved")?;
            let mut hit = tx.prepare("INSERT OR IGNORE INTO carved_hits(set_id, carved_id) VALUES (?, ?)")?;
            let mut rows = carved.query([])?;
            while let Some(r) = rows.next()? {
                let id: i64 = r.get(0)?;
                let (a, b, c): (String, String, String) = (r.get(1)?, r.get(2)?, r.get(3)?);
                for (i, (_, set)) in opened.iter().enumerate() {
                    if set.matches(Some(&a), Some(&b), Some(&c)) {
                        hit.execute(params![ids[i].0, id])?;
                    }
                }
            }
        }
        tx.commit()?;
    }
    case.refresh_known()?;
    for ((_, set), (id, sha)) in opened.iter().zip(&ids) {
        let files: i64 = case.conn.query_row("SELECT COUNT(*) FROM hash_hits WHERE set_id = ?", [id], |r| r.get(0))?;
        let carved: i64 = case.conn.query_row("SELECT COUNT(*) FROM carved_hits WHERE set_id = ?", [id], |r| r.get(0))?;
        case.log(
            "hashset-match",
            &format!("set \"{}\" ({}, {} hashes, SHA-256 {sha}): {files} file(s) and {carved} carved file(s) matched", set.meta.name, set.meta.kind.label(), set.meta.total()),
        )?;
        report.sets.push(SetMatch { name: set.meta.name.clone(), kind: set.meta.kind, hashes: set.meta.total(), files: files as u64, carved: carved as u64 });
    }
    report.seconds = start.elapsed().as_secs_f64();
    Ok(report)
}

// ---------------------------------------------------------------- making a set from files in a case

/// Non-folder files of a volume at or under the given paths (`""` = the whole volume), as case file ids.
pub fn files_under(case: &Case, volume_id: i64, paths: &[String], include_deleted: bool) -> Result<Vec<i64>> {
    let mut ids = std::collections::BTreeSet::new();
    let mut st = case.conn.prepare("SELECT id FROM files WHERE volume_id = ?1 AND is_dir = 0 AND (?4 OR deleted = 0) AND (?2 = '' OR path = ?2 COLLATE NOCASE OR path LIKE ?3 ESCAPE '\\' COLLATE NOCASE)")?;
    for p in paths {
        let p = p.replace('\\', "/").trim_matches('/').to_string();
        let like = format!("{}/%", p.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
        for r in st.query_map(params![volume_id, p, like, include_deleted], |r| r.get::<_, i64>(0))? {
            ids.insert(r?);
        }
    }
    Ok(ids.into_iter().collect())
}

/// The files that carry a bookmark.
pub fn bookmarked_files(case: &Case) -> Result<Vec<i64>> {
    let mut st = case.conn.prepare("SELECT DISTINCT file_id FROM bookmarks WHERE file_id IS NOT NULL")?;
    let rows = st.query_map([], |r| r.get::<_, i64>(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Files chosen by a read-only query whose first column is the case file id (for example
/// `SELECT id FROM files WHERE name LIKE '%.docx' AND path LIKE 'Users/Bob/%'`).
pub fn files_by_query(case_path: &Path, sql: &str) -> Result<Vec<i64>> {
    let t = crate::query_values(case_path, sql, &[])?;
    Ok(t.rows
        .iter()
        .filter_map(|r| match r.first() {
            Some(crate::SqlValue::Integer(i)) => Some(*i),
            _ => None,
        })
        .collect())
}

#[derive(Debug, Clone, Default)]
pub struct FromFilesOptions {
    /// Add to a set of that name already in the library (it keeps its kind); otherwise the name must be new.
    pub add_to_existing: bool,
    /// Hash selected files that have no stored hash yet (reads them from the evidence); otherwise they are skipped.
    pub hash_missing: bool,
}

#[derive(Debug, Clone)]
pub struct FromFilesReport {
    pub path: PathBuf,
    pub meta: Meta,
    /// Non-folder files in the selection.
    pub selected: usize,
    /// Files hashed by this operation because they had no hash yet.
    pub hashed_now: usize,
    /// Files that contributed hashes.
    pub contributed: usize,
    /// Files left out: not hashed (and not asked to hash), zero-byte, all zero bytes, or unreadable.
    pub skipped: usize,
    pub seconds: f64,
}

/// Make a hash set in `dir` from the hashes of the given files (case file ids), or add them to an existing set.
/// Every file contributes its MD5, SHA-1 and SHA-256 so the set matches lists made with any of them. Zero-byte and
/// all-zero files are left out. The audit log records what was done and the SHA-256 of the resulting set file.
pub fn create_from_files(case: &mut Case, dir: &Path, name: &str, kind: Kind, file_ids: &[i64], opts: &FromFilesOptions, progress: &mut dyn FnMut(Progress)) -> Result<FromFilesReport> {
    use crate::ops::{self, ScanOptions};
    let start = std::time::Instant::now();
    let name = name.trim();
    if name.is_empty() {
        return other("a hash set needs a name");
    }
    let path = dir.join(format!("{}.hfshs", file_stem_for(name)));
    let existing = match HashSet::open(&path) {
        Ok(s) if s.meta.name.eq_ignore_ascii_case(name) => Some(s),
        Ok(s) => return other(format!("{} already holds the set \"{}\"; choose another name", path.display(), s.meta.name)),
        Err(_) => None,
    };
    if existing.is_some() && !opts.add_to_existing {
        return other(format!("a hash set called \"{name}\" already exists: choose another name, or add to it"));
    }
    if existing.is_none() && opts.add_to_existing {
        return other(format!("there is no hash set called \"{name}\" to add to"));
    }
    if file_ids.is_empty() {
        return other("no files selected");
    }
    // The selection goes into a temporary table, so a selection of any size can be joined.
    case.conn.execute_batch("DROP TABLE IF EXISTS temp.hs_sel; CREATE TEMP TABLE hs_sel (id INTEGER PRIMARY KEY);")?;
    {
        let tx = case.conn.transaction()?;
        {
            let mut ins = tx.prepare("INSERT OR IGNORE INTO temp.hs_sel(id) VALUES (?)")?;
            for id in file_ids {
                ins.execute([id])?;
            }
        }
        tx.commit()?;
    }
    let result = (|| -> Result<FromFilesReport> {
        let selected: i64 = case.conn.query_row("SELECT COUNT(*) FROM temp.hs_sel s JOIN files f ON f.id = s.id WHERE f.is_dir = 0", [], |r| r.get(0))?;
        if selected == 0 {
            return other("the selection has no files (folders hold no hashes of their own)");
        }
        let mut hashed_now = 0usize;
        if opts.hash_missing {
            let mut by_volume: std::collections::BTreeMap<i64, std::collections::HashSet<i64>> = Default::default();
            {
                let mut st = case.conn.prepare(
                    "SELECT f.id, f.volume_id FROM temp.hs_sel s JOIN files f ON f.id = s.id
                     WHERE f.is_dir = 0 AND NOT EXISTS (SELECT 1 FROM hashes h WHERE h.file_id = f.id AND h.stream = '')",
                )?;
                for r in st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
                    let (id, vol) = r?;
                    by_volume.entry(vol).or_default().insert(id);
                }
            }
            for (vol, ids) in by_volume {
                let (evidence, idx): (i64, i64) = case.conn.query_row("SELECT evidence_id, idx FROM volumes WHERE id = ?", [vol], |r| Ok((r.get(0)?, r.get(1)?)))?;
                progress(Progress::Note(&format!("hashing {} file(s) not yet hashed", ids.len())));
                let o = ScanOptions { include_deleted: true, include_streams: false, only: Some(&ids), ..Default::default() };
                let r = ops::scan_volume(case, evidence, Some(idx as usize), &o, progress)?;
                hashed_now += r.items;
            }
        }
        let mut builder = Builder::new(name, kind, "");
        let mut source = format!("{selected} file(s) of case \"{}\"", case.meta("name")?.unwrap_or_default());
        if let Some(old) = &existing {
            builder.kind = old.meta.kind;
            source = format!("{}; plus {source}", old.meta.source);
            for h in old.iter_hex() {
                builder.add_hex(&h);
            }
        }
        builder.source = format!("{source} ({})", now_utc());
        let mut contributed = 0usize;
        {
            let mut st = case.conn.prepare(
                "SELECT h.md5, h.sha1, h.sha256 FROM temp.hs_sel s JOIN hashes h ON h.file_id = s.id AND h.stream = ''
                 WHERE h.md5 IS NOT NULL AND h.status NOT IN ('Empty', 'AllZero')",
            )?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let mut any = false;
                for i in 0..3 {
                    if let Some(h) = r.get::<_, Option<String>>(i)? {
                        any |= builder.add_hex(&h);
                    }
                }
                contributed += usize::from(any);
            }
        }
        if contributed == 0 {
            return other("none of the selected files has a usable hash (run the hash scan, or tick \"hash files that are not hashed yet\")");
        }
        std::fs::create_dir_all(dir)?;
        let meta = builder.write(&path, &now_utc())?;
        let sha = file_sha256(&path)?;
        case.log(
            "hashset-create",
            &format!(
                "set \"{}\" ({}) {}: {contributed} of {selected} selected file(s) contributed ({hashed_now} hashed for this); the set now holds {} hashes, SHA-256 {sha}",
                meta.name,
                meta.kind.label(),
                if existing.is_some() { "extended" } else { "created" },
                meta.total()
            ),
        )?;
        Ok(FromFilesReport { path: path.clone(), meta, selected: selected as usize, hashed_now, contributed, skipped: selected as usize - contributed, seconds: start.elapsed().as_secs_f64() })
    })();
    case.conn.execute_batch("DROP TABLE IF EXISTS temp.hs_sel;")?;
    result
}
