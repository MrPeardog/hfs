//! The full-text index: an optional, separate step that reads the files of chosen volumes, extracts their text (see
//! `hfs_analyze::text`) and stores it in a SQLite FTS5 index in a file next to the case file (`<case>.hfsindex`, in the
//! same folder). Searching the index is near-instant and understands phrases, AND / OR / NOT, prefixes and ranking.
//! The index can be deleted to get the space back and rebuilt at any time; the case file itself is never changed by it
//! (only the audit log gets lines). An index remembers the case it was built for and is refused by any other.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use hfs_analyze::text::{self, Extraction, Limits};
use hfs_process::scan as pscan;
use rusqlite::{params, Connection, OpenFlags};

use crate::ops::{cancel_handle, check_cancel, open_image, pick_volume, Progress};
use crate::{now_utc, other, query_values, Case, Error, Result, SqlValue};

/// Characters that mark a hit in a snippet: start and end of the matched words.
pub const MARK_START: char = '\u{1}';
pub const MARK_END: char = '\u{2}';

const SCHEMA: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE docs (
    id        INTEGER PRIMARY KEY,   -- also the rowid of the text index
    file_id   INTEGER NOT NULL,      -- the case's files.id
    volume_id INTEGER NOT NULL,
    part      TEXT    NOT NULL DEFAULT '',   -- the entry of a ZIP-based document; '' for the file's own text
    chars     INTEGER NOT NULL,
    truncated INTEGER NOT NULL DEFAULT 0,
    kind      TEXT    NOT NULL DEFAULT 'file',   -- 'file', or 'unalloc': strings of a chunk of unallocated space (file_id 0)
    offset    INTEGER                            -- unalloc: byte offset of the chunk in the volume
);
CREATE INDEX docs_file ON docs (file_id);
CREATE INDEX docs_volume ON docs (volume_id);
CREATE TABLE volumes (
    volume_id  INTEGER PRIMARY KEY,
    built_at   TEXT    NOT NULL,
    complete   INTEGER NOT NULL,     -- 0 when the build was stopped part way
    files_read INTEGER NOT NULL,
    docs       INTEGER NOT NULL,
    text_bytes INTEGER NOT NULL,
    skipped    TEXT    NOT NULL,     -- what was not indexed and why, one 'reason: count' per line
    options    TEXT    NOT NULL
);
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tokenizer {
    /// Whole words (case and accents ignored); prefix searches with `*`. Smaller and faster.
    Words,
    /// Any three letters in a row: finds text inside words ("crypt" in "VeraCrypt"). About three times larger.
    Substring,
}

impl Tokenizer {
    pub fn key(self) -> &'static str {
        match self {
            Tokenizer::Words => "words",
            Tokenizer::Substring => "substring",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Tokenizer::Words => "whole words",
            Tokenizer::Substring => "substring (any 3+ letters)",
        }
    }

    pub fn from_key(k: &str) -> Option<Tokenizer> {
        match k {
            "words" => Some(Tokenizer::Words),
            "substring" => Some(Tokenizer::Substring),
            _ => None,
        }
    }

    fn fts(self) -> &'static str {
        match self {
            Tokenizer::Words => "unicode61 remove_diacritics 2",
            Tokenizer::Substring => "trigram",
        }
    }
}

/// Where a case's index lives: beside the case file, same name, extension `.hfsindex`.
pub fn index_path(case_path: &Path) -> PathBuf {
    case_path.with_extension("hfsindex")
}

impl Case {
    /// A random identity for this case, made the first time one is needed. An index records it.
    pub fn case_id(&self) -> Result<String> {
        if let Some(id) = self.meta("case_id")? {
            return Ok(id);
        }
        use sha2::{Digest, Sha256};
        let seed = format!("{}|{:?}|{}|{}", self.path().display(), std::time::SystemTime::now(), std::process::id(), &self as *const _ as usize);
        let id: String = Sha256::digest(seed.as_bytes()).iter().take(12).map(|b| format!("{b:02x}")).collect();
        self.set_meta("case_id", &id)?;
        Ok(id)
    }
}

/// An index file opened for reading or writing.
pub(crate) struct Store {
    pub(crate) conn: Connection,
}

impl Store {
    fn meta(&self, key: &str) -> Option<String> {
        self.conn.query_row("SELECT value FROM meta WHERE key = ?", [key], |r| r.get(0)).ok()
    }

    fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", [key, value])?;
        Ok(())
    }

    fn check(&self, case_id: &str) -> Result<Tokenizer> {
        if self.meta("case_id").as_deref() != Some(case_id) {
            return other("this index file belongs to another case: delete it and build the index again");
        }
        self.meta("tokenizer").and_then(|t| Tokenizer::from_key(&t)).ok_or_else(|| Error::Other("the index file is damaged (no tokenizer recorded)".into()))
    }

    fn open_read(path: &Path, case_id: &str) -> Result<(Store, Tokenizer)> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let s = Store { conn };
        let t = s.check(case_id)?;
        Ok((s, t))
    }

    /// Open for writing, creating the file (with this tokenizer) if there is none.
    pub(crate) fn open_write(path: &Path, case_id: &str, tokenizer: Tokenizer) -> Result<Store> {
        let fresh = !path.exists();
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA cache_size = -131072; PRAGMA temp_store = MEMORY;")?;
        let s = Store { conn };
        if fresh {
            s.conn.execute_batch(SCHEMA)?;
            s.conn.execute_batch(&format!("CREATE VIRTUAL TABLE text USING fts5(content, tokenize = '{}');", tokenizer.fts()))?;
            s.set_meta("case_id", case_id)?;
            s.set_meta("tokenizer", tokenizer.key())?;
            s.set_meta("created_at", &now_utc())?;
        } else {
            let have = s.check(case_id)?;
            // An index made before strings and unallocated space were indexed has no kind and offset columns.
            let has_kind: i64 = s.conn.query_row("SELECT COUNT(*) FROM pragma_table_info('docs') WHERE name = 'kind'", [], |r| r.get(0))?;
            if has_kind == 0 {
                s.conn.execute_batch("ALTER TABLE docs ADD COLUMN kind TEXT NOT NULL DEFAULT 'file'; ALTER TABLE docs ADD COLUMN offset INTEGER;")?;
            }
            if have != tokenizer {
                return other(format!("the index was built with {} matching; delete it to build one with {}", have.label(), tokenizer.label()));
            }
        }
        Ok(s)
    }

    /// Strings of unallocated space: one document per chunk, not tied to a file.
    pub(crate) fn add_unallocated(&self, volume_id: i64, chunks: &[(u64, String)]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut d = tx.prepare("INSERT INTO docs(file_id, volume_id, part, chars, truncated, kind, offset) VALUES (0, ?, ?, ?, 0, 'unalloc', ?)")?;
            let mut t = tx.prepare("INSERT INTO text(rowid, content) VALUES (?, ?)")?;
            for (offset, text) in chunks {
                d.execute(params![volume_id, format!("unallocated @ {offset:#x}"), text.chars().count() as i64, *offset as i64])?;
                t.execute(params![tx.last_insert_rowid(), text])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn delete_volume(&self, volume_id: i64) -> Result<()> {
        self.conn.execute("DELETE FROM text WHERE rowid IN (SELECT id FROM docs WHERE volume_id = ?)", [volume_id])?;
        self.conn.execute("DELETE FROM docs WHERE volume_id = ?", [volume_id])?;
        self.conn.execute("DELETE FROM volumes WHERE volume_id = ?", [volume_id])?;
        Ok(())
    }

    pub(crate) fn add(&self, rows: &[(i64, i64, text::Doc, bool)]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut d = tx.prepare("INSERT INTO docs(file_id, volume_id, part, chars, truncated) VALUES (?, ?, ?, ?, ?)")?;
            let mut t = tx.prepare("INSERT INTO text(rowid, content) VALUES (?, ?)")?;
            for (file_id, volume_id, doc, truncated) in rows {
                d.execute(params![file_id, volume_id, doc.part, doc.text.chars().count() as i64, truncated])?;
                t.execute(params![tx.last_insert_rowid(), doc.text])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

// ---------------------------------------------------------------- building

/// Which files that are not text get their readable strings indexed.
#[derive(Debug, Clone)]
pub struct StringsPlan {
    /// Shortest string kept.
    pub min_len: usize,
    /// Most bytes of strings kept per file.
    pub max_per_file: usize,
    /// Programs and libraries (exe, dll, sys, ...).
    pub programs: bool,
    /// Data files: registry hives, event logs, databases, memory and crash dumps, shortcuts, Prefetch.
    pub data_files: bool,
    /// Any other file that turns out not to be text.
    pub other_files: bool,
    /// Leave out the programs inside Windows and Program Files folders (system noise); data files there are kept.
    pub skip_os_programs: bool,
}

impl Default for StringsPlan {
    fn default() -> Self {
        // Everywhere by default: the examiner narrows it down (see `IndexOptions::exclude`), not the other way round.
        StringsPlan { min_len: 6, max_per_file: 1 << 20, programs: true, data_files: true, other_files: true, skip_os_programs: false }
    }
}

#[derive(Debug, Clone)]
pub struct IndexOptions {
    pub tokenizer: Tokenizer,
    pub include_deleted: bool,
    /// Files larger than this are not read (a fixed share of memory per worker is held while one is processed).
    pub max_file_bytes: u64,
    /// Most characters kept per document.
    pub max_text: usize,
    pub threads: Option<usize>,
    /// Index the strings of files that are not text (`None`: such files are skipped).
    pub strings: Option<StringsPlan>,
    /// Index the strings of the volume's unallocated space (a volume whose file system cannot be read is searched whole).
    pub unallocated: bool,
    /// Locations and files to leave out (see [`excluded`]); empty by default: everything is indexed.
    pub exclude: Vec<String>,
}

impl Default for IndexOptions {
    /// Looks everywhere for everything: deleted files, the strings of every non-text file, unallocated space.
    fn default() -> Self {
        IndexOptions { tokenizer: Tokenizer::Words, include_deleted: true, max_file_bytes: 64 << 20, max_text: 16 << 20, threads: None, strings: Some(StringsPlan::default()), unallocated: true, exclude: Vec::new() }
    }
}

/// Whether a path (as stored in the case, `/` separated) is left out by the exclusion patterns, matched without regard
/// to case. A pattern with `*` or `?` is a wildcard: against the whole path if it contains a `/`, else against the
/// file name (`*.dll`, `thumbs.db`, `~$*`). Any other pattern is a folder (or one file) by path from the volume root:
/// `Windows`, `Users/Public/Music`; it leaves out everything below it.
pub fn excluded(path: &str, patterns: &[String]) -> bool {
    let path = path.to_lowercase();
    let name = path.rsplit('/').next().unwrap_or(&path);
    patterns.iter().any(|p| {
        let p = p.trim().replace('\\', "/").to_lowercase();
        let p = p.trim_matches('/');
        if p.is_empty() {
            false
        } else if p.contains(['*', '?']) {
            glob(p, if p.contains('/') { &path } else { name })
        } else if p.contains('/') {
            path == p || path.strip_prefix(p).is_some_and(|r| r.starts_with('/'))
        } else {
            // A bare word is a top-level folder or file, or an exact file name anywhere.
            path == p || path.strip_prefix(p).is_some_and(|r| r.starts_with('/')) || name == p
        }
    })
}

fn glob(p: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (p.chars().collect(), s.chars().collect());
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

#[derive(Debug, Clone, Default)]
pub struct IndexReport {
    pub files_seen: usize,
    pub files_read: usize,
    pub docs: usize,
    pub text_bytes: u64,
    /// Unallocated space: bytes read, and chunks that had strings.
    pub unalloc_bytes: u64,
    pub unalloc_docs: usize,
    /// Files not indexed, by reason.
    pub skipped: BTreeMap<String, usize>,
    pub notes: Vec<String>,
    pub seconds: f64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Pictures, audio, video, archives, fonts, disk images: their strings are noise.
    Never,
    Program,
    Data,
}

const PROGRAM_EXT: &[&str] = &["exe", "dll", "sys", "drv", "ocx", "scr", "cpl", "efi", "msi", "msu", "cab", "mui", "mum", "cat", "pdb", "obj", "lib", "pyc", "pyd", "class", "so", "o", "node", "bin", "pri"];
const DATA_EXT: &[&str] = &["dat", "db", "sqlite", "sqlite3", "edb", "evtx", "evt", "dmp", "etl", "mdb", "accdb", "ldb", "blf", "regtrans-ms", "pf", "lnk", "hve", "log1", "log2", "sdb", "automaticdestinations-ms", "customdestinations-ms"];
const NEVER_EXT: &[&str] = &[
    "ttf", "otf", "woff", "woff2", "png", "jpg", "jpeg", "gif", "bmp", "ico", "tif", "tiff", "webp", "heic", "cr2", "nef", "psd", "mp3", "mp4", "m4a", "m4v", "avi", "mov", "mkv", "wav", "flac", "wma", "wmv", "ogg", "webm", "7z", "rar", "gz", "bz2", "xz", "zst", "iso",
    "vhd", "vhdx", "vmdk", "e01", "img", "nupkg", "wim", "esd", "swf", "raw", "dng", "arw", "jar",
];

/// What kind of file this name is, when its extension says it is not text; `None` for names that may be text.
fn binary_kind(name: &str) -> Option<Kind> {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
    let e = ext.as_str();
    if NEVER_EXT.contains(&e) {
        Some(Kind::Never)
    } else if PROGRAM_EXT.contains(&e) {
        Some(Kind::Program)
    } else if DATA_EXT.contains(&e) {
        Some(Kind::Data)
    } else {
        None
    }
}

fn in_os_folder(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    ["windows/", "program files/", "program files (x86)/", "programdata/microsoft/"].iter().any(|d| p.starts_with(d))
}

/// Collects a file's bytes up to a limit.
struct Capped {
    buf: Vec<u8>,
    max: usize,
}

impl Write for Capped {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.buf.len() + b.len() > self.max {
            return Err(io::Error::other("file larger than the limit"));
        }
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Worked {
    extraction: Option<Extraction>,
    error: Option<String>,
}

/// What an index file holds.
#[derive(Debug, Clone)]
pub struct IndexInfo {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub tokenizer: Tokenizer,
    pub created_at: String,
    pub docs: u64,
    pub text_chars: u64,
    pub volumes: Vec<IndexedVolume>,
}

#[derive(Debug, Clone)]
pub struct IndexedVolume {
    pub volume_id: i64,
    pub built_at: String,
    pub complete: bool,
    pub files_read: u64,
    pub docs: u64,
    pub text_bytes: u64,
    pub skipped: String,
    /// False when the index was built without deleted files: they cannot be found by searching it.
    pub with_deleted: bool,
}

/// Describe the case's index, or `None` when it has none. An index of another case is an error.
pub fn info(case: &Case) -> Result<Option<IndexInfo>> {
    let path = index_path(case.path());
    if !path.exists() {
        return Ok(None);
    }
    let (s, tokenizer) = Store::open_read(&path, &case.case_id()?)?;
    let docs: i64 = s.conn.query_row("SELECT COUNT(*) FROM docs", [], |r| r.get(0))?;
    let chars: i64 = s.conn.query_row("SELECT COALESCE(SUM(chars), 0) FROM docs", [], |r| r.get(0))?;
    let mut st = s.conn.prepare("SELECT volume_id, built_at, complete, files_read, docs, text_bytes, skipped, options FROM volumes ORDER BY volume_id")?;
    let volumes = st
        .query_map([], |r| {
            let options: String = r.get(7)?;
            Ok(IndexedVolume {
                volume_id: r.get(0)?,
                built_at: r.get(1)?,
                complete: r.get::<_, i64>(2)? != 0,
                files_read: r.get::<_, i64>(3)? as u64,
                docs: r.get::<_, i64>(4)? as u64,
                text_bytes: r.get::<_, i64>(5)? as u64,
                skipped: r.get(6)?,
                with_deleted: options.contains("deleted files true"),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let size_bytes = std::fs::metadata(&path)?.len() + std::fs::metadata(path.with_extension("hfsindex-wal")).map(|m| m.len()).unwrap_or(0);
    Ok(Some(IndexInfo { path, size_bytes, tokenizer, created_at: s.meta("created_at").unwrap_or_default(), docs: docs as u64, text_chars: chars as u64, volumes }))
}

/// Delete the case's index file; false if there was none.
pub fn delete(case: &Case) -> Result<bool> {
    let path = index_path(case.path());
    if !path.exists() {
        return Ok(false);
    }
    for ext in ["hfsindex", "hfsindex-wal", "hfsindex-shm"] {
        let p = path.with_extension(ext);
        if p.exists() {
            std::fs::remove_file(p)?;
        }
    }
    case.log("index-delete", &format!("{} deleted", path.display()))?;
    Ok(true)
}

/// Build (or rebuild) the index for the given volumes `(evidence id, partition)`. The volumes' earlier index entries
/// are replaced; other volumes' are kept. A stop leaves what was stored (marked incomplete) and is searchable.
pub fn build(case: &mut Case, targets: &[(i64, usize)], o: &IndexOptions, progress: &mut dyn FnMut(Progress)) -> Result<IndexReport> {
    let started = std::time::Instant::now();
    if targets.is_empty() {
        return other("no volumes to index");
    }
    let case_id = case.case_id()?;
    let path = index_path(case.path());
    let store = Store::open_write(&path, &case_id, o.tokenizer)?;
    let strings_note = match &o.strings {
        Some(p) => format!(", strings of {} (min {} chars){}", [(p.programs, "programs"), (p.data_files, "data files"), (p.other_files, "other files")].iter().filter(|x| x.0).map(|x| x.1).collect::<Vec<_>>().join(" + "), p.min_len, if p.skip_os_programs { ", not OS programs" } else { "" }),
        None => String::new(),
    };
    case.log(
        "index-start",
        &format!("{} volume(s), {} matching{}, files up to {} MB{strings_note}{} -> {}", targets.len(), o.tokenizer.label(), if o.include_deleted { ", with deleted files" } else { "" }, o.max_file_bytes >> 20, if o.unallocated { ", unallocated space" } else { "" }, path.display()),
    )?;
    let mut report = IndexReport::default();
    let mut limits = Limits { max_text: o.max_text, ..Default::default() };
    if let Some(p) = o.strings.as_ref().filter(|p| p.other_files) {
        limits.strings = Some(text::StringsOptions { min_len: p.min_len, max_bytes: p.max_per_file });
    }
    let outcome = (|| -> Result<()> {
        for (vi, (evidence_id, part)) in targets.iter().enumerate() {
            let row = case.evidence_by_id(*evidence_id)?;
            let vol = pick_volume(case, *evidence_id, Some(*part))?;
            progress(Progress::Note(&format!("volume {} of {}: {} partition {}", vi + 1, targets.len(), row.label, vol.idx)));
            store.delete_volume(vol.id)?;
            let ev = open_image(&row)?;
            let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
            let mounted = ev.mount(partition);
            let fs = match mounted {
                Ok(f) => Some(f),
                Err(e) if o.unallocated => {
                    report.notes.push(format!("{} partition {}: file system not readable ({e}); its whole partition is searched as unallocated space", row.label, vol.idx));
                    None
                }
                Err(e) => return Err(e.into()),
            };
            let (mut vol_files, mut vol_docs, mut vol_bytes) = (0usize, 0usize, 0u64);
            let mut vol_skipped: BTreeMap<String, usize> = BTreeMap::new();
            let mut unalloc_note = String::new();
            let mut file_result: io::Result<()> = Ok(());
            if let Some(fs) = &fs {
                let (ids, entries): (Vec<i64>, Vec<_>) = case.load_entries(vol.id)?.into_iter().unzip();
                let mut planned = pscan::plan(&entries, o.include_deleted, None, false);
                if !o.exclude.is_empty() {
                    let before = planned.len();
                    planned.retain(|p| !excluded(&entries[p.entry].path, &o.exclude));
                    if before > planned.len() {
                        vol_skipped.insert("left out by your exclusions".into(), before - planned.len());
                    }
                }
                let items: Vec<pscan::ScanItem> = planned.iter().map(|p| p.item.clone()).collect();
                let os_records: std::collections::HashSet<u64> = entries.iter().filter(|e| in_os_folder(&e.path)).map(|e| e.record).collect();
                let threads = o.threads.unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get()));
                let handle = cancel_handle();
                let stop = move || handle.as_ref().is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed));
                let mut batch: Vec<(i64, i64, text::Doc, bool)> = Vec::new();
                let mut batch_bytes = 0usize;
                let total = items.len();
                let mut done = 0usize;
                let plan = o.strings.clone();
                let work = |fs: &dyn hfs_fs::FileSystem, it: &pscan::ScanItem, stop: &(dyn Fn() -> bool + Sync)| -> io::Result<Worked> {
                    if it.size == 0 {
                        return Ok(Worked { extraction: Some(Extraction::Skipped(text::Skip::Empty)), error: None });
                    }
                    // Files whose extension says they are not text are read only when their strings were asked for.
                    let mut only_strings = None;
                    if let Some(kind) = binary_kind(&it.name) {
                        let want = plan.as_ref().is_some_and(|p| match kind {
                            Kind::Never => false,
                            Kind::Program => p.programs && !(p.skip_os_programs && os_records.contains(&it.record)),
                            Kind::Data => p.data_files,
                        });
                        if !want {
                            return Ok(Worked { extraction: Some(Extraction::Skipped(text::Skip::Binary)), error: None });
                        }
                        only_strings = plan.as_ref().map(|p| text::StringsOptions { min_len: p.min_len, max_bytes: p.max_per_file });
                    }
                    let mut cap = Capped { buf: Vec::with_capacity((it.size as usize).min(1 << 20)), max: o.max_file_bytes as usize };
                    struct Poll<'a, 'b>(&'a mut Capped, &'b (dyn Fn() -> bool + Sync));
                    impl Write for Poll<'_, '_> {
                        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                            if (self.1)() {
                                return Err(pscan::stopped());
                            }
                            self.0.write(b)
                        }
                        fn flush(&mut self) -> io::Result<()> {
                            Ok(())
                        }
                    }
                    match fs.copy_stream_to(it.record, &it.stream, &mut Poll(&mut cap, stop)) {
                        Ok(_) => {}
                        Err(e) if pscan::is_stopped(&e) => return Err(e),
                        Err(e) => return Ok(Worked { extraction: None, error: Some(e.to_string()) }),
                    }
                    let extraction = match only_strings {
                        Some(so) => {
                            let t = text::strings(&cap.buf, &so);
                            if t.trim().is_empty() {
                                Extraction::Skipped(text::Skip::Binary)
                            } else {
                                Extraction::Docs { docs: vec![text::Doc { part: "<strings>".into(), text: t }], truncated: false, notes: Vec::new() }
                            }
                        }
                        None => text::extract(&it.name, &cap.buf, &limits),
                    };
                    Ok(Worked { extraction: Some(extraction), error: None })
                };
                let res = pscan::map_stoppable(fs.as_ref(), &items, threads, Some(o.max_file_bytes), &stop, &work, &mut |i, _it, r| {
                    check_cancel()?;
                    done += 1;
                    report.files_seen += 1;
                    let entry = &entries[planned[i].entry];
                    match r {
                        None => *vol_skipped.entry("too large".into()).or_default() += 1,
                        Some(Err(e)) => {
                            if pscan::is_stopped(&e) {
                                return Err(e);
                            }
                            *vol_skipped.entry("unreadable".into()).or_default() += 1;
                        }
                        Some(Ok(w)) => {
                            if w.error.is_some() {
                                *vol_skipped.entry("unreadable".into()).or_default() += 1;
                                if report.notes.len() < 10 {
                                    report.notes.push(format!("{}: {}", entry.path, w.error.unwrap_or_default()));
                                }
                            }
                            match w.extraction {
                                Some(Extraction::Skipped(s)) => *vol_skipped.entry(s.label().to_string()).or_default() += 1,
                                Some(Extraction::Docs { docs, truncated, notes }) => {
                                    vol_files += 1;
                                    for n in notes {
                                        if report.notes.len() < 10 {
                                            report.notes.push(format!("{}: {n}", entry.path));
                                        }
                                    }
                                    for d in docs {
                                        batch_bytes += d.text.len();
                                        vol_bytes += d.text.len() as u64;
                                        vol_docs += 1;
                                        batch.push((ids[planned[i].entry], vol.id, d, truncated));
                                    }
                                }
                                None => {}
                            }
                        }
                    }
                    if batch.len() >= 5000 || batch_bytes >= 64 << 20 {
                        store.add(&batch).map_err(|e| io::Error::other(e.to_string()))?;
                        batch.clear();
                        batch_bytes = 0;
                    }
                    if done.is_multiple_of(200) {
                        progress(Progress::Scanning { done, total });
                    }
                    Ok(())
                });
                store.add(&batch)?;
                file_result = res;
            }
            // Unallocated space: strings of each chunk that holds any.
            let mut unalloc_result: Result<()> = Ok(());
            if o.unallocated && file_result.is_ok() {
                let plan = o.strings.clone().unwrap_or_default();
                let so = text::StringsOptions { min_len: plan.min_len, max_bytes: plan.max_per_file.min(2 << 20) };
                let extents = match &fs {
                    Some(f) => f.unallocated()?,
                    None => vec![hfs_fs::Extent { start: 0, len: partition.size() }],
                };
                let total: u64 = extents.iter().map(|e| e.len).sum();
                let image = ev.volume_image(partition);
                let (mut done_bytes, mut chunks): (u64, Vec<(u64, String)>) = (0, Vec::new());
                const CHUNK: u64 = 4 << 20;
                let mut buf = vec![0u8; CHUNK as usize];
                unalloc_result = (|| -> Result<()> {
                    for e in &extents {
                        let mut off = e.start;
                        let end = e.start + e.len;
                        while off < end {
                            check_cancel()?;
                            let n = CHUNK.min(end - off) as usize;
                            if hfs_image::ImageSource::read_exact_at(image.as_ref(), off, &mut buf[..n]).is_err() {
                                report.notes.push(format!("unallocated space at {off:#x} could not be read"));
                            } else if buf[..n].iter().any(|&b| b != 0) {
                                let t = text::strings(&buf[..n], &so);
                                if !t.trim().is_empty() {
                                    vol_bytes += t.len() as u64;
                                    report.unalloc_docs += 1;
                                    chunks.push((off, t));
                                    if chunks.len() >= 200 {
                                        store.add_unallocated(vol.id, &chunks)?;
                                        chunks.clear();
                                    }
                                }
                            }
                            done_bytes += n as u64;
                            off += n as u64;
                            progress(Progress::Carving { done: done_bytes, total });
                        }
                    }
                    store.add_unallocated(vol.id, &chunks)?;
                    Ok(())
                })();
                report.unalloc_bytes += done_bytes;
                unalloc_note = format!("; unallocated space: {} read, {} chunk(s) with strings", fmt_bytes(done_bytes), report.unalloc_docs);
            }
            let complete = file_result.is_ok() && unalloc_result.is_ok();
            let skipped_text = vol_skipped.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n");
            store.conn.execute(
                "INSERT OR REPLACE INTO volumes(volume_id, built_at, complete, files_read, docs, text_bytes, skipped, options) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    vol.id,
                    now_utc(),
                    complete,
                    vol_files as i64,
                    (vol_docs + report.unalloc_docs) as i64,
                    vol_bytes as i64,
                    skipped_text,
                    format!("{}; deleted files {}; files up to {} MB{strings_note}{unalloc_note}", o.tokenizer.key(), o.include_deleted, o.max_file_bytes >> 20)
                ],
            )?;
            report.files_read += vol_files;
            report.docs += vol_docs;
            report.text_bytes += vol_bytes;
            for (k, v) in vol_skipped {
                *report.skipped.entry(k).or_default() += v;
            }
            file_result?;
            unalloc_result?;
        }
        progress(Progress::Note("optimising the index"));
        store.conn.execute("INSERT INTO text(text) VALUES ('optimize')", [])?;
        Ok(())
    })();
    let _ = store.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    report.seconds = started.elapsed().as_secs_f64();
    let skipped = report.skipped.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ");
    match &outcome {
        Ok(()) => case.log(
            "index",
            &format!(
                "{} file(s) seen, {} with text, {} document(s), {:.1} MB of text in {:.1}s; unallocated space: {} chunk(s) with strings from {}; not indexed: {skipped}",
                report.files_seen,
                report.files_read,
                report.docs,
                report.text_bytes as f64 / 1_048_576.0,
                report.seconds,
                report.unalloc_docs,
                fmt_bytes(report.unalloc_bytes)
            ),
        )?,
        Err(e) => case.log("index-stopped", &format!("stopped: {e}; {} document(s) stored, the volume being indexed is marked incomplete", report.docs + report.unalloc_docs))?,
    }
    outcome?;
    Ok(report)
}

fn fmt_bytes(n: u64) -> String {
    if n >= 1 << 30 {
        format!("{:.1} GB", n as f64 / (1u64 << 30) as f64)
    } else {
        format!("{:.1} MB", n as f64 / (1u64 << 20) as f64)
    }
}

// ---------------------------------------------------------------- searching

/// Turn what a person types into an FTS5 query: words are ANDed; `"quoted words"` are a phrase; `OR`, `AND`, `NOT`
/// (capitals) and parentheses combine; a trailing `*` matches any ending (whole-word indexes only). Anything else
/// (punctuation, FTS5 syntax characters) is treated as text, so no query can be malformed by what it contains.
pub fn translate_query(user: &str, tokenizer: Tokenizer) -> std::result::Result<String, String> {
    let chars: Vec<char> = user.chars().collect();
    let (mut out, mut i, mut terms) = (Vec::<String>::new(), 0usize, 0usize);
    let quote = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
    let check_len = |text: &str| -> std::result::Result<(), String> {
        if tokenizer == Tokenizer::Substring && text.chars().filter(|c| c.is_alphanumeric()).count() < 3 && !text.trim().is_empty() {
            return Err(format!("\"{text}\" is too short for a substring index: use at least 3 letters or digits"));
        }
        Ok(())
    };
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '(' || c == ')' {
            out.push(c.to_string());
            i += 1;
        } else if c == '"' {
            let start = i + 1;
            let mut j = start;
            while j < chars.len() && chars[j] != '"' {
                j += 1;
            }
            let phrase: String = chars[start..j].iter().collect();
            if !phrase.trim().is_empty() {
                check_len(&phrase)?;
                out.push(quote(phrase.trim()));
                terms += 1;
            }
            i = (j + 1).min(chars.len());
        } else {
            let start = i;
            while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '(' && chars[i] != ')' && chars[i] != '"' {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            match word.as_str() {
                "AND" | "OR" | "NOT" => out.push(word),
                _ => {
                    let (body, prefix) = match word.strip_suffix('*') {
                        Some(b) if tokenizer == Tokenizer::Words && !b.is_empty() => (b.to_string(), true),
                        Some(b) => (b.to_string(), false),
                        None => (word.clone(), false),
                    };
                    if body.chars().any(|c| c.is_alphanumeric()) {
                        check_len(&body)?;
                        out.push(format!("{}{}", quote(&body), if prefix { "*" } else { "" }));
                        terms += 1;
                    }
                }
            }
        }
    }
    if terms == 0 {
        return Err("type at least one word to search for".into());
    }
    Ok(out.join(" "))
}

#[derive(Debug, Clone)]
pub struct IndexHit {
    pub file_id: i64,
    /// Strings of unallocated space rather than a file: `file_id` is 0 and `offset` is where the chunk starts in the volume.
    pub unallocated: bool,
    pub offset: Option<u64>,
    pub volume_id: i64,
    pub path: String,
    pub deleted: bool,
    pub part: String,
    /// Text around the match; the matched words are between [`MARK_START`] and [`MARK_END`].
    pub snippet: String,
    /// Lower is better.
    pub rank: f64,
}

#[derive(Debug, Clone, Default)]
pub struct SearchResult {
    pub hits: Vec<IndexHit>,
    /// All matching documents (more than `hits` when the limit cut the list).
    pub total: u64,
    pub fts_query: String,
}

#[derive(Debug, Clone)]
pub struct SearchOptions {
    pub limit: usize,
    /// Only documents of this volume.
    pub volume_id: Option<i64>,
    /// Words of text on each side of a match in the snippet.
    pub snippet_words: usize,
}

impl Default for SearchOptions {
    fn default() -> Self {
        SearchOptions { limit: 5000, volume_id: None, snippet_words: 24 }
    }
}

/// Search the case's index. `query` is what a person types (see [`translate_query`]).
pub fn search(case: &Case, query: &str, o: &SearchOptions) -> Result<SearchResult> {
    let path = index_path(case.path());
    if !path.exists() {
        return other("this case has no index yet: build one first");
    }
    let (store, tokenizer) = Store::open_read(&path, &case.case_id()?)?;
    let fts = translate_query(query, tokenizer).map_err(Error::Other)?;
    let vol = o.volume_id.map(|v| format!(" AND d.volume_id = {v}")).unwrap_or_default();
    let total: i64 = store
        .conn
        .query_row(&format!("SELECT COUNT(*) FROM text t JOIN docs d ON d.id = t.rowid WHERE text MATCH ?1{vol}"), [&fts], |r| r.get(0))
        .map_err(|e| Error::Other(format!("the query could not be run ({e}); check quotes and parentheses")))?;
    let mut st = store.conn.prepare(&format!(
        "SELECT d.file_id, d.volume_id, d.part, snippet(text, 0, '{MARK_START}', '{MARK_END}', ' ... ', {}), bm25(text), d.kind, d.offset FROM text t JOIN docs d ON d.id = t.rowid WHERE text MATCH ?1{vol} ORDER BY bm25(text) LIMIT {}",
        o.snippet_words.clamp(4, 60),
        o.limit
    ))?;
    let mut rows: Vec<(i64, i64, String, String, f64, String, Option<i64>)> = Vec::new();
    for r in st.query_map([&fts], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))? {
        rows.push(r?);
    }
    // Paths come from the case, in batches.
    let mut info: BTreeMap<i64, (String, bool)> = BTreeMap::new();
    let ids: Vec<i64> = rows.iter().filter(|r| r.5 == "file").map(|r| r.0).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    for chunk in ids.chunks(400) {
        let list = chunk.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
        let t = query_values(case.path(), &format!("SELECT id, path, deleted FROM files WHERE id IN ({list})"), &[])?;
        for r in t.rows {
            if let (SqlValue::Integer(id), SqlValue::Text(p), SqlValue::Integer(d)) = (&r[0], &r[1], &r[2]) {
                info.insert(*id, (p.clone(), *d != 0));
            }
        }
    }
    let hits = rows
        .into_iter()
        .map(|(file_id, volume_id, part, snippet, rank, kind, offset)| {
            let unallocated = kind == "unalloc";
            let (path, deleted) = if unallocated { ("(unallocated space)".to_string(), false) } else { info.get(&file_id).cloned().unwrap_or_else(|| ("(file no longer in the case)".to_string(), false)) };
            IndexHit { file_id, unallocated, offset: offset.map(|o| o as u64), volume_id, path, deleted, part, snippet: snippet.replace(['\r', '\n'], " "), rank }
        })
        .collect();
    Ok(SearchResult { hits, total: total as u64, fts_query: fts })
}

/// Run each keyword of a list as its own query; the result is the hits of every keyword (a hit lists the keyword it
/// belongs to) and the number of matching documents per keyword. Keywords that cannot be turned into a query are
/// reported in `problems`.
/// Hits of every keyword (with the keyword's position), documents matched per keyword, and keywords that could not be searched.
pub type ListResult = (Vec<(usize, IndexHit)>, Vec<(String, u64)>, Vec<String>);

pub fn search_list(case: &Case, terms: &[String], o: &SearchOptions) -> Result<ListResult> {
    let mut hits = Vec::new();
    let mut counts = Vec::new();
    let mut problems = Vec::new();
    for (i, t) in terms.iter().enumerate() {
        match search(case, t, o) {
            Ok(r) => {
                counts.push((t.clone(), r.total));
                hits.extend(r.hits.into_iter().map(|h| (i, h)));
            }
            Err(e) => {
                counts.push((t.clone(), 0));
                problems.push(format!("{t}: {e}"));
            }
        }
    }
    Ok((hits, counts, problems))
}

/// Bookmark the files in a list of hits: one bookmark per file, in a folder named after the query, with the number of
/// matching documents in the comment. Files bookmarked for this query before are not bookmarked twice.
pub fn bookmark_hits(case: &mut Case, query: &str, hits: &[IndexHit]) -> Result<usize> {
    let mut per_file: BTreeMap<i64, (String, usize)> = BTreeMap::new();
    for h in hits.iter().filter(|h| !h.unallocated) {
        let e = per_file.entry(h.file_id).or_insert_with(|| (h.path.clone(), 0));
        e.1 += 1;
    }
    let q: String = query.chars().take(40).collect();
    let folder = format!("Index search: {q}");
    let at = now_utc();
    let tx = case.conn.transaction()?;
    let mut added = 0;
    {
        let mut exists = tx.prepare("SELECT 1 FROM bookmarks WHERE file_id = ? AND folder = ?")?;
        let mut ins = tx.prepare("INSERT INTO bookmarks(file_id, folder, path, comment, created_at) VALUES (?, ?, ?, ?, ?)")?;
        for (file_id, (path, n)) in per_file {
            if exists.exists(params![file_id, folder])? {
                continue;
            }
            ins.execute(params![file_id, folder, path, format!("index query \"{query}\": {n} matching document(s)"), at])?;
            added += 1;
        }
    }
    tx.commit()?;
    case.log("index-bookmark", &format!("query \"{query}\": {added} bookmark(s) in \"{folder}\""))?;
    Ok(added)
}
