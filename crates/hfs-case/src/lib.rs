//! The case database: a single SQLite file recording the evidence added to a case, every file found in
//! it, hash and signature results, the NTFS change journal, bookmarks and an audit log.
//!
//! The file can be queried with any SQLite tool (see `schema.sql`); [`query_readonly`] runs SQL against it
//! without any possibility of changing it.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use hfs_fs::time::{format_utc, Zone};
use hfs_fs::usn::UsnRecord;
use hfs_fs::{Entry, StreamInfo};
use hfs_process::scan::Outcome;
use hfs_process::Evidence;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};

pub mod entropy;

/// Keep a command-line child from opening its own console window (the GUI has no console of its own).
pub fn no_window(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}
pub mod events;
pub mod artifacts;
mod activities;
mod cloud;
pub mod ntfslog;
mod jumplists;
mod recycle;
mod thumbcache;
pub mod bookmark_edit;
pub mod timemarks;
pub mod case_notes;
pub mod timeline_extra;
pub mod export;
pub mod eztools;
pub mod hashsets;
pub mod index;
pub mod keyword;
pub mod flags;
pub mod gps;
pub mod keywords;
pub mod mail;
pub mod metadata;
pub mod zone;
pub mod av;
pub mod ops;
pub mod vss;
pub mod report;
pub mod report_doc;
pub mod kape;
mod prefetch;
mod tasks;
mod browser;
pub mod casetype;
pub mod triage;
pub mod timestomp;
pub mod history;
mod ie;

/// A SQLite value (null, integer, real, text or blob), used for query parameters and results.
pub use rusqlite::types::Value as SqlValue;

pub const SCHEMA_VERSION: i32 = 20;
const SCHEMA: &str = include_str!("schema.sql");
/// Schema 1 -> 2: a time zone per evidence item, and the raw local times of floating (FAT) entries. A version 1
/// case read its FAT times as UTC, so its stored times are exactly the raw wall-clock values and the evidence
/// zone is UTC.
const MIGRATE_1_TO_2: &str = "
ALTER TABLE evidence ADD COLUMN tz TEXT NOT NULL DEFAULT 'UTC';
CREATE TABLE floating_times (
    file_id  INTEGER PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE,
    created  INTEGER,
    modified INTEGER,
    accessed INTEGER
);
INSERT INTO floating_times(file_id, created, modified, accessed)
    SELECT f.id, f.created, f.modified, f.accessed FROM files f JOIN volumes v ON v.id = f.volume_id WHERE v.fs LIKE 'FAT%';
PRAGMA user_version = 2;";
/// Schema 2 -> 3: the files found by carving.
const MIGRATE_2_TO_3: &str = "
CREATE TABLE carved (
    id        INTEGER PRIMARY KEY,
    volume_id INTEGER NOT NULL REFERENCES volumes(id) ON DELETE CASCADE,
    offset    INTEGER NOT NULL,
    length    INTEGER NOT NULL,
    ext       TEXT    NOT NULL,
    kind      TEXT    NOT NULL,
    md5       TEXT    NOT NULL,
    sha1      TEXT    NOT NULL,
    sha256    TEXT    NOT NULL,
    entropy   REAL    NOT NULL,
    known     INTEGER,
    carved_at TEXT    NOT NULL,
    UNIQUE (volume_id, offset)
);
CREATE INDEX carved_md5 ON carved (md5);
CREATE INDEX carved_sha256 ON carved (sha256);
PRAGMA user_version = 3;";
/// Schema 3 -> 4: each audit-log row carries a hash chained to the row before it (see [`Case::verify_log`]);
/// the existing rows are chained right after this runs.
const MIGRATE_3_TO_4: &str = "
ALTER TABLE log ADD COLUMN chain TEXT;
PRAGMA user_version = 4;";
const MIGRATE_4_TO_5: &str = "
CREATE TABLE entropy_tests (
    id            INTEGER PRIMARY KEY,
    volume_id     INTEGER NOT NULL REFERENCES volumes(id) ON DELETE CASCADE,
    file_id       INTEGER REFERENCES files(id) ON DELETE CASCADE,   -- NULL: the whole volume, tested raw
    bytes         INTEGER NOT NULL,   -- bytes examined
    total_bytes   INTEGER NOT NULL,   -- size of the file or volume (larger than `bytes` when a volume was sampled)
    entropy       REAL    NOT NULL,   -- bits per byte
    chi_p         REAL    NOT NULL,   -- chi-square p-value against uniform bytes (random data: anywhere in 0..1)
    serial        REAL    NOT NULL,   -- serial correlation (random data: about 0)
    pi_error      REAL,               -- Monte Carlo pi error in percent
    blocks        INTEGER NOT NULL,   -- whole 64 KiB blocks examined
    random_blocks INTEGER NOT NULL,   -- of which random-looking
    verdict       TEXT    NOT NULL,   -- encrypted | not-uniform | known-format | structured | blank | too-small
    confidence    TEXT    NOT NULL,   -- low | medium | high: how much data the verdict rests on
    format        TEXT,               -- recognised file format, if any
    profile       TEXT,               -- up to 64 comma-separated block entropies, in order
    notes         TEXT,
    tested_at     TEXT    NOT NULL
);
CREATE UNIQUE INDEX entropy_file ON entropy_tests (file_id) WHERE file_id IS NOT NULL;
CREATE UNIQUE INDEX entropy_volume ON entropy_tests (volume_id) WHERE file_id IS NULL;
CREATE INDEX entropy_verdict ON entropy_tests (verdict);
PRAGMA user_version = 5;";
/// The part of schema.sql that makes a case of version `v - 1` into version `v`: the text after the `-- @@v<v>` marker
/// line up to the next marker (or the end), plus the version pragma.
fn migration_to(v: i32) -> String {
    let start = format!("-- @@v{v}");
    let text = SCHEMA.split(&start).nth(1).and_then(|t| t.split_once('\n')).map_or("", |(_, rest)| rest);
    let text = text.split("-- @@v").next().unwrap_or(text);
    format!("{text}\nPRAGMA user_version = {v};")
}
/// The chain value that precedes the first log row.
const CHAIN_GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// SQLite page cache per connection. (Measured: raising it from the default 2 MB did not speed up bulk loads.)
pub const DEFAULT_CACHE_MB: i64 = 64;
/// Rows per transaction when storing scan results. On a slow disk the cost is dominated by each commit's
/// journal writes: 120,000 hash rows took 218 s in batches of 2,000 and 19.6 s in batches of 25,000.
pub const SCAN_BATCH: usize = 25_000;
/// Tables created by scripts always start with this, so they can never replace the case's own tables.
pub const SCRIPT_TABLE_PREFIX: &str = "x_";

#[derive(Debug)]
pub enum Error {
    Db(rusqlite::Error),
    Io(io::Error),
    Other(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Db(e) => write!(f, "{e}"),
            Error::Io(e) => write!(f, "{e}"),
            Error::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Db(e)
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn other<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Other(msg.into()))
}

/// Current time as `YYYY-MM-DD HH:MM:SS` (UTC).
pub fn now_utc() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    format_utc(secs)
}

/// A stored time as an instant: a floating wall-clock time is read in `zone`, anything else is already UTC.
fn instant(zone: &Zone, time: Option<i64>, floating: bool) -> Option<i64> {
    time.map(|t| if floating { zone.wall_to_unix(t) } else { t })
}

/// SQL helpers available in every query: `hfs_local_time(unix_seconds, zone)` is the zone's wall clock as
/// `YYYY-MM-DD HH:MM:SS` (NULL for a NULL time; an unknown zone is an error), e.g.
/// `SELECT hfs_local_time(f.modified, e.tz) FROM files f JOIN volumes v ON v.id = f.volume_id JOIN evidence e ON e.id = v.evidence_id`.
fn register_functions(conn: &Connection) -> rusqlite::Result<()> {
    use rusqlite::functions::FunctionFlags;
    let zones: std::sync::Mutex<HashMap<String, Zone>> = std::sync::Mutex::new(HashMap::new());
    conn.create_scalar_function("hfs_local_time", 2, FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC, move |ctx| {
        let Some(unix) = ctx.get::<Option<i64>>(0)? else { return Ok(None) };
        let name: String = ctx.get(1)?;
        let mut cache = zones.lock().map_err(|_| rusqlite::Error::UserFunctionError("zone cache poisoned".into()))?;
        if !cache.contains_key(&name) {
            let z = Zone::parse(&name).map_err(|e| rusqlite::Error::UserFunctionError(e.into()))?;
            cache.insert(name.clone(), z);
        }
        Ok(Some(cache[&name].format(unix)))
    })
}

fn normalise_path(p: &str) -> String {
    p.replace('\\', "/").trim_matches('/').to_string()
}

#[derive(Debug, Clone)]
pub struct EvidenceRow {
    pub id: i64,
    pub label: String,
    pub path: String,
    pub format: String,
    pub size_bytes: u64,
    pub stored_md5: Option<String>,
    pub stored_sha1: Option<String>,
    pub computed_md5: Option<String>,
    pub computed_sha1: Option<String>,
    /// `None` = never verified, `Some(true)` = every stored hash matched.
    pub hash_verified: Option<bool>,
    pub added_at: String,
    /// IANA name of the evidence's time zone (`UTC` unless set).
    pub tz: String,
    /// Set when the item was removed from the case (soft removal: nothing is deleted).
    pub removed: Option<Removal>,
}

/// Who removed an evidence item, when and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    pub at: String,
    pub reason: String,
    pub by: String,
}

/// A carved file about to be stored.
#[derive(Debug, Clone)]
pub struct NewCarved {
    /// Offset from the volume's first byte.
    pub offset: u64,
    pub length: u64,
    pub ext: String,
    pub kind: String,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub entropy: f64,
    pub known: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct CarvedRow {
    pub id: i64,
    pub volume_id: i64,
    pub offset: u64,
    pub length: u64,
    pub ext: String,
    pub kind: String,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub entropy: f64,
    pub known: Option<bool>,
    pub carved_at: String,
}

#[derive(Debug, Clone)]
pub struct VolumeRow {
    pub id: i64,
    pub evidence_id: i64,
    pub idx: usize,
    pub scheme: String,
    pub start_lba: u64,
    pub sectors: u64,
    pub kind: String,
    pub label: String,
    pub fs: String,
    pub file_count: Option<u64>,
    pub ingested_at: Option<String>,
}

/// Result of [`Case::verify_log`].
#[derive(Debug, Clone)]
pub struct LogCheck {
    /// Rows that verified before the first problem (all rows when intact).
    pub rows: u64,
    /// Chain value after the last verified row.
    pub head: String,
    /// The first row that fails, with why.
    pub broken_at: Option<(i64, String)>,
}

fn chain_hash(prev: &str, id: i64, at: &str, action: &str, detail: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    // Length-prefixed fields, so no choice of text can make two different rows hash alike.
    for f in [id.to_string().as_str(), at, action, detail] {
        h.update((f.len() as u64).to_le_bytes());
        h.update(f.as_bytes());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone)]
pub struct LogRow {
    pub at: String,
    pub action: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct BookmarkRow {
    pub id: i64,
    pub folder: String,
    pub path: Option<String>,
    pub comment: String,
    pub created_at: String,
    /// Label of the evidence the bookmarked file lives in, if the file row still exists (for a timeline row: its volume).
    pub evidence: Option<String>,
    /// Set for a bookmarked timeline row: what it was when it was bookmarked.
    pub item: Option<BookmarkItemRow>,
    /// The flag (`Follow up`, `Interesting`, ...), empty when not flagged.
    pub flag: String,
    /// `selection`, `metadata`, `keyword`, or empty for the whole item.
    pub what: String,
    /// The selected text or bytes, the metadata or the hit with its context.
    pub excerpt: Option<String>,
    pub offset: Option<i64>,
    pub length: Option<i64>,
}

/// The snapshot kept with a bookmarked timeline row.
#[derive(Debug, Clone)]
pub struct BookmarkItemRow {
    /// `file`, `journal`, `artifact` or `event`.
    pub kind: String,
    pub volume_id: Option<i64>,
    /// Unix seconds, UTC; none for an artifact that has no time.
    pub time: Option<i64>,
    pub category: String,
    pub source: String,
    pub name: String,
    pub detail: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    pub evidence: u64,
    pub volumes: u64,
    pub files: u64,
    pub folders: u64,
    pub deleted: u64,
    pub streams: u64,
    pub hashed: u64,
    pub hash_errors: u64,
    pub known: u64,
    pub usn_records: u64,
    pub bookmarks: u64,
}

/// One hash/signature result to store.
#[derive(Debug, Clone)]
pub struct ScanRow {
    pub file_id: i64,
    /// Empty for the file's main data.
    pub stream: String,
    pub status: String,
    pub sig_type: Option<String>,
    pub expected_type: Option<String>,
    pub md5: Option<String>,
    pub sha1: Option<String>,
    pub sha256: Option<String>,
    pub entropy: Option<f64>,
    pub error: Option<String>,
    pub known: Option<bool>,
}

impl ScanRow {
    pub fn from_outcome(file_id: i64, stream: &str, outcome: &Outcome, known: Option<bool>) -> Self {
        let mut row = ScanRow {
            file_id,
            stream: stream.to_string(),
            status: String::new(),
            sig_type: None,
            expected_type: None,
            md5: None,
            sha1: None,
            sha256: None,
            entropy: None,
            error: None,
            known,
        };
        match outcome {
            Outcome::Skipped => row.status = "Skipped".into(),
            Outcome::Failed(msg) => {
                row.status = "ERROR".into();
                row.error = Some(msg.clone());
            }
            Outcome::Done(s) => {
                row.status = s.sig.status.to_string();
                row.sig_type = Some(s.sig.detected.clone());
                row.expected_type = s.sig.expected.map(str::to_string);
                row.md5 = Some(s.md5.clone());
                row.sha1 = Some(s.sha1.clone());
                row.sha256 = Some(s.sha256.clone());
                row.entropy = Some(s.entropy);
            }
        }
        row
    }
}

/// One change-journal record with its resolved parent folder.
pub struct UsnRow<'a> {
    pub record: &'a UsnRecord,
    pub parent_path: String,
    /// False when an ancestor folder could no longer be named.
    pub complete: bool,
}

pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

pub struct Case {
    conn: Connection,
    path: PathBuf,
}

fn bool_from(v: Option<i64>) -> Option<bool> {
    v.map(|x| x != 0)
}

impl Case {
    /// Create a new, empty case. Refuses to overwrite an existing file.
    pub fn create(path: &Path, name: &str, examiner: &str) -> Result<Self> {
        if path.exists() {
            return other(format!("{} already exists; refusing to overwrite it", path.display()));
        }
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        conn.execute_batch(&format!("BEGIN;\n{SCHEMA}\nPRAGMA user_version = {SCHEMA_VERSION};\nCOMMIT;"))?;
        register_functions(&conn)?;
        let case = Case { conn, path: path.to_path_buf() };
        case.set_cache_mb(DEFAULT_CACHE_MB)?;
        for (k, v) in [("name", name), ("examiner", examiner), ("created_at", &now_utc()), ("tool", concat!("hfs ", env!("CARGO_PKG_VERSION")))] {
            case.set_meta(k, v)?;
        }
        case.log("create", &format!("case \"{name}\" created"))?;
        Ok(case)
    }

    pub fn open(path: &Path) -> Result<Self> {
        if !path.exists() {
            return other(format!("{}: no such case file", path.display()));
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let not_a_case = |why: &str| Error::Other(format!("{} is not a hfs case file ({why})", path.display()));
        let version: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(|_| not_a_case("not a SQLite database"))?;
        if !(1..=SCHEMA_VERSION).contains(&version) {
            return Err(not_a_case(&format!("schema version {version}, this program reads version {SCHEMA_VERSION}")));
        }
        conn.query_row("SELECT 1 FROM meta WHERE key = 'name'", [], |_| Ok(())).map_err(|_| not_a_case("no case metadata"))?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        register_functions(&conn)?;
        let case = Case { conn, path: path.to_path_buf() };
        case.set_cache_mb(DEFAULT_CACHE_MB)?;
        let (m6, m7, m8, m9, m10, m11, m12, m13, m14, m15, m16, m17, m18, m19, m20) = (migration_to(6), migration_to(7), migration_to(8), migration_to(9), migration_to(10), migration_to(11), migration_to(12), migration_to(13), migration_to(14), migration_to(15), migration_to(16), migration_to(17), migration_to(18), migration_to(19), migration_to(20));
        let steps = [
            (1, MIGRATE_1_TO_2, "a time zone per evidence item"),
            (2, MIGRATE_2_TO_3, "carved files"),
            (3, MIGRATE_3_TO_4, "a hash-chained audit log"),
            (4, MIGRATE_4_TO_5, "entropy tests"),
            (5, m6.as_str(), "hash sets"),
            (6, m7.as_str(), "keyword searches"),
            (7, m8.as_str(), "file metadata"),
            (8, m9.as_str(), "Windows artifacts"),
            (9, m10.as_str(), "Windows event logs"),
            (10, m11.as_str(), "pictures for artifact rows"),
            (11, m12.as_str(), "bookmarks of timeline rows"),
            (12, m13.as_str(), "bookmarks of items without a time"),
            (13, m14.as_str(), "email"),
            (14, m15.as_str(), "bookmark flags and details"),
            (15, m16.as_str(), "removing evidence without deleting it"),
            (16, m17.as_str(), "antivirus scan results"),
            (17, m18.as_str(), "imported timeline CSVs and saved timeline filters"),
            (18, m19.as_str(), "case notes"),
            (19, m20.as_str(), "Zone.Identifier (downloaded-from) results"),
        ];
        let mut done = Vec::new();
        for (from, sql, what) in steps {
            if version <= from {
                case.conn.execute_batch(&format!("BEGIN;\n{sql}\nCOMMIT;"))?;
                done.push(format!("case upgraded from schema version {from} to {} ({what})", from + 1));
            }
        }
        if version < 4 {
            case.chain_existing_log()?;
        }
        for d in done {
            case.log("migrate", &d)?;
        }
        Ok(case)
    }

    /// Set this connection's page cache size (and keep temporary tables in memory).
    pub fn set_cache_mb(&self, mb: i64) -> Result<()> {
        self.conn.execute_batch(&format!("PRAGMA cache_size = -{}; PRAGMA temp_store = MEMORY;", mb.max(1) * 1024))?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Record the case number (the examiner's own reference, shown in the title and the reports).
    pub fn set_number(&self, number: &str) -> Result<()> {
        self.set_meta("number", number.trim())?;
        self.log("number", &format!("case number set to \"{}\"", number.trim()))
    }

    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self.conn.query_row("SELECT value FROM meta WHERE key = ?", [key], |r| r.get(0)).optional()?)
    }

    fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", [key, value])?;
        Ok(())
    }

    pub fn log(&self, action: &str, detail: &str) -> Result<()> {
        // The savepoint makes reading the previous chain value and inserting one step, so two connections
        // cannot both extend the same row (the second gets "database is locked" instead of forking the chain).
        self.conn.execute_batch("SAVEPOINT log_row")?;
        let r = (|| -> Result<()> {
            let prev: Option<String> = self.conn.query_row("SELECT chain FROM log ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).optional()?;
            let id: i64 = self.conn.query_row("SELECT COALESCE(MAX(id), 0) + 1 FROM log", [], |r| r.get(0))?;
            let at = now_utc();
            let chain = chain_hash(prev.as_deref().unwrap_or(CHAIN_GENESIS), id, &at, action, detail);
            self.conn.execute("INSERT INTO log(id, at, action, detail, chain) VALUES (?, ?, ?, ?, ?)", params![id, at, action, detail, chain])?;
            Ok(())
        })();
        self.conn.execute_batch(if r.is_ok() { "RELEASE log_row" } else { "ROLLBACK TO log_row; RELEASE log_row" })?;
        r
    }

    /// Chain the rows of a log that predates the chain. These rows are only vouched for from the moment of the
    /// upgrade, which is the first thing a later `verify_log` can say about them.
    fn chain_existing_log(&self) -> Result<()> {
        self.conn.execute_batch("BEGIN")?;
        let rows: Vec<(i64, String, String, String)> = {
            let mut st = self.conn.prepare("SELECT id, at, action, COALESCE(detail, '') FROM log ORDER BY id")?;
            let v = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<rusqlite::Result<_>>()?;
            v
        };
        let mut prev = CHAIN_GENESIS.to_string();
        for (id, at, action, detail) in rows {
            prev = chain_hash(&prev, id, &at, &action, &detail);
            self.conn.execute("UPDATE log SET chain = ? WHERE id = ?", params![prev, id])?;
        }
        self.conn.execute_batch("COMMIT")?;
        Ok(())
    }

    /// Recompute the audit log's hash chain. Any edited, deleted, inserted or reordered row breaks it from that
    /// row on. The returned head hash covers the whole log: note it somewhere outside the case file, since
    /// someone who can write the file can also recompute a chain, but cannot make it match a head recorded earlier.
    pub fn verify_log(&self) -> Result<LogCheck> {
        let mut st = self.conn.prepare("SELECT id, at, action, COALESCE(detail, ''), chain FROM log ORDER BY id")?;
        let mut rows = st.query([])?;
        let mut prev = CHAIN_GENESIS.to_string();
        let (mut checked, mut expected_id) = (0u64, 1i64);
        while let Some(r) = rows.next()? {
            let (id, at, action, detail): (i64, String, String, String) = (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?);
            let stored: Option<String> = r.get(4)?;
            let want = chain_hash(&prev, id, &at, &action, &detail);
            let problem = if id != expected_id {
                Some(format!("row {expected_id} is missing (rows were deleted)"))
            } else {
                match stored.as_deref() {
                    None => Some("row has no chain value".to_string()),
                    Some(s) if s != want => Some("row does not match its hash (edited, or the rows before it changed)".to_string()),
                    _ => None,
                }
            };
            if let Some(p) = problem {
                return Ok(LogCheck { rows: checked, head: prev, broken_at: Some((id, p)) });
            }
            prev = want;
            checked += 1;
            expected_id = id + 1;
        }
        Ok(LogCheck { rows: checked, head: prev, broken_at: None })
    }

    /// The most recent log lines, newest first.
    pub fn recent_log(&self, limit: usize) -> Result<Vec<LogRow>> {
        let mut st = self.conn.prepare("SELECT at, action, COALESCE(detail, '') FROM log ORDER BY id DESC LIMIT ?")?;
        let rows = st.query_map([limit as i64], |r| Ok(LogRow { at: r.get(0)?, action: r.get(1)?, detail: r.get(2)? }))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---------------------------------------------------------------- evidence and volumes

    /// Register an evidence image and its partitions. The same image path cannot be added twice.
    pub fn add_evidence(&mut self, ev: &Evidence, label: Option<&str>) -> Result<i64> {
        let path = std::path::absolute(&ev.path)?.to_string_lossy().into_owned();
        if let Some(id) = self.conn.query_row("SELECT id FROM evidence WHERE path = ?", [&path], |r| r.get::<_, i64>(0)).optional()? {
            return other(format!("{path} is already in this case as evidence {id}"));
        }
        let meta = ev.image.metadata();
        let find = |k: &str| meta.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        let info = meta.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n");
        let label = label.map(str::to_string).unwrap_or_else(|| {
            ev.path.file_stem().map_or_else(|| path.clone(), |s| s.to_string_lossy().into_owned())
        });
        let scheme = match ev.layout.scheme {
            hfs_volume::Scheme::None => "none",
            hfs_volume::Scheme::Mbr => "MBR",
            hfs_volume::Scheme::Gpt => "GPT",
        };
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO evidence(label, path, format, size_bytes, stored_md5, stored_sha1, info, added_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            params![label, path, format!("{:?}", ev.format), ev.size() as i64, find("Stored MD5"), find("Stored SHA1"), info, now_utc()],
        )?;
        let id = tx.last_insert_rowid();
        for p in &ev.layout.partitions {
            tx.execute(
                "INSERT INTO volumes(evidence_id, idx, scheme, start_lba, sectors, kind, label, fs) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                params![id, p.index as i64, scheme, p.start_lba as i64, p.sectors as i64, p.kind, p.label, p.fs.to_string()],
            )?;
        }
        tx.commit()?;
        self.log("add-evidence", &format!("evidence {id} \"{label}\": {path} ({} partition(s))", ev.layout.partitions.len()))?;
        Ok(id)
    }

    /// Read the container details (case info, acquisition details, media information, stored hashes) from the image
    /// file again and keep them with the evidence. Returns how many details were found.
    pub fn refresh_evidence_info(&mut self, evidence_id: i64) -> Result<usize> {
        let ev = self.evidence_by_id(evidence_id)?;
        let image = hfs_image::open(std::path::Path::new(&ev.path))?;
        let meta = image.metadata();
        let info = meta.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("
");
        self.conn.execute("UPDATE evidence SET info = ? WHERE id = ?", params![info, evidence_id])?;
        self.log("refresh-evidence-info", &format!("evidence {evidence_id} \"{}\": {} detail(s) read from the image", ev.label, meta.len()))?;
        Ok(meta.len())
    }

    fn evidence_from_row(r: &rusqlite::Row) -> rusqlite::Result<EvidenceRow> {
        Ok(EvidenceRow {
            id: r.get(0)?,
            label: r.get(1)?,
            path: r.get(2)?,
            format: r.get(3)?,
            size_bytes: r.get::<_, i64>(4)? as u64,
            stored_md5: r.get(5)?,
            stored_sha1: r.get(6)?,
            computed_md5: r.get(7)?,
            computed_sha1: r.get(8)?,
            hash_verified: bool_from(r.get(9)?),
            added_at: r.get(10)?,
            tz: r.get(11)?,
            removed: r.get::<_, Option<String>>(12)?.map(|at| Removal { at, reason: r.get::<_, Option<String>>(13).ok().flatten().unwrap_or_default(), by: r.get::<_, Option<String>>(14).ok().flatten().unwrap_or_default() }),
        })
    }

    const EVIDENCE_COLS: &'static str =
        "id, label, path, format, size_bytes, stored_md5, stored_sha1, computed_md5, computed_sha1, hash_verified, added_at, tz, removed_at, removed_reason, removed_by";

    pub fn evidence(&self) -> Result<Vec<EvidenceRow>> {
        let mut st = self.conn.prepare(&format!("SELECT {} FROM evidence ORDER BY id", Self::EVIDENCE_COLS))?;
        let rows = st.query_map([], Self::evidence_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// SQL condition for "this volume belongs to evidence still in the case" (use with a `volume_id` column).
    pub const ACTIVE_VOLUME: &'static str =
        "volume_id NOT IN (SELECT v.id FROM volumes v JOIN evidence e ON e.id = v.evidence_id WHERE e.removed_at IS NOT NULL)";

    /// Take an evidence item out of the case's views without deleting anything: its files, artifacts, bookmarks and
    /// hashes stay in the database, and it can be restored. A reason is required and goes in the audit log.
    pub fn remove_evidence(&self, evidence_id: i64, reason: &str, by: &str) -> Result<()> {
        let ev = self.evidence_by_id(evidence_id)?;
        if ev.removed.is_some() {
            return other(format!("evidence {evidence_id} is already removed from the case"));
        }
        let reason = reason.trim();
        if reason.is_empty() {
            return other("a reason is needed to remove evidence from a case".to_string());
        }
        self.conn.execute("UPDATE evidence SET removed_at = ?, removed_reason = ?, removed_by = ? WHERE id = ?", params![now_utc(), reason, by.trim(), evidence_id])?;
        self.log("remove-evidence", &format!("evidence {evidence_id} \"{}\" ({}) removed from the case by {}: {reason}", ev.label, ev.path, if by.trim().is_empty() { "(unnamed examiner)" } else { by.trim() }))
    }

    /// Undo [`Case::remove_evidence`].
    pub fn restore_evidence(&self, evidence_id: i64, by: &str) -> Result<()> {
        let ev = self.evidence_by_id(evidence_id)?;
        let Some(r) = ev.removed else { return other(format!("evidence {evidence_id} is not removed")) };
        self.conn.execute("UPDATE evidence SET removed_at = NULL, removed_reason = NULL, removed_by = NULL WHERE id = ?", [evidence_id])?;
        self.log("restore-evidence", &format!("evidence {evidence_id} \"{}\" restored to the case by {} (removed {} for: {})", ev.label, if by.trim().is_empty() { "(unnamed examiner)" } else { by.trim() }, r.at, r.reason))
    }

    pub fn evidence_by_id(&self, id: i64) -> Result<EvidenceRow> {
        self.conn
            .query_row(&format!("SELECT {} FROM evidence WHERE id = ?", Self::EVIDENCE_COLS), [id], Self::evidence_from_row)
            .optional()?
            .map_or_else(|| other(format!("no evidence with id {id} in this case")), Ok)
    }

    fn volume_from_row(r: &rusqlite::Row) -> rusqlite::Result<VolumeRow> {
        Ok(VolumeRow {
            id: r.get(0)?,
            evidence_id: r.get(1)?,
            idx: r.get::<_, i64>(2)? as usize,
            scheme: r.get(3)?,
            start_lba: r.get::<_, i64>(4)? as u64,
            sectors: r.get::<_, i64>(5)? as u64,
            kind: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
            label: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
            fs: r.get(8)?,
            file_count: r.get::<_, Option<i64>>(9)?.map(|n| n as u64),
            ingested_at: r.get(10)?,
        })
    }

    const VOLUME_COLS: &'static str = "id, evidence_id, idx, scheme, start_lba, sectors, kind, label, fs, file_count, ingested_at";

    pub fn volumes(&self, evidence_id: i64) -> Result<Vec<VolumeRow>> {
        let mut st = self.conn.prepare(&format!("SELECT {} FROM volumes WHERE evidence_id = ? ORDER BY idx", Self::VOLUME_COLS))?;
        let rows = st.query_map([evidence_id], Self::volume_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn volume(&self, evidence_id: i64, idx: usize) -> Result<VolumeRow> {
        self.conn
            .query_row(
                &format!("SELECT {} FROM volumes WHERE evidence_id = ? AND idx = ?", Self::VOLUME_COLS),
                params![evidence_id, idx as i64],
                Self::volume_from_row,
            )
            .optional()?
            .map_or_else(|| other(format!("evidence {evidence_id} has no partition {idx}")), Ok)
    }

    /// Set an evidence item's time zone (an IANA name such as `America/New_York`, or `UTC`) and re-read its
    /// floating times (FAT; exFAT without a UTC offset) as wall-clock times of that zone. Everything else is
    /// stored in UTC and does not change; views show times in this zone. Returns how many files were re-read.
    pub fn set_evidence_tz(&mut self, evidence_id: i64, zone: &str) -> Result<usize> {
        let zone = Zone::parse(zone).map_err(Error::Other)?;
        let ev = self.evidence_by_id(evidence_id)?;
        let tx = self.conn.transaction()?;
        tx.execute("UPDATE evidence SET tz = ? WHERE id = ?", params![zone.name(), evidence_id])?;
        /// A file id and its raw floating created / modified / accessed times.
        type RawTimes = (i64, Option<i64>, Option<i64>, Option<i64>);
        let rows: Vec<RawTimes> = {
            let mut st = tx.prepare(
                "SELECT ft.file_id, ft.created, ft.modified, ft.accessed FROM floating_times ft
                 JOIN files f ON f.id = ft.file_id JOIN volumes v ON v.id = f.volume_id WHERE v.evidence_id = ?",
            )?;
            let it = st.query_map([evidence_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            it.collect::<rusqlite::Result<_>>()?
        };
        {
            // A NULL raw time was not floating (or absent): COALESCE leaves the stored value alone.
            let mut update =
                tx.prepare("UPDATE files SET created = COALESCE(?1, created), modified = COALESCE(?2, modified), accessed = COALESCE(?3, accessed) WHERE id = ?4")?;
            for (id, c, m, a) in &rows {
                update.execute(params![instant(&zone, *c, true), instant(&zone, *m, true), instant(&zone, *a, true), id])?;
            }
        }
        tx.commit()?;
        self.log("set-timezone", &format!("evidence {evidence_id} \"{}\": {} -> {}, {} file(s) with local times re-read", ev.label, ev.tz, zone.name(), rows.len()))?;
        Ok(rows.len())
    }

    /// Record the hashes computed over the whole image and compare them with the stored ones.
    /// Returns whether every stored hash matched (`None` if the container stored none).
    pub fn record_verification(&mut self, evidence_id: i64, md5: &str, sha1: &str) -> Result<Option<bool>> {
        let ev = self.evidence_by_id(evidence_id)?;
        let checks: Vec<bool> = [(&ev.stored_md5, md5), (&ev.stored_sha1, sha1)]
            .iter()
            .filter_map(|(stored, computed)| stored.as_ref().map(|s| s.eq_ignore_ascii_case(computed)))
            .collect();
        let verified = (!checks.is_empty()).then(|| checks.iter().all(|&c| c));
        self.conn.execute(
            "UPDATE evidence SET computed_md5 = ?, computed_sha1 = ?, hash_verified = ?, verified_at = ? WHERE id = ?",
            params![md5, sha1, verified, now_utc(), evidence_id],
        )?;
        let outcome = match verified {
            Some(true) => "all stored hashes match",
            Some(false) => "MISMATCH with a stored hash",
            None => "no stored hash to compare",
        };
        self.log("verify", &format!("evidence {evidence_id}: MD5 {md5}, SHA-1 {sha1}: {outcome}"))?;
        Ok(verified)
    }

    // ---------------------------------------------------------------- files

    /// Load a volume's file listing, replacing any earlier listing (and the hash results attached to it).
    pub fn ingest_files(&mut self, volume_id: i64, entries: &[Entry]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        // Bookmarks hang off file rows, which are about to be replaced: remember their paths to re-attach them.
        let marks: Vec<(i64, String)> = {
            let mut st = tx.prepare("SELECT b.id, f.path FROM bookmarks b JOIN files f ON f.id = b.file_id WHERE f.volume_id = ?")?;
            let rows = st.query_map([volume_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        tx.execute("DELETE FROM files WHERE volume_id = ?", [volume_id])?;
        // The downloaded-from and Recycle Bin results hung off the old rows: they are read again for the new listing.
        tx.execute("DELETE FROM meta WHERE key = ?", [format!("zone_run_{volume_id}")])?;
        // Floating (FAT) times are read as wall-clock times of the evidence's zone.
        let zone = Zone::parse(
            &tx.query_row("SELECT e.tz FROM volumes v JOIN evidence e ON e.id = v.evidence_id WHERE v.id = ?", [volume_id], |r| r.get::<_, String>(0))
                .optional()?
                .map_or_else(|| other(format!("no volume with id {volume_id}")), Ok)?,
        )
        .map_err(Error::Other)?;
        {
            let mut file = tx.prepare(
                "INSERT INTO files(volume_id, record, seq, parent, name, path, is_dir, deleted, size, created, modified, accessed, mft_modified)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            let mut stream = tx.prepare("INSERT INTO streams(file_id, name, size) VALUES (?, ?, ?)")?;
            let mut floating = tx.prepare("INSERT INTO floating_times(file_id, created, modified, accessed) VALUES (?, ?, ?, ?)")?;
            for e in entries {
                file.execute(params![
                    volume_id,
                    e.record as i64,
                    e.seq,
                    e.parent as i64,
                    e.name,
                    e.path,
                    e.is_dir,
                    e.deleted,
                    e.size as i64,
                    instant(&zone, e.created, e.floating.created),
                    instant(&zone, e.modified, e.floating.modified),
                    instant(&zone, e.accessed, e.floating.accessed),
                    e.mft_modified
                ])?;
                let id = tx.last_insert_rowid();
                for s in &e.streams {
                    stream.execute(params![id, s.name, s.size as i64])?;
                }
                if e.floating.any() {
                    let raw = |t: Option<i64>, f: bool| t.filter(|_| f);
                    floating.execute(params![id, raw(e.created, e.floating.created), raw(e.modified, e.floating.modified), raw(e.accessed, e.floating.accessed)])?;
                }
            }
        }
        for (id, path) in marks {
            // If the file is gone from the new listing the bookmark keeps its recorded path but points at no file.
            tx.execute(
                "UPDATE bookmarks SET file_id = (SELECT id FROM files WHERE volume_id = ?1 AND path = ?2 COLLATE NOCASE LIMIT 1) WHERE id = ?3",
                params![volume_id, path, id],
            )?;
        }
        tx.execute("UPDATE volumes SET ingested_at = ?, file_count = ? WHERE id = ?", params![now_utc(), entries.len() as i64, volume_id])?;
        tx.commit()?;
        self.log("ingest-files", &format!("volume {volume_id}: {} entries", entries.len()))?;
        Ok(entries.len())
    }

    /// A volume's file listing as `(file id, entry)`, in the order it was loaded.
    pub fn load_entries(&self, volume_id: i64) -> Result<Vec<(i64, Entry)>> {
        let mut streams: HashMap<i64, Vec<StreamInfo>> = HashMap::new();
        let mut st = self.conn.prepare(
            "SELECT s.file_id, s.name, s.size FROM streams s JOIN files f ON f.id = s.file_id WHERE f.volume_id = ? ORDER BY s.file_id, s.name",
        )?;
        for row in st.query_map([volume_id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))? {
            let (file_id, name, size) = row?;
            streams.entry(file_id).or_default().push(StreamInfo { name, size: size as u64 });
        }
        let mut st = self.conn.prepare(
            "SELECT id, record, seq, parent, name, path, is_dir, deleted, size, created, modified, accessed, mft_modified
             FROM files WHERE volume_id = ? ORDER BY id",
        )?;
        let rows = st.query_map([volume_id], |r| {
            let id: i64 = r.get(0)?;
            Ok((
                id,
                Entry {
                    record: r.get::<_, i64>(1)? as u64,
                    seq: r.get(2)?,
                    parent: r.get::<_, i64>(3)? as u64,
                    parent_seq: 0, // not stored; only needed while paths are being resolved
                    name: r.get(4)?,
                    path: r.get(5)?,
                    is_dir: r.get(6)?,
                    deleted: r.get(7)?,
                    size: r.get::<_, i64>(8)? as u64,
                    created: r.get(9)?,
                    modified: r.get(10)?,
                    accessed: r.get(11)?,
                    mft_modified: r.get(12)?,
                    floating: hfs_fs::Floating::default(),
                    streams: Vec::new(),
                },
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, mut e) = row?;
            e.streams = streams.remove(&id).unwrap_or_default();
            out.push((id, e));
        }
        Ok(out)
    }

    // ---------------------------------------------------------------- carved files

    /// Store the files carved from a volume, replacing the volume's earlier carving results.
    pub fn replace_carved(&mut self, volume_id: i64, rows: &[NewCarved]) -> Result<usize> {
        self.store_carved(volume_id, rows, true)
    }

    /// Store carved files in addition to the volume's earlier results (a file found at the same offset again is
    /// replaced by the new record).
    pub fn add_carved(&mut self, volume_id: i64, rows: &[NewCarved]) -> Result<usize> {
        self.store_carved(volume_id, rows, false)
    }

    fn store_carved(&mut self, volume_id: i64, rows: &[NewCarved], replace_all: bool) -> Result<usize> {
        let tx = self.conn.transaction()?;
        if replace_all {
            tx.execute("DELETE FROM carved WHERE volume_id = ?", [volume_id])?;
        }
        {
            let mut st = tx.prepare(
                "INSERT OR REPLACE INTO carved(volume_id, offset, length, ext, kind, md5, sha1, sha256, entropy, known, carved_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            let at = now_utc();
            for r in rows {
                st.execute(params![volume_id, r.offset as i64, r.length as i64, r.ext, r.kind, r.md5, r.sha1, r.sha256, r.entropy, r.known, at])?;
            }
        }
        tx.commit()?;
        Ok(rows.len())
    }

    /// Carved files of one volume (or all), in volume and offset order.
    pub fn carved(&self, volume_id: Option<i64>) -> Result<Vec<CarvedRow>> {
        let mut st = self.conn.prepare(
            "SELECT id, volume_id, offset, length, ext, kind, md5, sha1, sha256, entropy, known, carved_at FROM carved
             WHERE ?1 IS NULL OR volume_id = ?1 ORDER BY volume_id, offset",
        )?;
        let rows = st.query_map([volume_id], |r| {
            Ok(CarvedRow {
                id: r.get(0)?,
                volume_id: r.get(1)?,
                offset: r.get::<_, i64>(2)? as u64,
                length: r.get::<_, i64>(3)? as u64,
                ext: r.get(4)?,
                kind: r.get(5)?,
                md5: r.get(6)?,
                sha1: r.get(7)?,
                sha256: r.get(8)?,
                entropy: r.get(9)?,
                known: bool_from(r.get(10)?),
                carved_at: r.get(11)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---------------------------------------------------------------- hashes

    /// Store hash/signature results, replacing earlier results for the same file and stream.
    pub fn store_scan_results(&mut self, rows: &[ScanRow]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut st = tx.prepare(
                "INSERT OR REPLACE INTO hashes(file_id, stream, status, sig_type, expected_type, md5, sha1, sha256, entropy, error, known, hashed_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            let at = now_utc();
            for r in rows {
                st.execute(params![
                    r.file_id, r.stream, r.status, r.sig_type, r.expected_type, r.md5, r.sha1, r.sha256, r.entropy, r.error, r.known, at
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    // ---------------------------------------------------------------- change journal

    /// Load change-journal records for a volume, replacing any earlier load.
    pub fn ingest_usn(&mut self, volume_id: i64, rows: &[UsnRow]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM usn WHERE volume_id = ?", [volume_id])?;
        {
            let mut st = tx.prepare(
                "INSERT INTO usn(volume_id, usn, offset, filetime, time, reason, reasons, source_info, attributes,
                                 file_record, file_seq, parent_record, parent_seq, name, parent_path, path_complete)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            for r in rows {
                let u = r.record;
                st.execute(params![
                    volume_id,
                    u.usn as i64,
                    u.offset as i64,
                    u.filetime as i64,
                    u.unix_time(),
                    u.reason,
                    u.reason_names().join("|"),
                    u.source_info,
                    u.attributes,
                    u.file_record() as i64,
                    u.file_seq(),
                    u.parent_record() as i64,
                    u.parent_seq(),
                    u.name,
                    r.parent_path,
                    r.complete
                ])?;
            }
        }
        tx.commit()?;
        self.log("ingest-usn", &format!("volume {volume_id}: {} journal records", rows.len()))?;
        Ok(rows.len())
    }

    // ---------------------------------------------------------------- bookmarks

    /// Add a bookmark, optionally attached to a file of `volume_id` by path (case-insensitive).
    pub fn add_bookmark(&mut self, volume_id: Option<i64>, path: Option<&str>, folder: &str, comment: &str) -> Result<i64> {
        let (file_id, stored_path) = match (volume_id, path) {
            (Some(v), Some(p)) => {
                let p = normalise_path(p);
                let found = self
                    .conn
                    .query_row("SELECT id, path FROM files WHERE volume_id = ? AND path = ? COLLATE NOCASE LIMIT 1", params![v, p], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                    })
                    .optional()?;
                match found {
                    // Keep the path as it is in the evidence, not as it was typed.
                    Some((id, actual)) => (Some(id), Some(actual)),
                    None => return other(format!("no file at \"{p}\" in volume {v} (has its file listing been loaded?)")),
                }
            }
            (None, Some(_)) => return other("a bookmark on a path needs the volume it belongs to"),
            _ => (None, None),
        };
        self.conn.execute(
            "INSERT INTO bookmarks(file_id, folder, path, comment, created_at) VALUES (?, ?, ?, ?, ?)",
            params![file_id, folder, stored_path, comment, now_utc()],
        )?;
        let id = self.conn.last_insert_rowid();
        self.log("bookmark", &format!("bookmark {id} in \"{folder}\": {}{comment}", stored_path.map(|p| format!("{p}: ")).unwrap_or_default()))?;
        Ok(id)
    }

    /// Bookmark these files (case file ids) in a bookmark folder with one comment; files already bookmarked in that
    /// folder are left alone. Returns how many were added.
    pub fn bookmark_files(&mut self, file_ids: &[i64], folder: &str, comment: &str) -> Result<usize> {
        let at = now_utc();
        let tx = self.conn.transaction()?;
        let mut added = 0;
        {
            let mut exists = tx.prepare("SELECT 1 FROM bookmarks WHERE file_id = ? AND folder = ?")?;
            let mut ins = tx.prepare("INSERT INTO bookmarks(file_id, folder, path, comment, created_at) SELECT id, ?, path, ?, ? FROM files WHERE id = ?")?;
            for id in file_ids {
                if exists.exists(params![id, folder])? {
                    continue;
                }
                added += ins.execute(params![folder, comment, at, id])?;
            }
        }
        tx.commit()?;
        self.log("bookmark-files", &format!("{added} file(s) bookmarked in \"{folder}\": {comment}"))?;
        Ok(added)
    }

    pub fn bookmarks(&self) -> Result<Vec<BookmarkRow>> {
        let mut st = self.conn.prepare(
            "SELECT b.id, b.folder, b.path, b.comment, b.created_at, e.label,
                    i.kind, i.volume_id, i.time, i.category, i.source, i.name, i.detail,
                    COALESCE(d.flag, ''), COALESCE(d.what, ''), d.excerpt, d.offset, d.length
             FROM bookmarks b
             LEFT JOIN bookmark_items i ON i.bookmark_id = b.id
             LEFT JOIN bookmark_details d ON d.bookmark_id = b.id
             LEFT JOIN files f ON f.id = b.file_id
             LEFT JOIN volumes v ON v.id = COALESCE(f.volume_id, i.volume_id)
             LEFT JOIN evidence e ON e.id = v.evidence_id
             ORDER BY b.folder, b.id",
        )?;
        let rows = st.query_map([], |r| {
            let item = match r.get::<_, Option<String>>(6)? {
                Some(kind) => Some(BookmarkItemRow { kind, volume_id: r.get(7)?, time: r.get(8)?, category: r.get(9)?, source: r.get(10)?, name: r.get(11)?, detail: r.get::<_, Option<String>>(12)?.unwrap_or_default() }),
                None => None,
            };
            Ok(BookmarkRow { id: r.get(0)?, folder: r.get(1)?, path: r.get(2)?, comment: r.get(3)?, created_at: r.get(4)?, evidence: r.get(5)?, item, flag: r.get(13)?, what: r.get(14)?, excerpt: r.get(15)?, offset: r.get(16)?, length: r.get(17)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---------------------------------------------------------------- script tables

    /// Create (or replace) the table `x_<name>` holding a script's results. The name and column names must be
    /// plain identifiers (letters, digits, underscore); every row must have one value per column.
    pub fn save_table(&mut self, name: &str, columns: &[String], rows: &[Vec<SqlValue>]) -> Result<usize> {
        let ident_ok = |s: &str| !s.is_empty() && s.len() <= 64 && !s.starts_with(|c: char| c.is_ascii_digit()) && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !ident_ok(name) {
            return other(format!("\"{name}\" is not a valid table name (letters, digits and underscores, at most 64)"));
        }
        if columns.is_empty() {
            return other("a table needs at least one column");
        }
        for c in columns {
            if !ident_ok(c) {
                return other(format!("\"{c}\" is not a valid column name (letters, digits and underscores, at most 64)"));
            }
        }
        let mut seen = std::collections::HashSet::new();
        if let Some(dup) = columns.iter().find(|c| !seen.insert(c.to_ascii_lowercase())) {
            return other(format!("column \"{dup}\" is listed twice"));
        }
        if let Some((i, r)) = rows.iter().enumerate().find(|(_, r)| r.len() != columns.len()) {
            return other(format!("row {i} has {} values but there are {} columns", r.len(), columns.len()));
        }
        let table = format!("{SCRIPT_TABLE_PREFIX}{name}");
        let cols = columns.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(", ");
        let marks = vec!["?"; columns.len()].join(", ");
        let tx = self.conn.transaction()?;
        tx.execute_batch(&format!("DROP TABLE IF EXISTS \"{table}\"; CREATE TABLE \"{table}\" ({cols});"))?;
        {
            let mut st = tx.prepare(&format!("INSERT INTO \"{table}\" ({cols}) VALUES ({marks})"))?;
            for r in rows {
                st.execute(rusqlite::params_from_iter(r.iter()))?;
            }
        }
        tx.commit()?;
        self.log("save-table", &format!("{table}: {} rows, columns {}", rows.len(), columns.join(", ")))?;
        Ok(rows.len())
    }

    // ---------------------------------------------------------------- summary

    pub fn summary(&self) -> Result<Summary> {
        let n = |sql: &str| -> Result<u64> { Ok(self.conn.query_row(sql, [], |r| r.get::<_, i64>(0))? as u64) };
        Ok(Summary {
            evidence: n("SELECT COUNT(*) FROM evidence")?,
            volumes: n("SELECT COUNT(*) FROM volumes")?,
            files: n("SELECT COUNT(*) FROM files WHERE NOT is_dir")?,
            folders: n("SELECT COUNT(*) FROM files WHERE is_dir")?,
            deleted: n("SELECT COUNT(*) FROM files WHERE deleted")?,
            streams: n("SELECT COUNT(*) FROM streams")?,
            hashed: n("SELECT COUNT(*) FROM hashes WHERE md5 IS NOT NULL")?,
            hash_errors: n("SELECT COUNT(*) FROM hashes WHERE status = 'ERROR'")?,
            known: n("SELECT COUNT(*) FROM hashes WHERE known = 1")?,
            usn_records: n("SELECT COUNT(*) FROM usn")?,
            bookmarks: n("SELECT COUNT(*) FROM bookmarks")?,
        })
    }
}

fn value_text(v: &SqlValue) -> String {
    match v {
        SqlValue::Null => String::new(),
        SqlValue::Integer(i) => i.to_string(),
        SqlValue::Real(f) => f.to_string(),
        SqlValue::Text(t) => t.clone(),
        SqlValue::Blob(b) => format!("<{} bytes>", b.len()),
    }
}

/// Typed result of a query.
pub struct TypedResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<SqlValue>>,
}

/// Run one SQL statement against a case file through a read-only connection (it cannot change the case),
/// binding `params` to its `?` placeholders and returning typed values.
pub fn query_values(path: &Path, sql: &str, params: &[SqlValue]) -> Result<TypedResult> {
    // A leftover rollback journal means an earlier run was interrupted mid-write. Recovering it needs write
    // access, which a read-only query must not take, so say how to get there instead of failing obscurely.
    let mut journal = path.as_os_str().to_owned();
    journal.push("-journal");
    if Path::new(&journal).exists() {
        return other(format!(
            "{} has an unfinished write from an interrupted run; open it once with any other command (for example `hfs case info`) to recover it, then query again",
            path.display()
        ));
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.execute_batch("PRAGMA query_only = ON;")?;
    register_functions(&conn)?;
    // A writer committing in another thread or process holds the file for a moment; wait it out.
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let mut st = conn.prepare(sql)?;
    let columns: Vec<String> = st.column_names().iter().map(|s| s.to_string()).collect();
    let n = columns.len();
    let mut rows = st.query(rusqlite::params_from_iter(params.iter()))?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.push((0..n).map(|i| r.get::<_, SqlValue>(i)).collect::<rusqlite::Result<Vec<_>>>()?);
    }
    Ok(TypedResult { columns, rows: out })
}

/// Like [`query_values`] without parameters, with every value rendered as text (for display).
pub fn query_readonly(path: &Path, sql: &str) -> Result<QueryResult> {
    let t = query_values(path, sql, &[])?;
    Ok(QueryResult { columns: t.columns, rows: t.rows.iter().map(|r| r.iter().map(value_text).collect()).collect() })
}

#[cfg(test)]
mod tests;
