use super::*;
use hfs_analyze::Scanner;
use hfs_process::scan::Outcome;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A fresh temp directory for one test.
fn tmpdir() -> PathBuf {
    // HFS_TEST_DIR lets the speed check run on the same disk a real case lives on.
    let base = std::env::var_os("HFS_TEST_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let d = base.join(format!("hfs-case-test-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A small raw image with an MBR holding one NTFS-looking partition (only the boot sector's name matters here).
fn write_image(dir: &Path, name: &str) -> PathBuf {
    let mut d = vec![0u8; 512 * 4096];
    d[510] = 0x55;
    d[511] = 0xAA;
    d[446] = 0x80;
    d[446 + 4] = 0x07;
    d[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
    d[446 + 12..446 + 16].copy_from_slice(&2048u32.to_le_bytes());
    d[2048 * 512 + 3..2048 * 512 + 11].copy_from_slice(b"NTFS    ");
    let p = dir.join(name);
    std::fs::write(&p, d).unwrap();
    p
}

fn entry(record: u64, parent: u64, path: &str, is_dir: bool, deleted: bool) -> Entry {
    Entry {
        record,
        seq: 1,
        parent,
        parent_seq: 0,
        name: path.rsplit('/').next().unwrap().to_string(),
        path: path.to_string(),
        is_dir,
        deleted,
        size: if is_dir { 0 } else { 100 + record },
        created: Some(1_000),
        modified: Some(2_000),
        accessed: None,
        mft_modified: Some(4_000),
        floating: hfs_fs::Floating::default(),
        streams: Vec::new(),
    }
}

fn new_case(dir: &Path) -> Case {
    Case::create(&dir.join("t.hfscase"), "Test case", "J. Examiner").unwrap()
}

fn with_evidence(dir: &Path) -> (Case, i64, i64) {
    let mut case = new_case(dir);
    let ev = Evidence::open(&write_image(dir, "disk.dd")).unwrap();
    let eid = case.add_evidence(&ev, Some("Laptop")).unwrap();
    let vid = case.volume(eid, 0).unwrap().id;
    (case, eid, vid)
}

fn tree() -> Vec<Entry> {
    let mut hello = entry(7, 6, "docs/hello.txt", false, false);
    hello.streams = vec![StreamInfo { name: "Zone.Identifier".into(), size: 26 }];
    vec![entry(6, 5, "docs", true, false), hello, entry(8, 5, "big.bin", false, false), entry(9, 5, "gone.txt", false, true)]
}

fn scan_of(data: &[u8], name: &str) -> Outcome {
    let mut s = Scanner::new();
    s.write_all(data).unwrap();
    Outcome::Done(s.finish(name))
}

#[test]
fn create_open_and_refuse_to_overwrite() {
    let dir = tmpdir();
    let path = dir.join("c.hfscase");
    let case = Case::create(&path, "Case 7", "A. Person").unwrap();
    assert_eq!(case.meta("name").unwrap().as_deref(), Some("Case 7"));
    assert_eq!(case.meta("examiner").unwrap().as_deref(), Some("A. Person"));
    assert!(case.meta("created_at").unwrap().is_some());
    drop(case);
    let reopened = Case::open(&path).unwrap();
    assert_eq!(reopened.meta("name").unwrap().as_deref(), Some("Case 7"));
    assert_eq!(reopened.recent_log(5).unwrap()[0].action, "create");
    let err = Case::create(&path, "again", "x").err().unwrap();
    assert!(err.to_string().contains("refusing to overwrite"), "{err}");
}

#[test]
fn files_that_are_not_cases_are_refused_with_a_clear_message() {
    let dir = tmpdir();
    assert!(Case::open(&dir.join("missing.hfscase")).err().unwrap().to_string().contains("no such case file"));

    let junk = dir.join("junk.hfscase");
    std::fs::write(&junk, b"this is definitely not a database, just text padding padding padding padding").unwrap();
    assert!(Case::open(&junk).err().unwrap().to_string().contains("not a hfs case file"));

    // A valid SQLite file that is not ours (no schema version).
    let other = dir.join("other.db");
    Connection::open(&other).unwrap().execute_batch("CREATE TABLE t(x);").unwrap();
    assert!(Case::open(&other).err().unwrap().to_string().contains("not a hfs case file"));

    // A case from a newer version of the schema.
    let newer = dir.join("newer.hfscase");
    drop(Case::create(&newer, "n", "e").unwrap());
    Connection::open(&newer).unwrap().execute_batch("PRAGMA user_version = 99;").unwrap();
    assert!(Case::open(&newer).err().unwrap().to_string().contains("schema version 99"));
}

#[test]
fn evidence_and_volumes_are_registered_once() {
    let dir = tmpdir();
    let (mut case, eid, _) = with_evidence(&dir);
    let row = case.evidence_by_id(eid).unwrap();
    assert_eq!((row.label.as_str(), row.format.as_str()), ("Laptop", "Raw"));
    assert_eq!(row.size_bytes, 512 * 4096);
    assert!(row.path.ends_with("disk.dd"));
    let vols = case.volumes(eid).unwrap();
    assert_eq!(vols.len(), 1);
    assert_eq!((vols[0].idx, vols[0].start_lba, vols[0].sectors, vols[0].fs.as_str(), vols[0].scheme.as_str()), (0, 2048, 2048, "NTFS", "MBR"));
    assert!(vols[0].ingested_at.is_none());
    // The same image again is rejected, naming the existing evidence.
    let ev = Evidence::open(&dir.join("disk.dd")).unwrap();
    let err = case.add_evidence(&ev, None).unwrap_err();
    assert!(err.to_string().contains(&format!("already in this case as evidence {eid}")), "{err}");
    // A default label comes from the file name.
    let ev2 = Evidence::open(&write_image(&dir, "second.dd")).unwrap();
    let id2 = case.add_evidence(&ev2, None).unwrap();
    assert_eq!(case.evidence_by_id(id2).unwrap().label, "second");
    assert!(case.evidence_by_id(999).is_err());
    assert!(case.volume(eid, 5).is_err());
}

#[test]
fn verification_is_recorded_against_the_stored_hashes() {
    let dir = tmpdir();
    let (mut case, eid, _) = with_evidence(&dir);
    // A raw image stores no hashes, so there is nothing to compare: not verified, but the computed ones are kept.
    assert_eq!(case.record_verification(eid, "aa", "bb").unwrap(), None);
    let row = case.evidence_by_id(eid).unwrap();
    assert_eq!((row.computed_md5.as_deref(), row.hash_verified), (Some("aa"), None));
    // Give it stored hashes and check match / mismatch handling (comparison ignores case).
    case.conn.execute("UPDATE evidence SET stored_md5 = 'ABC123', stored_sha1 = 'def456' WHERE id = ?", [eid]).unwrap();
    assert_eq!(case.record_verification(eid, "abc123", "DEF456").unwrap(), Some(true));
    assert_eq!(case.evidence_by_id(eid).unwrap().hash_verified, Some(true));
    assert_eq!(case.record_verification(eid, "abc123", "000000").unwrap(), Some(false));
    assert_eq!(case.evidence_by_id(eid).unwrap().hash_verified, Some(false));
    assert!(case.recent_log(10).unwrap().iter().any(|l| l.action == "verify" && l.detail.contains("MISMATCH")));
}

#[test]
fn files_and_streams_round_trip_and_reingest_replaces_everything() {
    let dir = tmpdir();
    let (mut case, eid, vid) = with_evidence(&dir);
    assert_eq!(case.ingest_files(vid, &tree()).unwrap(), 4);
    let vol = case.volume(eid, 0).unwrap();
    assert_eq!(vol.file_count, Some(4));
    assert!(vol.ingested_at.is_some());

    let loaded = case.load_entries(vid).unwrap();
    assert_eq!(loaded.len(), 4);
    let hello = loaded.iter().find(|(_, e)| e.path == "docs/hello.txt").unwrap();
    let want = &tree()[1];
    assert_eq!((hello.1.record, hello.1.parent, hello.1.size, hello.1.seq), (want.record, want.parent, want.size, want.seq));
    assert_eq!((hello.1.created, hello.1.modified, hello.1.accessed, hello.1.mft_modified), (Some(1000), Some(2000), None, Some(4000)));
    assert_eq!(hello.1.streams, vec![StreamInfo { name: "Zone.Identifier".into(), size: 26 }]);
    assert!(loaded.iter().find(|(_, e)| e.path == "gone.txt").unwrap().1.deleted);
    assert!(loaded.iter().find(|(_, e)| e.path == "docs").unwrap().1.is_dir);

    // Hash results hang off file rows; re-loading the listing replaces both.
    let file_id = hello.0;
    case.store_scan_results(&[ScanRow::from_outcome(file_id, "", &scan_of(b"abc", "hello.txt"), None)]).unwrap();
    assert_eq!(case.summary().unwrap().hashed, 1);
    case.ingest_files(vid, &tree()[..2]).unwrap();
    let s = case.summary().unwrap();
    assert_eq!((s.files, s.folders, s.hashed, s.streams), (1, 1, 0, 1));
    // The unique (volume, record) key means a duplicate record number is rejected, not silently merged.
    let dup = vec![entry(1, 5, "a", false, false), entry(1, 5, "b", false, false)];
    assert!(case.ingest_files(vid, &dup).is_err());
    assert_eq!(case.summary().unwrap().files, 1, "a failed load leaves the previous listing untouched");
}

#[test]
fn scan_results_are_stored_replaced_and_queryable_by_hash() {
    let dir = tmpdir();
    let (mut case, _, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    let ids: HashMap<String, i64> = case.load_entries(vid).unwrap().into_iter().map(|(id, e)| (e.path, id)).collect();

    let abc = scan_of(b"abc", "hello.txt");
    let rows = vec![
        ScanRow::from_outcome(ids["docs/hello.txt"], "", &abc, Some(true)),
        ScanRow::from_outcome(ids["docs/hello.txt"], "Zone.Identifier", &scan_of(b"[ZoneTransfer]\r\nZoneId=3\r\n", "Zone.Identifier"), Some(false)),
        ScanRow::from_outcome(ids["big.bin"], "", &Outcome::Skipped, None),
        ScanRow::from_outcome(ids["gone.txt"], "", &Outcome::Failed("compressed unit 3 is zero-filled".into()), None),
    ];
    case.store_scan_results(&rows).unwrap();
    let s = case.summary().unwrap();
    assert_eq!((s.hashed, s.hash_errors, s.known), (2, 1, 1));

    // Looking a file up by its known MD5 goes through the index.
    let q = query_readonly(case.path(), "SELECT f.path, h.status FROM hashes h JOIN files f ON f.id = h.file_id WHERE h.md5 = '900150983cd24fb0d6963f7d28e17f72'").unwrap();
    assert_eq!(q.rows, vec![vec!["docs/hello.txt".to_string(), "Match".to_string()]]);

    // Storing again for the same file and stream replaces the row instead of duplicating it.
    case.store_scan_results(&[ScanRow::from_outcome(ids["docs/hello.txt"], "", &scan_of(b"changed", "hello.txt"), None)]).unwrap();
    let q = query_readonly(case.path(), "SELECT COUNT(*), MAX(md5) FROM hashes WHERE file_id = (SELECT id FROM files WHERE path = 'docs/hello.txt') AND stream = ''").unwrap();
    assert_eq!(q.rows[0][0], "1");
    assert_ne!(q.rows[0][1], "900150983cd24fb0d6963f7d28e17f72");
    // The error and the skip keep their reasons.
    let q = query_readonly(case.path(), "SELECT status, COALESCE(error, '') FROM hashes WHERE md5 IS NULL ORDER BY status").unwrap();
    assert_eq!(q.rows, vec![vec!["ERROR".to_string(), "compressed unit 3 is zero-filled".to_string()], vec!["Skipped".to_string(), String::new()]]);
}

fn usn_record(offset: u64, reason: u32, name: &str, parent: u64) -> UsnRecord {
    UsnRecord {
        usn: offset,
        filetime: (1_572_914_059u64 + 11_644_473_600) * 10_000_000,
        reason,
        source_info: 0,
        attributes: 0x20,
        file_ref: 77 | 1 << 48,
        parent_ref: parent | 1 << 48,
        name: name.into(),
        offset,
        version: 2,
    }
}

#[test]
fn change_journal_records_are_stored_with_their_resolved_parent() {
    let dir = tmpdir();
    let (mut case, _, vid) = with_evidence(&dir);
    let (a, b) = (usn_record(0, 0x100, "new.txt", 6), usn_record(96, 0x8000_0200, "new.txt", 6));
    let rows = [
        UsnRow { record: &a, parent_path: "docs".into(), complete: true },
        UsnRow { record: &b, parent_path: "<#99>/inner".into(), complete: false },
    ];
    assert_eq!(case.ingest_usn(vid, &rows).unwrap(), 2);
    let q = query_readonly(
        case.path(),
        "SELECT datetime(time, 'unixepoch'), reasons, parent_path, path_complete, file_record, file_seq FROM usn ORDER BY offset",
    )
    .unwrap();
    assert_eq!(q.rows[0], ["2019-11-05 00:34:19", "FILE_CREATE", "docs", "1", "77", "1"]);
    assert_eq!(q.rows[1], ["2019-11-05 00:34:19", "FILE_DELETE|CLOSE", "<#99>/inner", "0", "77", "1"]);
    // Loading again replaces the earlier records.
    case.ingest_usn(vid, &rows[..1]).unwrap();
    assert_eq!(case.summary().unwrap().usn_records, 1);
}

#[test]
fn bookmarks_resolve_paths_case_insensitively_and_record_the_real_path() {
    let dir = tmpdir();
    let (mut case, _, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    let id = case.add_bookmark(Some(vid), Some("\\DOCS\\Hello.TXT"), "Suspicious", "downloaded from mail").unwrap();
    case.add_bookmark(None, None, "My Bookmarks", "general note about the case").unwrap();
    let list = case.bookmarks().unwrap();
    assert_eq!(list.len(), 2);
    let b = list.iter().find(|b| b.id == id).unwrap();
    assert_eq!((b.folder.as_str(), b.path.as_deref(), b.evidence.as_deref()), ("Suspicious", Some("docs/hello.txt"), Some("Laptop")));
    // A path that does not exist, or a path without a volume, is an error rather than a dangling bookmark.
    assert!(case.add_bookmark(Some(vid), Some("nope/missing.txt"), "x", "c").unwrap_err().to_string().contains("no file at"));
    assert!(case.add_bookmark(None, Some("docs"), "x", "c").is_err());
    // Re-loading the listing re-attaches the bookmark to the new row for the same path...
    case.ingest_files(vid, &tree()).unwrap();
    let b = case.bookmarks().unwrap().into_iter().find(|b| b.id == id).unwrap();
    assert_eq!((b.path.as_deref(), b.evidence.as_deref()), (Some("docs/hello.txt"), Some("Laptop")));
    // ... and if the file is no longer in the listing it keeps its recorded path but points at nothing.
    case.ingest_files(vid, &tree()[..1]).unwrap();
    let b = case.bookmarks().unwrap().into_iter().find(|b| b.id == id).unwrap();
    assert_eq!((b.path.as_deref(), b.evidence), (Some("docs/hello.txt"), None));
}

#[test]
fn summary_and_log_reflect_what_was_done() {
    let dir = tmpdir();
    let (mut case, _, vid) = with_evidence(&dir);
    assert_eq!(case.summary().unwrap(), Summary { evidence: 1, volumes: 1, ..Summary::default() });
    case.ingest_files(vid, &tree()).unwrap();
    let s = case.summary().unwrap();
    assert_eq!((s.files, s.folders, s.deleted, s.streams), (3, 1, 1, 1));
    let actions: Vec<String> = case.recent_log(10).unwrap().into_iter().map(|l| l.action).collect();
    assert_eq!(actions, ["ingest-files", "add-evidence", "create"], "newest first");
}

#[test]
fn queries_run_read_only_and_cannot_change_the_case() {
    let dir = tmpdir();
    let (case, _, _) = with_evidence(&dir);
    let q = query_readonly(case.path(), "SELECT label, size_bytes FROM evidence").unwrap();
    assert_eq!(q.columns, ["label", "size_bytes"]);
    assert_eq!(q.rows, vec![vec!["Laptop".to_string(), (512 * 4096).to_string()]]);
    for sql in ["DELETE FROM evidence", "DROP TABLE files", "UPDATE meta SET value = 'x'", "INSERT INTO log(at, action) VALUES ('x', 'y')"] {
        assert!(query_readonly(case.path(), sql).is_err(), "{sql} must be refused");
    }
    assert_eq!(case.summary().unwrap().evidence, 1);
    assert!(query_readonly(case.path(), "SELECT nonsense FROM nowhere").is_err());
}

#[test]
fn deleting_evidence_rows_cascades_to_everything_beneath_it() {
    let dir = tmpdir();
    let (mut case, eid, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    let id = case.load_entries(vid).unwrap()[1].0;
    case.store_scan_results(&[ScanRow::from_outcome(id, "", &scan_of(b"x", "a"), None)]).unwrap();
    // Foreign keys are enforced, so removing the evidence removes its volumes, files, streams and hashes.
    case.conn.execute("DELETE FROM evidence WHERE id = ?", [eid]).unwrap();
    let s = case.summary().unwrap();
    assert_eq!((s.volumes, s.files, s.folders, s.streams, s.hashed), (0, 0, 0, 0, 0));
}

/// Write-speed check on a laptop-sized case: cache size and transaction size compared.
/// Run it on the disk a case really lives on:
/// `HFS_TEST_DIR=J:\somewhere cargo test --release -p hfs-case write_speed -- --ignored --nocapture`
#[test]
#[ignore]
fn write_speed_on_a_laptop_sized_case() {
    let n = 120_000u64;
    let abc = scan_of(b"abc", "x.dat");
    for (cache_mb, batch) in [(2, 2_000), (DEFAULT_CACHE_MB, 2_000), (DEFAULT_CACHE_MB, SCAN_BATCH)] {
        let dir = tmpdir();
        let (mut case, _, vid) = with_evidence(&dir);
        case.set_cache_mb(cache_mb).unwrap();
        let entries: Vec<Entry> = (0..n).map(|i| entry(100 + i, 5, &format!("dir{}/file{i}.dat", i % 500), false, false)).collect();
        let t = std::time::Instant::now();
        case.ingest_files(vid, &entries).unwrap();
        let ingest = t.elapsed();
        let ids: Vec<i64> = case.load_entries(vid).unwrap().into_iter().map(|(id, _)| id).collect();
        let mut x = 1u64;
        let rows: Vec<ScanRow> = ids
            .iter()
            .map(|&id| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); // distinct pseudo-random hashes
                let mut r = ScanRow::from_outcome(id, "", &abc, None);
                r.md5 = Some(format!("{:032x}", x));
                r.sha256 = Some(format!("{:064x}", x ^ 0xABCD));
                r
            })
            .collect();
        let t = std::time::Instant::now();
        for chunk in rows.chunks(batch) {
            case.store_scan_results(chunk).unwrap();
        }
        eprintln!(
            "cache {cache_mb:>3} MB, batches of {batch:>6}: ingest_files {ingest:>9.2?}   store_scan_results {:>9.2?}",
            t.elapsed()
        );
        drop(case);
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[test]
fn an_interrupted_write_is_explained_for_queries_and_recovered_by_a_normal_open() {
    let dir = tmpdir();
    let (case, _, _) = with_evidence(&dir);
    let path = case.path().to_path_buf();
    drop(case);
    // Simulate a killed run: a leftover journal next to the case file.
    let mut journal = path.as_os_str().to_owned();
    journal.push("-journal");
    std::fs::write(&journal, b"").unwrap();
    let err = query_readonly(&path, "SELECT 1").err().unwrap().to_string();
    assert!(err.contains("unfinished write") && err.contains("hfs case info"), "{err}");
    // An empty journal is not a valid hot journal; a normal open deals with it and queries work again.
    drop(Case::open(&path).unwrap());
    std::fs::remove_file(&journal).ok();
    assert_eq!(query_readonly(&path, "SELECT COUNT(*) FROM evidence").unwrap().rows[0][0], "1");
}

#[test]
fn typed_queries_bind_parameters_and_return_native_types() {
    let dir = tmpdir();
    let (mut case, _, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    // Integer, text and null come back as such, not as strings.
    let r = query_values(case.path(), "SELECT size, name, accessed, is_dir FROM files WHERE path = ?", &[SqlValue::Text("docs/hello.txt".into())]).unwrap();
    assert_eq!(r.columns, ["size", "name", "accessed", "is_dir"]);
    assert_eq!(r.rows, vec![vec![SqlValue::Integer(107), SqlValue::Text("hello.txt".into()), SqlValue::Null, SqlValue::Integer(0)]]);
    // Several parameters of different kinds; a value with SQL in it is just data.
    let r = query_values(
        case.path(),
        "SELECT COUNT(*) FROM files WHERE size > ? AND name <> ? AND modified = ?",
        &[SqlValue::Integer(0), SqlValue::Text("x'; DROP TABLE files; --".into()), SqlValue::Integer(2000)],
    )
    .unwrap();
    assert_eq!(r.rows[0][0], SqlValue::Integer(3));
    assert_eq!(case.summary().unwrap().files + case.summary().unwrap().folders, 4, "nothing was dropped");
    // Real and blob values, and a parameter-count mismatch is an error rather than silently ignored.
    let r = query_values(case.path(), "SELECT 1.5, x'0102'", &[]).unwrap();
    assert_eq!(r.rows[0], vec![SqlValue::Real(1.5), SqlValue::Blob(vec![1, 2])]);
    assert!(query_values(case.path(), "SELECT ? + ?", &[SqlValue::Integer(1)]).is_err());
    // The string form used by the command line still renders everything as text.
    assert_eq!(query_readonly(case.path(), "SELECT 1.5, x'0102', NULL").unwrap().rows[0], ["1.5", "<2 bytes>", ""]);
}

#[test]
fn script_tables_are_prefixed_replaceable_and_validated() {
    let dir = tmpdir();
    let (mut case, _, _) = with_evidence(&dir);
    let cols = vec!["path".to_string(), "score".to_string(), "note".to_string()];
    let rows = vec![
        vec![SqlValue::Text("a.txt".into()), SqlValue::Integer(3), SqlValue::Null],
        vec![SqlValue::Text("b.txt".into()), SqlValue::Real(0.5), SqlValue::Text("x".into())],
    ];
    assert_eq!(case.save_table("findings", &cols, &rows).unwrap(), 2);
    let q = query_values(case.path(), "SELECT path, score, note FROM x_findings ORDER BY path", &[]).unwrap();
    assert_eq!(q.rows, rows);
    // Saving again replaces it; the case's own tables cannot be reached through a name.
    assert_eq!(case.save_table("findings", &cols[..1], &[vec![SqlValue::Text("only".into())]]).unwrap(), 1);
    assert_eq!(query_values(case.path(), "SELECT COUNT(*) FROM x_findings", &[]).unwrap().rows[0][0], SqlValue::Integer(1));
    case.save_table("evidence", &cols[..1], &[]).unwrap(); // becomes x_evidence, the real evidence table is untouched
    assert_eq!(case.summary().unwrap().evidence, 1);
    assert_eq!(query_values(case.path(), "SELECT COUNT(*) FROM x_evidence", &[]).unwrap().rows[0][0], SqlValue::Integer(0));
    // Bad names and shapes are rejected, and a rejected save leaves the earlier table alone.
    for bad in ["", "1abc", "a-b", "a b", "x\"; DROP TABLE files; --", &"n".repeat(65)] {
        assert!(case.save_table(bad, &cols, &rows).is_err(), "name {bad:?} must be rejected");
    }
    assert!(case.save_table("t", &[], &[]).is_err());
    assert!(case.save_table("t", &["a b".to_string()], &[]).unwrap_err().to_string().contains("column name"));
    assert!(case.save_table("t", &["a".to_string(), "A".to_string()], &[]).unwrap_err().to_string().contains("twice"));
    assert!(case.save_table("findings", &cols, &[vec![SqlValue::Null]]).unwrap_err().to_string().contains("row 0 has 1 values"));
    assert_eq!(query_values(case.path(), "SELECT COUNT(*) FROM x_findings", &[]).unwrap().rows[0][0], SqlValue::Integer(1));
    assert!(case.recent_log(10).unwrap().iter().any(|l| l.action == "save-table"));
}

// ---------------------------------------------------------------- time zones

/// `YYYY-MM-DD HH:MM:SS` as Unix seconds, read as UTC (the form floating wall-clock times are stored in).
fn wall(s: &str) -> i64 {
    hfs_fs::time::Zone::utc().wall_to_unix(parse_wall(s))
}

fn parse_wall(s: &str) -> i64 {
    // Through SQLite's own date arithmetic, independent of the zone code under test.
    Connection::open_in_memory().unwrap().query_row("SELECT CAST(strftime('%s', ?) AS INTEGER)", [s], |r| r.get(0)).unwrap()
}

fn floating_entry(record: u64, path: &str, stamp: &str) -> Entry {
    let mut e = entry(record, 5, path, false, false);
    let t = wall(stamp);
    e.created = Some(t);
    e.modified = Some(t);
    e.accessed = Some(t);
    e.mft_modified = None;
    e.floating = hfs_fs::Floating::ALL;
    e
}

fn times(case: &Case, path: &str) -> (Option<i64>, Option<i64>, Option<i64>) {
    let r = query_values(case.path(), "SELECT created, modified, accessed FROM files WHERE path = ?", &[SqlValue::Text(path.into())]).unwrap();
    let get = |i: usize| match &r.rows[0][i] {
        SqlValue::Integer(v) => Some(*v),
        _ => None,
    };
    (get(0), get(1), get(2))
}

#[test]
fn floating_times_follow_the_evidence_zone() {
    let dir = tmpdir();
    let (mut case, eid, vid) = with_evidence(&dir);
    assert_eq!(case.evidence_by_id(eid).unwrap().tz, "UTC");
    let mut mixed = floating_entry(12, "mixed.txt", "2019-07-01 12:00:00");
    mixed.created = Some(1_000); // an exFAT-style entry whose created time had a UTC offset: true UTC already
    mixed.floating.created = false;
    let entries = vec![floating_entry(10, "summer.txt", "2019-07-01 12:00:00"), floating_entry(11, "winter.txt", "2019-11-05 12:00:00"), entry(13, 5, "ntfs.txt", false, false), mixed];
    case.ingest_files(vid, &entries).unwrap();

    // Zone UTC: stored as read.
    let (summer, winter) = (wall("2019-07-01 12:00:00"), wall("2019-11-05 12:00:00"));
    assert_eq!(times(&case, "summer.txt"), (Some(summer), Some(summer), Some(summer)));

    // New York: summer is EDT (UTC-4), winter EST (UTC-5); true-UTC times do not move.
    assert_eq!(case.set_evidence_tz(eid, "america/new_york").unwrap(), 3);
    assert_eq!(case.evidence_by_id(eid).unwrap().tz, "America/New_York");
    assert_eq!(times(&case, "summer.txt"), (Some(summer + 14_400), Some(summer + 14_400), Some(summer + 14_400)));
    assert_eq!(times(&case, "winter.txt"), (Some(winter + 18_000), Some(winter + 18_000), Some(winter + 18_000)));
    assert_eq!(times(&case, "ntfs.txt"), (Some(1_000), Some(2_000), None));
    assert_eq!(times(&case, "mixed.txt"), (Some(1_000), Some(summer + 14_400), Some(summer + 14_400)));

    // Showing a floating time in the zone gives back the wall clock the device recorded.
    let shown = query_values(
        case.path(),
        "SELECT hfs_local_time(f.modified, e.tz) FROM files f JOIN volumes v ON v.id = f.volume_id JOIN evidence e ON e.id = v.evidence_id WHERE f.path = 'summer.txt'",
        &[],
    )
    .unwrap();
    assert_eq!(shown.rows[0][0], SqlValue::Text("2019-07-01 12:00:00".into()));

    // The raw times are kept, so changing the zone again (or back) never accumulates error.
    case.set_evidence_tz(eid, "Asia/Kolkata").unwrap();
    assert_eq!(times(&case, "summer.txt").1, Some(summer - 19_800));
    case.set_evidence_tz(eid, "UTC").unwrap();
    assert_eq!(times(&case, "summer.txt"), (Some(summer), Some(summer), Some(summer)));
    assert_eq!(times(&case, "mixed.txt"), (Some(1_000), Some(summer), Some(summer)));

    // A listing loaded after the zone is set is converted as it is loaded; an unknown zone changes nothing.
    case.set_evidence_tz(eid, "America/New_York").unwrap();
    case.ingest_files(vid, &entries).unwrap();
    assert_eq!(times(&case, "winter.txt").1, Some(winter + 18_000));
    let err = case.set_evidence_tz(eid, "Mars/Olympus").unwrap_err();
    assert!(err.to_string().contains("unknown time zone"), "{err}");
    assert_eq!(case.evidence_by_id(eid).unwrap().tz, "America/New_York");
    assert!(case.recent_log(10).unwrap().iter().any(|l| l.action == "set-timezone" && l.detail.contains("America/New_York")));

    // The SQL helper handles NULL and rejects an unknown zone.
    let r = query_values(case.path(), "SELECT hfs_local_time(NULL, 'UTC'), hfs_local_time(0, 'America/New_York')", &[]).unwrap();
    assert_eq!(r.rows[0], vec![SqlValue::Null, SqlValue::Text("1969-12-31 19:00:00".into())]);
    assert!(query_values(case.path(), "SELECT hfs_local_time(0, 'Nowhere/Land')", &[]).is_err());
}

#[test]
fn a_version_1_case_is_upgraded_on_open() {
    let dir = tmpdir();
    let (mut case, eid, vid) = with_evidence(&dir);
    case.conn.execute("UPDATE volumes SET fs = 'FAT32' WHERE id = ?", [vid]).unwrap();
    case.ingest_files(vid, &[floating_entry(10, "card.jpg", "2019-11-05 12:00:00")]).unwrap();
    // A second evidence item with an NTFS volume: its times are UTC and must never be touched by the migration.
    let ntfs = case.add_evidence(&Evidence::open(&write_image(&dir, "ntfs.dd")).unwrap(), Some("Laptop")).unwrap();
    let ntfs_vol = case.volume(ntfs, 0).unwrap().id;
    case.ingest_files(ntfs_vol, &[entry(11, 5, "plain.txt", false, false)]).unwrap();
    let fresh_sql = |c: &Connection| -> String {
        let sql: String = c.query_row("SELECT sql FROM sqlite_master WHERE name = 'floating_times'", [], |r| r.get(0)).unwrap();
        sql.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let expected_table = fresh_sql(&case.conn);
    let path = case.path().to_path_buf();
    drop(case);

    // Make it look like a version 1 case: no zone column, no floating_times table.
    let raw = Connection::open(&path).unwrap();
    raw.execute_batch("DROP VIEW av_findings; DROP TABLE av_runs; DROP TABLE av_results; ALTER TABLE evidence DROP COLUMN removed_by; ALTER TABLE evidence DROP COLUMN removed_reason; ALTER TABLE evidence DROP COLUMN removed_at; DROP TABLE bookmark_details; DROP VIEW mail_rows; DROP TABLE message_attachments; DROP TABLE message_raw; DROP TABLE messages; DROP TABLE mail_sources; DROP VIEW event_rows; DROP TABLE event_xml; DROP TABLE events; DROP TABLE event_logs; DROP TABLE bookmark_items; DROP TABLE artifact_images; DROP VIEW artifact_rows; DROP TABLE artifact_runs; DROP TABLE artifacts; DROP VIEW file_metadata_files; DROP TABLE metadata_runs; DROP TABLE file_metadata; DROP VIEW keyword_hit_files; DROP TABLE keyword_hits; DROP TABLE keyword_searches; DROP VIEW hash_hit_files; DROP TABLE carved_hits; DROP TABLE hash_hits; DROP TABLE hashsets; DROP TABLE entropy_tests; ALTER TABLE log DROP COLUMN chain; DROP TABLE carved; DROP TABLE floating_times; ALTER TABLE evidence DROP COLUMN tz; PRAGMA user_version = 1;").unwrap();
    drop(raw);

    let mut case = Case::open(&path).unwrap();
    let version: i32 = case.conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
    assert_eq!(version, SCHEMA_VERSION);
    assert_eq!(case.evidence_by_id(eid).unwrap().tz, "UTC");
    assert_eq!(fresh_sql(&case.conn), expected_table, "the migration must create the same table as a new case");
    assert!(case.recent_log(5).unwrap().iter().any(|l| l.action == "migrate"));
    // Only the FAT volume's files got raw times, and they now follow the zone.
    let n: i64 = case.conn.query_row("SELECT COUNT(*) FROM floating_times", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 1);
    let t = wall("2019-11-05 12:00:00");
    assert_eq!(times(&case, "card.jpg").1, Some(t));
    case.set_evidence_tz(eid, "America/New_York").unwrap();
    assert_eq!(times(&case, "card.jpg").1, Some(t + 18_000));
    case.set_evidence_tz(ntfs, "America/New_York").unwrap();
    assert_eq!(times(&case, "plain.txt").1, Some(2_000), "an NTFS time is UTC whatever the zone");
    // Opening an upgraded case again does not migrate twice.
    drop(case);
    Case::open(&path).unwrap();
    // One log line per step (1 -> 2, 2 -> 3, 3 -> 4, 4 -> 5, 5 -> 6, 6 -> 7, 7 -> 8, 8 -> 9, 9 -> 10, 10 -> 11, 11 -> 12, 12 -> 13, 13 -> 14, 14 -> 15, 15 -> 16, 16 -> 17, 17 -> 18, 18 -> 19 and 19 -> 20), and none when it is opened again.
    assert_eq!(Case::open(&path).unwrap().recent_log(50).unwrap().iter().filter(|l| l.action == "migrate").count(), 19);
}

#[test]
fn a_version_2_case_gets_the_carved_table() {
    let dir = tmpdir();
    let path = dir.join("v2.hfscase");
    drop(Case::create(&path, "v2", "e").unwrap());
    let raw = Connection::open(&path).unwrap();
    raw.execute_batch("DROP VIEW av_findings; DROP TABLE av_runs; DROP TABLE av_results; ALTER TABLE evidence DROP COLUMN removed_by; ALTER TABLE evidence DROP COLUMN removed_reason; ALTER TABLE evidence DROP COLUMN removed_at; DROP TABLE bookmark_details; DROP VIEW mail_rows; DROP TABLE message_attachments; DROP TABLE message_raw; DROP TABLE messages; DROP TABLE mail_sources; DROP VIEW event_rows; DROP TABLE event_xml; DROP TABLE events; DROP TABLE event_logs; DROP TABLE bookmark_items; DROP TABLE artifact_images; DROP VIEW artifact_rows; DROP TABLE artifact_runs; DROP TABLE artifacts; DROP VIEW file_metadata_files; DROP TABLE metadata_runs; DROP TABLE file_metadata; DROP VIEW keyword_hit_files; DROP TABLE keyword_hits; DROP TABLE keyword_searches; DROP VIEW hash_hit_files; DROP TABLE carved_hits; DROP TABLE hash_hits; DROP TABLE hashsets; DROP TABLE entropy_tests; ALTER TABLE log DROP COLUMN chain; DROP TABLE carved; PRAGMA user_version = 2;").unwrap();
    drop(raw);
    let case = Case::open(&path).unwrap();
    assert!(case.carved(None).unwrap().is_empty());
    assert!(case.recent_log(30).unwrap().iter().any(|l| l.action == "migrate" && l.detail.contains("2 to 3")));
    let version: i32 = case.conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
    assert_eq!(version, SCHEMA_VERSION);
}

#[test]
fn the_audit_log_is_a_hash_chain() {
    let dir = tmpdir();
    let path = dir.join("chain.hfscase");
    let case = Case::create(&path, "chain", "e").unwrap();
    case.log("one", "first").unwrap();
    case.log("two", "second").unwrap();
    let ok = case.verify_log().unwrap();
    assert!(ok.broken_at.is_none());
    assert_eq!(ok.rows, 3);
    let head = ok.head.clone();
    drop(case);

    let edit = |sql: &str| {
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch(sql).unwrap();
    };
    // Reopening and logging more keeps the chain going.
    let case = Case::open(&path).unwrap();
    case.log("three", "").unwrap();
    assert_eq!(case.verify_log().unwrap().rows, 4);
    drop(case);

    edit("UPDATE log SET detail = 'changed' WHERE id = 2");
    let c = Case::open(&path).unwrap().verify_log().unwrap();
    assert_eq!(c.broken_at.as_ref().map(|b| b.0), Some(2));
    assert_eq!(c.rows, 1);
    edit("UPDATE log SET detail = 'first' WHERE id = 2");
    assert!(Case::open(&path).unwrap().verify_log().unwrap().broken_at.is_none());

    edit("DELETE FROM log WHERE id = 3");
    let c = Case::open(&path).unwrap().verify_log().unwrap();
    assert!(c.broken_at.unwrap().1.contains("missing"));
    // Deleting the newest rows leaves a shorter, valid chain: only a head recorded earlier shows that.
    edit("DELETE FROM log WHERE id >= 3");
    let c = Case::open(&path).unwrap().verify_log().unwrap();
    assert!(c.broken_at.is_none() && c.rows == 2 && c.head != head);
    // A row without a chain value, appended by something else, is caught.
    edit("INSERT INTO log(at, action) VALUES ('x', 'sneaky')");
    assert!(Case::open(&path).unwrap().verify_log().unwrap().broken_at.is_some());
}

#[test]
fn a_log_from_before_the_chain_is_chained_on_upgrade() {
    let dir = tmpdir();
    let path = dir.join("old.hfscase");
    drop(Case::create(&path, "old", "e").unwrap());
    let raw = Connection::open(&path).unwrap();
    raw.execute_batch("UPDATE log SET chain = NULL; INSERT INTO log(at, action, detail) VALUES ('t', 'old-entry', 'x'); DROP VIEW av_findings; DROP TABLE av_runs; DROP TABLE av_results; ALTER TABLE evidence DROP COLUMN removed_by; ALTER TABLE evidence DROP COLUMN removed_reason; ALTER TABLE evidence DROP COLUMN removed_at; DROP TABLE bookmark_details; DROP VIEW mail_rows; DROP TABLE message_attachments; DROP TABLE message_raw; DROP TABLE messages; DROP TABLE mail_sources; DROP VIEW event_rows; DROP TABLE event_xml; DROP TABLE events; DROP TABLE event_logs; DROP TABLE bookmark_items; DROP TABLE artifact_images; DROP VIEW artifact_rows; DROP TABLE artifact_runs; DROP TABLE artifacts; DROP VIEW file_metadata_files; DROP TABLE metadata_runs; DROP TABLE file_metadata; DROP VIEW keyword_hit_files; DROP TABLE keyword_hits; DROP TABLE keyword_searches; DROP VIEW hash_hit_files; DROP TABLE carved_hits; DROP TABLE hash_hits; DROP TABLE hashsets; DROP TABLE entropy_tests; ALTER TABLE log DROP COLUMN chain; PRAGMA user_version = 3;").unwrap();
    drop(raw);
    let case = Case::open(&path).unwrap();
    let c = case.verify_log().unwrap();
    assert!(c.broken_at.is_none());
    assert_eq!(c.rows, 19, "create, the old entry and the seventeen migrate lines");
}

// ---------------------------------------------------------------- carving

fn png_file(idat: usize) -> Vec<u8> {
    fn crc(data: &[u8]) -> u32 {
        let mut c = !0u32;
        for &b in data {
            c ^= b as u32;
            for _ in 0..8 {
                c = if c & 1 == 1 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
        }
        !c
    }
    let chunk = |ty: &[u8; 4], data: &[u8]| {
        let mut body = ty.to_vec();
        body.extend_from_slice(data);
        let mut c = (data.len() as u32).to_be_bytes().to_vec();
        c.extend_from_slice(&body);
        c.extend_from_slice(&crc(&body).to_be_bytes());
        c
    };
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    v.extend(chunk(b"IHDR", &[0, 0, 0, 8, 0, 0, 0, 8, 8, 2, 0, 0, 0]));
    v.extend(chunk(b"IDAT", &(0..idat).map(|i| (i * 31 % 251) as u8).collect::<Vec<_>>()));
    v.extend(chunk(b"IEND", &[]));
    v
}

#[test]
fn carving_a_volume_stores_hashed_results_replaces_them_and_can_save_the_files() {
    let dir = tmpdir();
    let (a, b) = (png_file(900), png_file(3000));
    let image = write_image(&dir, "disk.dd");
    {
        // The volume starts at sector 2048; put the files inside it at cluster-like offsets.
        use std::io::{Seek, SeekFrom};
        let mut f = std::fs::OpenOptions::new().write(true).open(&image).unwrap();
        for (at, data) in [(8192u64, &a), (16384, &b)] {
            f.seek(SeekFrom::Start(2048 * 512 + at)).unwrap();
            f.write_all(data).unwrap();
        }
    }
    let mut case = new_case(&dir);
    let eid = case.add_evidence(&Evidence::open(&image).unwrap(), Some("Disk")).unwrap();
    let vid = case.volume(eid, 0).unwrap().id;

    let out = dir.join("saved");
    let mut seen = Vec::new();
    let opts = ops::CarveOptions { raw: true, export_dir: Some(&out), ..Default::default() };
    let r = ops::carve_volume(&mut case, eid, Some(0), &opts, &mut |p| {
        if let ops::Progress::Carving { done, total } = p {
            seen.push((done, total));
        }
    })
    .unwrap();
    assert_eq!((r.hits, r.extents, r.space_bytes), (2, 1, 2048 * 512));
    assert_eq!(r.by_ext.get("png"), Some(&2));
    assert_eq!(seen.last(), Some(&(2048 * 512, 2048 * 512)), "progress reaches 100%");

    let rows = case.carved(Some(vid)).unwrap();
    assert_eq!(rows.iter().map(|c| (c.offset, c.length, c.ext.as_str())).collect::<Vec<_>>(), vec![(8192, a.len() as u64, "png"), (16384, b.len() as u64, "png")]);
    // The stored hash is that of the file's bytes, and the saved copy is identical.
    let mut s = Scanner::new();
    s.write_all(&a).unwrap();
    assert_eq!(rows[0].md5, s.finish("").md5);
    assert_eq!(std::fs::read(out.join("0000008192.png")).unwrap(), a);
    assert_eq!(std::fs::read(out.join("0000016384.png")).unwrap(), b);
    assert!(rows[0].known.is_none());
    assert!(case.recent_log(10).unwrap().iter().any(|l| l.action == "carve-start"));
    assert!(case.recent_log(10).unwrap().iter().any(|l| l.action == "carve" && l.detail.contains("2 file(s)")));

    // Carving again replaces the earlier results (here with a type filter that finds nothing) and uses the hash set.
    let none = ops::CarveOptions { raw: true, types: Some(vec!["pdf".into()]), ..Default::default() };
    ops::carve_volume(&mut case, eid, Some(0), &none, &mut |_| {}).unwrap();
    assert!(case.carved(Some(vid)).unwrap().is_empty());
    let mut known = hfs_analyze::hashset::KnownHashes::new();
    let list = dir.join("known.txt");
    std::fs::write(&list, format!("{}\n", rows[1].md5)).unwrap();
    known.load(&list).unwrap();
    let with_known = ops::CarveOptions { raw: true, known: Some(&known), ..Default::default() };
    let r = ops::carve_volume(&mut case, eid, Some(0), &with_known, &mut |_| {}).unwrap();
    assert_eq!(r.known_matches, 1);
    let rows = case.carved(None).unwrap();
    assert_eq!(rows.iter().map(|c| c.known).collect::<Vec<_>>(), vec![Some(false), Some(true)]);

    // Choosing what to carve for, then adding to the earlier results: pictures first, then (with "append") nothing
    // else is lost; without it the second carve replaces the first.
    let png_only = ops::CarveOptions { raw: true, types: Some(vec!["png".into()]), ..Default::default() };
    ops::carve_volume(&mut case, eid, Some(0), &png_only, &mut |_| {}).unwrap();
    assert_eq!(case.carved(None).unwrap().len(), 2);
    let gif_too = ops::CarveOptions { raw: true, types: Some(vec!["gif".into()]), append: true, ..Default::default() };
    ops::carve_volume(&mut case, eid, Some(0), &gif_too, &mut |_| {}).unwrap();
    assert_eq!(case.carved(None).unwrap().len(), 2, "no gif in this image, and the pngs are still there");
    // The same offsets found again replace their records instead of failing on the unique key.
    ops::carve_volume(&mut case, eid, Some(0), &ops::CarveOptions { raw: true, append: true, ..Default::default() }, &mut |_| {}).unwrap();
    assert_eq!(case.carved(None).unwrap().len(), 2);
    assert!(case.recent_log(10).unwrap().iter().any(|l| l.detail.contains("added to earlier results") && l.detail.contains("gif")));
    ops::carve_volume(&mut case, eid, Some(0), &ops::CarveOptions { raw: true, types: Some(vec!["gif".into()]), ..Default::default() }, &mut |_| {}).unwrap();
    assert!(case.carved(None).unwrap().is_empty(), "without append the earlier results are replaced");
    ops::carve_volume(&mut case, eid, Some(0), &ops::CarveOptions { raw: true, ..Default::default() }, &mut |_| {}).unwrap();

    // Deleting the evidence takes its carved files with it.
    case.conn.execute("DELETE FROM evidence WHERE id = ?", [eid]).unwrap();
    assert!(case.carved(None).unwrap().is_empty());
}

#[test]
fn a_users_own_signature_carves_stores_and_is_recorded_in_the_audit_trail() {
    let dir = tmpdir();
    // A made-up format: "QZQ!" then a 4-byte little-endian length (of the whole file), then data.
    let file = |n: usize| {
        let mut v = b"QZQ!".to_vec();
        v.extend_from_slice(&((n + 8) as u32).to_le_bytes());
        v.extend((0..n).map(|i| (i * 7 % 251) as u8));
        v
    };
    let (a, b) = (file(300), file(5000));
    let image = write_image(&dir, "disk.dd");
    {
        use std::io::{Seek, SeekFrom};
        let mut f = std::fs::OpenOptions::new().write(true).open(&image).unwrap();
        for (at, data) in [(8192u64, &a), (16384, &b)] {
            f.seek(SeekFrom::Start(2048 * 512 + at)).unwrap();
            f.write_all(data).unwrap();
        }
    }
    let mut case = new_case(&dir);
    let eid = case.add_evidence(&Evidence::open(&image).unwrap(), Some("Disk")).unwrap();
    let sig = hfs_carve::CustomSignature {
        name: "Qzq files".into(),
        ext: "qzq".into(),
        header: "51 5A 51 21 ?? ?? ?? ??".into(),
        header_offset: 0,
        size: hfs_carve::SizeRule::LengthField { offset: 4, width: 4, big_endian: false, adjust: 0 },
        max_len: 1 << 20,
    };
    // No built-in kinds (an empty list) and the custom signature: only the made-up files are found.
    let opts = ops::CarveOptions { raw: true, types: Some(Vec::new()), custom: vec![sig.clone()], ..Default::default() };
    let r = ops::carve_volume(&mut case, eid, Some(0), &opts, &mut |_| {}).unwrap();
    assert_eq!((r.hits, r.by_ext.get("qzq")), (2, Some(&2)));
    let rows = case.carved(None).unwrap();
    assert_eq!(rows.iter().map(|c| (c.offset, c.length, c.ext.as_str(), c.kind.as_str())).collect::<Vec<_>>(), vec![(8192, a.len() as u64, "qzq", "Qzq files (custom)"), (16384, b.len() as u64, "qzq", "Qzq files (custom)")]);
    let mut s = Scanner::new();
    s.write_all(&b).unwrap();
    assert_eq!(rows[1].md5, s.finish("").md5, "the stored hash is that of exactly the file's bytes");
    // The audit trail names the signature in full, so the result can be reproduced.
    let log = case.recent_log(10).unwrap();
    assert!(log.iter().any(|l| l.action == "carve-start" && l.detail.contains("custom signatures: Qzq files (.qzq): header 51 5A 51 21 ?? ?? ?? ??") && l.detail.contains("length in 4 bytes at 4")), "{log:?}");
    assert!(log.iter().any(|l| l.action == "carve" && l.detail.contains("custom signatures only")));
    // Without it nothing is found, and a broken signature stops the carve with a message instead of carving.
    assert_eq!(ops::carve_volume(&mut case, eid, Some(0), &ops::CarveOptions { raw: true, ..Default::default() }, &mut |_| {}).unwrap().hits, 0);
    let broken = hfs_carve::CustomSignature { header: "51 ?? ??".into(), ..sig };
    let err = ops::carve_volume(&mut case, eid, Some(0), &ops::CarveOptions { raw: true, custom: vec![broken], ..Default::default() }, &mut |_| {}).unwrap_err();
    assert!(err.to_string().contains("Qzq files"), "{err}");
}

#[test]
fn a_raw_carve_needs_no_readable_file_system_but_the_unallocated_one_does() {
    let dir = tmpdir();
    let (mut case, eid, _) = with_evidence(&dir);
    // The test partition only looks like NTFS (no MFT), so reading its free space fails clearly...
    let err = ops::carve_volume(&mut case, eid, Some(0), &ops::CarveOptions::default(), &mut |_| {}).unwrap_err();
    assert!(!err.to_string().is_empty());
    // ...while a raw carve of the same partition works and finds nothing in zeros.
    let r = ops::carve_volume(&mut case, eid, Some(0), &ops::CarveOptions { raw: true, ..Default::default() }, &mut |_| {}).unwrap();
    assert_eq!(r.hits, 0);
}

#[test]
fn a_stopped_carve_keeps_the_earlier_results_and_a_stopped_verify_records_nothing() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let dir = tmpdir();
    let image = write_image(&dir, "disk.dd");
    {
        use std::io::{Seek, SeekFrom};
        let mut f = std::fs::OpenOptions::new().write(true).open(&image).unwrap();
        f.seek(SeekFrom::Start(2048 * 512 + 8192)).unwrap();
        f.write_all(&png_file(900)).unwrap();
    }
    let mut case = new_case(&dir);
    let eid = case.add_evidence(&Evidence::open(&image).unwrap(), Some("Disk")).unwrap();
    let vid = case.volume(eid, 0).unwrap().id;
    let opts = ops::CarveOptions { raw: true, ..Default::default() };
    ops::carve_volume(&mut case, eid, Some(0), &opts, &mut |_| {}).unwrap();
    assert_eq!(case.carved(Some(vid)).unwrap().len(), 1);

    let flag = Arc::new(AtomicBool::new(false));
    ops::set_cancel_flag(Some(flag.clone()));
    // Stop part way: the flag goes up on the first progress report.
    let f2 = flag.clone();
    let err = ops::carve_volume(&mut case, eid, Some(0), &opts, &mut |_| f2.store(true, Ordering::Relaxed)).unwrap_err();
    assert!(ops::is_cancel(&err), "{err}");
    assert_eq!(case.carved(Some(vid)).unwrap().len(), 1, "the earlier results are not replaced by a half carve");

    flag.store(true, Ordering::Relaxed);
    let err = ops::verify_evidence(&mut case, eid, &mut |_| {}).unwrap_err();
    assert!(ops::is_cancel(&err));
    assert!(case.evidence_by_id(eid).unwrap().hash_verified.is_none(), "a stopped verify records no hash");

    // With the flag down (or removed) the same calls run to the end.
    flag.store(false, Ordering::Relaxed);
    ops::carve_volume(&mut case, eid, Some(0), &opts, &mut |_| {}).unwrap();
    ops::set_cancel_flag(None);
    ops::verify_evidence(&mut case, eid, &mut |_| {}).unwrap();
}

#[test]
fn a_whole_volume_of_random_bytes_is_flagged_and_an_ordinary_one_is_not() {
    use hfs_analyze::entropy::Verdict;
    use sha2::{Digest, Sha256};
    let dir = tmpdir();
    // write_image makes an MBR disk whose one partition starts at sector 2048 and is 2048 sectors (1 MiB) long.
    let random = write_image(&dir, "random.dd");
    let plain = write_image(&dir, "plain.dd");
    let mut bytes = Vec::new();
    let mut ctr = 0u64;
    while bytes.len() < 2048 * 512 {
        let mut h = Sha256::new();
        h.update(ctr.to_le_bytes());
        bytes.extend_from_slice(&h.finalize());
        ctr += 1;
    }
    bytes.truncate(2048 * 512);
    {
        use std::io::{Seek, SeekFrom};
        let mut f = std::fs::OpenOptions::new().write(true).open(&random).unwrap();
        f.seek(SeekFrom::Start(2048 * 512)).unwrap();
        f.write_all(&bytes).unwrap();
    }
    let mut case = new_case(&dir);
    let e_random = case.add_evidence(&Evidence::open(&random).unwrap(), Some("Random")).unwrap();
    let e_plain = case.add_evidence(&Evidence::open(&plain).unwrap(), Some("Plain")).unwrap();
    let mut seen = 0;
    let r = crate::entropy::test_volume(&mut case, e_random, Some(0), 512, &mut |_| seen += 1).unwrap();
    assert_eq!(r.verdict, Verdict::LooksEncrypted, "{:?}", r.notes);
    assert_eq!(r.bytes, 2048 * 512);
    assert!(seen > 0);
    let p = crate::entropy::test_volume(&mut case, e_plain, Some(0), 512, &mut |_| {}).unwrap();
    assert_ne!(p.verdict, Verdict::LooksEncrypted);

    let vid = case.volume(e_random, 0).unwrap().id;
    let stored = case.entropy_results(vid).unwrap();
    assert_eq!(stored.len(), 1);
    assert!(stored[0].file_id.is_none());
    assert_eq!(stored[0].verdict, Verdict::LooksEncrypted);
    assert_eq!(stored[0].profile.len(), r.profile.len());
    // Testing again replaces the row rather than adding one.
    crate::entropy::test_volume(&mut case, e_random, Some(0), 512, &mut |_| {}).unwrap();
    assert_eq!(case.entropy_results(vid).unwrap().len(), 1);
    assert!(case.recent_log(10).unwrap().iter().any(|l| l.action == "entropy" && l.detail.contains("Possible encryption")));
}

// ---------------------------------------------------------------- hash sets

fn fscan(data: &[u8]) -> hfs_analyze::FileScan {
    let mut s = Scanner::new();
    s.write_all(data).unwrap();
    s.finish("x")
}

fn md5_hex(data: &[u8]) -> String {
    fscan(data).md5
}

#[test]
fn hash_sets_import_formats_and_match_a_case() {
    use crate::hashsets;
    use hfs_analyze::hashlib::Kind;
    let dir = tmpdir();
    let lib = dir.join("lib");
    let (hello, other) = (fscan(b"abc"), fscan(b"something else"));

    // A plain list, an NSRL 2.x style CSV, a JSON list and an NSRL 3.x style SQLite file all import.
    let plain = dir.join("bad.txt");
    std::fs::write(&plain, format!("# list\n{}  hello\nnot a hash\n", hello.md5)).unwrap();
    let nsrl2 = dir.join("NSRLFile.txt");
    std::fs::write(&nsrl2, format!("\"SHA-1\",\"MD5\",\"CRC32\",\"FileName\",\"FileSize\"\n\"{}\",\"{}\",\"00000000\",\"a,b.dll\",\"3\"\n", other.sha1.to_uppercase(), other.md5.to_uppercase())).unwrap();
    let json = dir.join("vic.json");
    std::fs::write(&json, format!("{{\"value\":[{{\"MD5\":\"{}\",\"Category\":1}},{{\"SHA256\":\"{}\"}}]}}", hello.md5, other.sha256)).unwrap();
    let db = dir.join("rds.db");
    {
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute_batch(&format!("CREATE TABLE FILE (sha256 TEXT, sha1 TEXT, md5 TEXT, file_name TEXT); INSERT INTO FILE VALUES ('{}', '{}', '{}', 'q');", hello.sha256.to_uppercase(), hello.sha1.to_uppercase(), hello.md5.to_uppercase())).unwrap();
    }
    let r = hashsets::import_into(&lib, &[plain.clone()], "Bad list", Kind::KnownBad).unwrap();
    assert_eq!((r.meta.counts, r.meta.kind), ([1, 0, 0], Kind::KnownBad));
    let r = hashsets::import_into(&lib, &[nsrl2], "NSRL", Kind::KnownGood).unwrap();
    assert_eq!(r.meta.counts, [1, 1, 0]);
    let r = hashsets::import_into(&lib, &[json], "Vic", Kind::KnownBad).unwrap();
    assert_eq!(r.meta.counts, [1, 0, 1]);
    let r = hashsets::import_into(&lib, &[db], "RDS3", Kind::KnownGood).unwrap();
    assert_eq!(r.meta.counts, [1, 1, 1]);
    assert_eq!(hashsets::library_in(&lib).len(), 4);
    assert!(hashsets::import_into(&lib, &[dir.join("nothing.txt")], "x", Kind::Notable).is_err());
    let junk = dir.join("junk.txt");
    std::fs::write(&junk, "hello\nworld\n").unwrap();
    assert!(hashsets::import_into(&lib, &[junk], "junk", Kind::Notable).unwrap_err().to_string().contains("no MD5"));

    // Match a case: abc is in "Bad list", "Vic" and "RDS3"; "something else" in "NSRL" and "Vic" (SHA-256 only).
    let (mut case, _, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    let ids: HashMap<String, i64> = case.load_entries(vid).unwrap().into_iter().map(|(id, e)| (e.path, id)).collect();
    assert!(hashsets::match_case(&mut case, &[lib.join("Bad list.hfshs")], &mut |_| {}).is_err(), "no hashes yet");
    case.store_scan_results(&[
        ScanRow::from_outcome(ids["docs/hello.txt"], "", &scan_of(b"abc", "hello.txt"), None),
        ScanRow::from_outcome(ids["big.bin"], "", &scan_of(b"something else", "big.bin"), None),
        ScanRow::from_outcome(ids["gone.txt"], "", &scan_of(b"unrelated", "gone.txt"), None),
    ])
    .unwrap();
    let paths: Vec<PathBuf> = ["Bad list", "NSRL", "Vic", "RDS3"].iter().map(|n| lib.join(format!("{n}.hfshs"))).collect();
    let rep = hashsets::match_case(&mut case, &paths, &mut |_| {}).unwrap();
    let counts: Vec<(String, u64)> = rep.sets.iter().map(|s| (s.name.clone(), s.files)).collect();
    assert_eq!(counts, vec![("Bad list".to_string(), 1), ("NSRL".to_string(), 1), ("Vic".to_string(), 2), ("RDS3".to_string(), 1)]);
    let q = query_readonly(case.path(), "SELECT path, group_concat(hash_set, '+') FROM (SELECT * FROM hash_hit_files ORDER BY hash_set) GROUP BY path ORDER BY path").unwrap();
    assert_eq!(q.rows, vec![vec!["big.bin".to_string(), "NSRL+Vic".to_string()], vec!["docs/hello.txt".to_string(), "Bad list+RDS3+Vic".to_string()]]);
    assert_eq!(case.summary().unwrap().known, 2);
    let sets = case.hash_sets().unwrap();
    assert_eq!(sets.len(), 4);
    assert!(sets.iter().all(|s| s.file_sha256.len() == 64));
    assert!(case.recent_log(10).unwrap().iter().any(|l| l.action == "hashset-match" && l.detail.contains("\"Bad list\"") && l.detail.contains("Known bad")));

    // Matching again replaces rather than duplicates; removing a set drops its matches and the flag follows.
    hashsets::match_case(&mut case, &paths[..1], &mut |_| {}).unwrap();
    assert_eq!(case.hash_sets().unwrap().iter().find(|s| s.name == "Bad list").unwrap().files, 1);
    assert_eq!(case.hash_sets().unwrap().len(), 4);
    for n in ["Bad list", "NSRL", "Vic", "RDS3"] {
        assert!(case.remove_hash_set(n).unwrap());
    }
    assert_eq!(case.summary().unwrap().known, 0);
    assert_eq!(md5_hex(b"abc"), hello.md5);
    assert!(hashsets::remove_from(&lib, "nsrl").unwrap());
    assert_eq!(hashsets::library_in(&lib).len(), 3);
}

#[test]
fn hash_sets_match_carved_files_and_an_old_case_upgrades() {
    use crate::hashsets;
    use hfs_analyze::hashlib::Kind;
    let dir = tmpdir();
    let (mut case, _, vid) = with_evidence(&dir);
    let abc = fscan(b"abc");
    let c = |offset: u64, s: &hfs_analyze::FileScan| NewCarved { offset, length: 3, ext: "txt".into(), kind: "text".into(), md5: s.md5.clone(), sha1: s.sha1.clone(), sha256: s.sha256.clone(), entropy: 1.0, known: None };
    case.replace_carved(vid, &[c(0, &abc), c(512, &fscan(b"zzz"))]).unwrap();
    let lib = dir.join("lib");
    let list = dir.join("l.txt");
    std::fs::write(&list, format!("{}\n", abc.sha1)).unwrap();
    let r = hashsets::import_into(&lib, &[list], "L", Kind::Notable).unwrap();
    let rep = hashsets::match_case(&mut case, &[r.path], &mut |_| {}).unwrap();
    assert_eq!((rep.sets[0].files, rep.sets[0].carved), (0, 1));
    let rows = case.carved(Some(vid)).unwrap();
    assert_eq!(rows.iter().map(|c| c.known).collect::<Vec<_>>(), vec![Some(true), Some(false)]);

    // A case written before schema 6 gets the new tables when opened.
    let old = dir.join("old.hfscase");
    drop(Case::create(&old, "old", "me").unwrap());
    {
        let conn = rusqlite::Connection::open(&old).unwrap();
        conn.execute_batch("DROP VIEW av_findings; DROP TABLE av_runs; DROP TABLE av_results; ALTER TABLE evidence DROP COLUMN removed_by; ALTER TABLE evidence DROP COLUMN removed_reason; ALTER TABLE evidence DROP COLUMN removed_at; DROP TABLE bookmark_details; DROP VIEW mail_rows; DROP TABLE message_attachments; DROP TABLE message_raw; DROP TABLE messages; DROP TABLE mail_sources; DROP VIEW event_rows; DROP TABLE event_xml; DROP TABLE events; DROP TABLE event_logs; DROP TABLE bookmark_items; DROP TABLE artifact_images; DROP VIEW artifact_rows; DROP TABLE artifact_runs; DROP TABLE artifacts; DROP VIEW file_metadata_files; DROP TABLE metadata_runs; DROP TABLE file_metadata; DROP VIEW keyword_hit_files; DROP TABLE keyword_hits; DROP TABLE keyword_searches; DROP VIEW hash_hit_files; DROP TABLE carved_hits; DROP TABLE hash_hits; DROP TABLE hashsets; PRAGMA user_version = 5;").unwrap();
    }
    let case = Case::open(&old).unwrap();
    assert!(case.hash_sets().unwrap().is_empty());
    assert!(case.recent_log(16).unwrap().iter().any(|l| l.detail.contains("version 5 to 6")));
}

#[test]
fn hash_set_matching_skips_empty_files() {
    use crate::hashsets;
    use hfs_analyze::hashlib::Kind;
    let dir = tmpdir();
    let (mut case, _, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    let ids: HashMap<String, i64> = case.load_entries(vid).unwrap().into_iter().map(|(id, e)| (e.path, id)).collect();
    case.store_scan_results(&[ScanRow::from_outcome(ids["big.bin"], "", &scan_of(b"", "big.bin"), None), ScanRow::from_outcome(ids["gone.txt"], "", &scan_of(b"abc", "gone.txt"), None)]).unwrap();
    let list = dir.join("l.txt");
    std::fs::write(&list, format!("{}\n{}\n", fscan(b"").md5, fscan(b"abc").md5)).unwrap();
    let r = hashsets::import_into(&dir.join("lib"), &[list], "L", Kind::KnownGood).unwrap();
    let rep = hashsets::match_case(&mut case, &[r.path], &mut |_| {}).unwrap();
    assert_eq!((rep.examined, rep.sets[0].files), (1, 1), "the empty file is not examined or matched");
}

#[test]
fn a_custom_set_is_made_from_selected_files_and_can_be_extended() {
    use crate::hashsets::{self, FromFilesOptions};
    use hfs_analyze::hashlib::{HashSet as SetFile, Kind};
    let dir = tmpdir();
    let lib = dir.join("lib");
    let (mut case, _, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    let ids: HashMap<String, i64> = case.load_entries(vid).unwrap().into_iter().map(|(id, e)| (e.path, id)).collect();
    case.store_scan_results(&[
        ScanRow::from_outcome(ids["docs/hello.txt"], "", &scan_of(b"abc", "hello.txt"), None),
        ScanRow::from_outcome(ids["big.bin"], "", &scan_of(b"", "big.bin"), None),
        ScanRow::from_outcome(ids["gone.txt"], "", &scan_of(b"other", "gone.txt"), None),
    ])
    .unwrap();
    let none = FromFilesOptions::default();

    // A folder selection reaches the files under it (deleted ones only when asked); the folder itself holds no hash.
    assert_eq!(hashsets::files_under(&case, vid, &["docs".to_string()], false).unwrap(), vec![ids["docs/hello.txt"]]);
    assert_eq!(hashsets::files_under(&case, vid, &["DOCS/".to_string()], false).unwrap().len(), 1, "case-insensitive");
    assert_eq!(hashsets::files_under(&case, vid, &[String::new()], false).unwrap().len(), 2, "the whole volume without the deleted file");
    assert_eq!(hashsets::files_under(&case, vid, &[String::new()], true).unwrap().len(), 3);
    assert!(hashsets::files_under(&case, vid, &["do_s".to_string()], true).unwrap().is_empty(), "underscore is not a wildcard");

    let all = hashsets::files_under(&case, vid, &[String::new()], true).unwrap();
    let r = hashsets::create_from_files(&mut case, &lib, "Case evidence", Kind::KnownBad, &all, &none, &mut |_| {}).unwrap();
    // The empty file is left out; the other two contribute MD5, SHA-1 and SHA-256 each.
    assert_eq!((r.selected, r.contributed, r.skipped, r.hashed_now), (3, 2, 1, 0));
    assert_eq!(r.meta.counts, [2, 2, 2]);
    let s = SetFile::open(&r.path).unwrap();
    assert!(s.matches(Some(&fscan(b"abc").md5), None, None) && s.matches(None, None, Some(&fscan(b"other").sha256)));
    assert!(!s.contains_hex(&fscan(b"").md5));
    assert!(s.meta.source.contains("3 file(s) of case"));
    assert!(case.recent_log(10).unwrap().iter().any(|l| l.action == "hashset-create" && l.detail.contains("created") && l.detail.contains("2 of 3")));

    // The name must be new unless adding; adding keeps the kind and the earlier hashes.
    let again = hashsets::create_from_files(&mut case, &lib, "case evidence", Kind::Notable, &all, &none, &mut |_| {});
    assert!(again.unwrap_err().to_string().contains("already exists"));
    let missing = hashsets::create_from_files(&mut case, &lib, "Nothing", Kind::Notable, &all, &FromFilesOptions { add_to_existing: true, ..none.clone() }, &mut |_| {});
    assert!(missing.unwrap_err().to_string().contains("no hash set called"));
    case.store_scan_results(&[ScanRow::from_outcome(ids["big.bin"], "", &scan_of(b"third file", "big.bin"), None)]).unwrap();
    let r = hashsets::create_from_files(&mut case, &lib, "Case evidence", Kind::Notable, &[ids["big.bin"]], &FromFilesOptions { add_to_existing: true, ..none.clone() }, &mut |_| {}).unwrap();
    assert_eq!((r.meta.kind, r.meta.counts), (Kind::KnownBad, [3, 3, 3]));
    assert!(r.meta.source.contains("plus"));
    assert!(case.recent_log(10).unwrap().iter().any(|l| l.detail.contains("extended")));

    // Bookmarks and queries select files too; a folder alone, or files without usable hashes, say so.
    case.add_bookmark(Some(vid), Some("docs/hello.txt"), "Notes", "x").unwrap();
    assert_eq!(hashsets::bookmarked_files(&case).unwrap(), vec![ids["docs/hello.txt"]]);
    let q = hashsets::files_by_query(case.path(), "SELECT id, path FROM files WHERE path LIKE '%.txt' ORDER BY path").unwrap();
    assert_eq!(q.len(), 2);
    let e = hashsets::create_from_files(&mut case, &lib, "Folders", Kind::Notable, &[ids["docs"]], &none, &mut |_| {}).unwrap_err();
    assert!(e.to_string().contains("no files"), "{e}");
    // Without a stored hash (and no request to hash) there is nothing to take.
    let (mut fresh, _, v2) = with_evidence(&tmpdir());
    fresh.ingest_files(v2, &tree()).unwrap();
    let all2 = hashsets::files_under(&fresh, v2, &[String::new()], true).unwrap();
    let e = hashsets::create_from_files(&mut fresh, &lib, "Unhashed", Kind::Notable, &all2, &none, &mut |_| {}).unwrap_err();
    assert!(e.to_string().contains("usable hash"), "{e}");
}

// ---------------------------------------------------------------- keyword lists and searches

#[test]
fn saved_keyword_lists_round_trip_and_import_text() {
    use crate::keywords::{self, KeywordList};
    use hfs_analyze::keyword::Options;
    let dir = tmpdir().join("kw");
    let opts = Options { regex: true, case_insensitive: false, whole_word: false, ascii: false, utf16le: true, utf16be: true, context: 40 };
    let list = KeywordList { name: "Case terms".into(), description: "from the intake form".into(), terms: vec!["alpha".into(), r"\d{4}".into(), "  ".into()], options: opts.clone() };
    keywords::save_into(&dir, &list).unwrap();
    // Blank keywords are dropped; every option comes back; the name is found in any case.
    let back = keywords::find_in(&dir, "CASE terms").unwrap();
    assert_eq!((back.terms.clone(), back.description.as_str(), back.options.clone()), (vec!["alpha".to_string(), r"\d{4}".to_string()], "from the intake form", opts));
    // Saving again replaces; another name that maps to the same file is refused; nothing to save is refused.
    keywords::save_into(&dir, &KeywordList { terms: vec!["beta".into()], ..list.clone() }).unwrap();
    assert_eq!(keywords::library_in(&dir).len(), 1);
    assert_eq!(keywords::find_in(&dir, "case terms").unwrap().terms, vec!["beta"]);
    let a = KeywordList { name: "a/b".into(), terms: vec!["x".into()], ..list.clone() };
    keywords::save_into(&dir, &a).unwrap();
    let clash = KeywordList { name: "a_b".into(), ..a.clone() };
    assert!(keywords::save_into(&dir, &clash).unwrap_err().to_string().contains("another list"));
    assert!(keywords::save_into(&dir, &KeywordList { name: "empty".into(), terms: vec![" ".into()], ..list.clone() }).is_err());
    assert!(keywords::save_into(&dir, &KeywordList { name: " ".into(), ..list.clone() }).is_err());
    assert_eq!(keywords::library_in(&dir).iter().map(|l| l.name.as_str()).collect::<Vec<_>>(), vec!["a/b", "Case terms"]);
    assert!(keywords::remove_from(&dir, "A/B").unwrap());
    assert!(!keywords::remove_from(&dir, "a/b").unwrap());

    // Text lists: comments (a hash and a space), blank lines, CRLF, a UTF-8 byte-order mark, UTF-16 files.
    let t = dir.join("terms.txt");
    std::fs::write(&t, "\u{feff}# my list\r\nfirst\r\n\r\n  second phrase  \r\n#hashtag\r\n#\r\n").unwrap();
    assert_eq!(keywords::read_text_list(&t).unwrap(), vec!["first", "second phrase", "#hashtag"]);
    let u = dir.join("utf16.txt");
    let mut bytes = vec![0xff, 0xfe];
    bytes.extend("caf\u{e9}\r\nnaïve\r\n".encode_utf16().flat_map(u16::to_le_bytes));
    std::fs::write(&u, bytes).unwrap();
    assert_eq!(keywords::read_text_list(&u).unwrap(), vec!["caf\u{e9}", "naïve"]);
    std::fs::write(&t, "# only a comment\n\n").unwrap();
    assert!(keywords::read_text_list(&t).is_err());
    let out = dir.join("out.txt");
    keywords::export_text(&back, &out).unwrap();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "alpha\n\\d{4}\n");
}

#[test]
fn keyword_hits_are_stored_bookmarked_deleted_and_an_old_case_upgrades() {
    use hfs_analyze::keyword::{Encoding, Hit, ItemHit};
    let dir = tmpdir();
    let (mut case, _, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    let ids: HashMap<String, i64> = case.load_entries(vid).unwrap().into_iter().map(|(id, e)| (e.path, id)).collect();
    case.conn.execute("INSERT INTO keyword_searches(name, terms, options, scope, created_at) VALUES ('s', 'alpha\nbeta', 'plain', 'x', 't')", []).unwrap();
    let sid = case.conn.last_insert_rowid();
    let hit = |term: usize, offset: u64, part: &str| ItemHit { part: part.into(), hit: Hit { term, encoding: Encoding::Ascii, offset, length: 5, before: "b ".into(), matched: "alpha".into(), after: " a".into() } };
    let terms = vec!["alpha".to_string(), "beta".to_string()];
    case.insert_keyword_hits(
        sid,
        &[
            (ids["docs/hello.txt"], String::new(), hit(0, 10, "")),
            (ids["docs/hello.txt"], String::new(), hit(0, 90, "")),
            (ids["docs/hello.txt"], String::new(), hit(1, 5, "word/document.xml")),
            (ids["big.bin"], "Zone.Identifier".into(), hit(0, 1, "")),
        ],
        &terms,
    )
    .unwrap();
    let q = query_readonly(case.path(), "SELECT term, count(*), min(offset) FROM keyword_hits GROUP BY term ORDER BY term").unwrap();
    assert_eq!(q.rows, vec![vec!["alpha".to_string(), "3".into(), "1".into()], vec!["beta".into(), "1".into(), "5".into()]]);
    let v = query_readonly(case.path(), "SELECT path, term, context FROM keyword_hit_files WHERE search_id = 1 AND part = '' AND offset = 10").unwrap();
    assert_eq!(v.rows, vec![vec!["docs/hello.txt".to_string(), "alpha".into(), "b alpha a".into()]]);

    // One bookmark per file and keyword, once only; the first hit's place is in the comment.
    assert_eq!(case.bookmark_keyword_hits(sid, None).unwrap(), 3);
    assert_eq!(case.bookmark_keyword_hits(sid, None).unwrap(), 0);
    let b = case.bookmarks().unwrap();
    assert_eq!(b.len(), 3);
    assert!(b.iter().all(|x| x.folder == "Keyword hits: s"));
    assert!(b.iter().any(|x| x.comment == "keyword \"alpha\": 2 hit(s), first at offset 10" && x.path.as_deref() == Some("docs/hello.txt")));
    assert!(b.iter().any(|x| x.comment.contains("in word/document.xml")));
    assert!(case.bookmark_keyword_hits(99, None).is_err());
    assert_eq!(case.bookmark_keyword_hits(sid, Some(&["zzz".to_string()])).unwrap(), 0);

    let s = case.keyword_searches().unwrap();
    assert_eq!((s.len(), s[0].name.as_str()), (1, "s"));
    // Hits go with the search; reloading a volume's file list (which replaces its files) removes the hits on them.
    assert!(case.delete_keyword_search(sid).unwrap());
    assert!(!case.delete_keyword_search(sid).unwrap());
    assert_eq!(query_readonly(case.path(), "SELECT count(*) FROM keyword_hits").unwrap().rows[0][0], "0");
    assert!(case.recent_log(10).unwrap().iter().any(|l| l.action == "keyword-delete"));

    // A case from before keyword searches gets the tables when opened.
    let old = dir.join("old7.hfscase");
    drop(Case::create(&old, "old", "me").unwrap());
    rusqlite::Connection::open(&old).unwrap().execute_batch("DROP VIEW av_findings; DROP TABLE av_runs; DROP TABLE av_results; ALTER TABLE evidence DROP COLUMN removed_by; ALTER TABLE evidence DROP COLUMN removed_reason; ALTER TABLE evidence DROP COLUMN removed_at; DROP TABLE bookmark_details; DROP VIEW mail_rows; DROP TABLE message_attachments; DROP TABLE message_raw; DROP TABLE messages; DROP TABLE mail_sources; DROP VIEW event_rows; DROP TABLE event_xml; DROP TABLE events; DROP TABLE event_logs; DROP TABLE bookmark_items; DROP TABLE artifact_images; DROP VIEW artifact_rows; DROP TABLE artifact_runs; DROP TABLE artifacts; DROP VIEW file_metadata_files; DROP TABLE metadata_runs; DROP TABLE file_metadata; DROP VIEW keyword_hit_files; DROP TABLE keyword_hits; DROP TABLE keyword_searches; PRAGMA user_version = 6;").unwrap();
    let case = Case::open(&old).unwrap();
    assert!(case.keyword_searches().unwrap().is_empty());
    assert!(case.recent_log(16).unwrap().iter().any(|l| l.detail.contains("version 6 to 7")));
}

// ---------------------------------------------------------------- full-text index

#[test]
fn index_queries_are_translated_safely() {
    use crate::index::{translate_query as q, Tokenizer::{Substring, Words}};
    assert_eq!(q("veracrypt password", Words).unwrap(), "\"veracrypt\" \"password\"");
    assert_eq!(q("\"exact phrase\" OR other*", Words).unwrap(), "\"exact phrase\" OR \"other\"*");
    assert_eq!(q("(a OR b) NOT c", Words).unwrap(), "( \"a\" OR \"b\" ) NOT \"c\"");
    // FTS5 syntax characters and operators in lower case are plain text; quotes inside are doubled.
    assert_eq!(q("a-b c:d NEAR/2 or", Words).unwrap(), "\"a-b\" \"c:d\" \"NEAR/2\" \"or\"");
    assert_eq!(q("say \"hi\"there", Words).unwrap(), "\"say\" \"hi\" \"there\"");
    assert_eq!(q("***  ---", Words).unwrap_err(), "type at least one word to search for");
    assert!(q("", Words).is_err());
    // A substring index has no prefix operator and needs three letters.
    assert_eq!(q("crypt*", Substring).unwrap(), "\"crypt\"");
    assert!(q("ab", Substring).unwrap_err().contains("too short"));
    assert!(q("\"ab cd\"", Substring).is_ok());
}

#[test]
fn an_index_is_searched_with_phrases_operators_ranking_snippets_and_belongs_to_its_case() {
    use crate::index::{self, IndexOptions, SearchOptions, Store, Tokenizer};
    use hfs_analyze::text::Doc;
    let dir = tmpdir();
    let (mut case, _, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    let ids: HashMap<String, i64> = case.load_entries(vid).unwrap().into_iter().map(|(id, e)| (e.path, id)).collect();
    assert!(index::info(&case).unwrap().is_none());
    assert!(index::search(&case, "x", &SearchOptions::default()).unwrap_err().to_string().contains("no index"));
    let path = index::index_path(case.path());
    assert_eq!(path.extension().unwrap(), "hfsindex");
    let id = case.case_id().unwrap();
    assert_eq!(case.case_id().unwrap(), id, "stable");
    {
        let s = Store::open_write(&path, &id, Tokenizer::Words).unwrap();
        let d = |part: &str, text: &str| Doc { part: part.into(), text: text.into() };
        s.add(&[
            (ids["docs/hello.txt"], vid, d("", "The quick brown fox jumps over the lazy dog. VeraCrypt volume password"), false),
            (ids["docs/hello.txt"], vid, d("word/document.xml", "Meeting notes: the password was changed"), false),
            (ids["big.bin"], vid, d("", "Caf\u{e9} receipts and quick notes"), true),
            (ids["gone.txt"], vid, d("", "nothing relevant here"), false),
        ])
        .unwrap();
        s.conn.execute("INSERT INTO volumes(volume_id, built_at, complete, files_read, docs, text_bytes, skipped, options) VALUES (?, 't', 1, 3, 4, 10, 'binary (not text): 2', 'words')", [vid]).unwrap();
    }
    let o = SearchOptions::default();
    let find = |q: &str| -> Vec<(String, String)> { index::search(&case, q, &o).unwrap().hits.iter().map(|h| (h.path.clone(), h.part.clone())).collect() };
    let mut both = find("password");
    both.sort();
    assert_eq!(both, vec![("docs/hello.txt".to_string(), "".to_string()), ("docs/hello.txt".to_string(), "word/document.xml".to_string())]);
    assert_eq!(find("\"quick brown\"").len(), 1);
    assert_eq!(find("quick NOT brown"), vec![("big.bin".to_string(), "".to_string())]);
    assert_eq!(find("quick OR relevant").len(), 3);
    assert_eq!(find("cafe"), vec![("big.bin".to_string(), "".to_string())], "accents are ignored");
    assert_eq!(find("vera*").len(), 1, "prefix");
    assert_eq!(find("crypt").len(), 0, "a words index does not match inside words");
    assert_eq!(find("PASSWORD"), find("password"), "case is ignored");
    // Snippets mark the matched words; the total counts documents even when the list is cut short.
    let r = index::search(&case, "password", &SearchOptions { limit: 1, ..Default::default() }).unwrap();
    assert_eq!((r.hits.len(), r.total), (1, 2));
    assert!(r.hits[0].snippet.contains(index::MARK_START) && r.hits[0].snippet.contains(index::MARK_END));
    assert_eq!(r.fts_query, "\"password\"");
    // Only one volume.
    assert_eq!(index::search(&case, "password", &SearchOptions { volume_id: Some(vid + 99), ..Default::default() }).unwrap().total, 0);
    // A saved list runs keyword by keyword, with a count each; an unusable keyword is reported, not fatal.
    let (hits, counts, problems) = index::search_list(&case, &["fox".to_string(), "password".to_string(), "***".to_string()], &o).unwrap();
    assert_eq!(counts, vec![("fox".to_string(), 1), ("password".to_string(), 2), ("***".to_string(), 0)]);
    assert_eq!((hits.len(), problems.len()), (3, 1));
    // Bookmarks: one per file (two documents of one file give one bookmark), once only.
    let all = index::search(&case, "password", &o).unwrap().hits;
    assert_eq!(index::bookmark_hits(&mut case, "password", &all).unwrap(), 1);
    assert_eq!(index::bookmark_hits(&mut case, "password", &all).unwrap(), 0);
    let b = case.bookmarks().unwrap();
    assert_eq!((b.len(), b[0].folder.as_str(), b[0].path.as_deref()), (1, "Index search: password", Some("docs/hello.txt")));
    assert!(b[0].comment.contains("2 matching document(s)"));
    // Status.
    let info = index::info(&case).unwrap().unwrap();
    assert_eq!((info.docs, info.tokenizer, info.volumes.len(), info.volumes[0].complete), (4, Tokenizer::Words, 1, true));
    assert!(info.size_bytes > 0 && info.text_chars > 50);
    // A different tokenizer cannot be mixed in; another case's index is refused; deleting removes the files.
    assert!(Store::open_write(&path, &id, Tokenizer::Substring).is_err());
    let (other_case, _, _) = with_evidence(&tmpdir());
    std::fs::copy(&path, index::index_path(other_case.path())).unwrap();
    assert!(index::info(&other_case).unwrap_err().to_string().contains("another case"));
    assert!(index::delete(&case).unwrap());
    assert!(!path.exists() && index::info(&case).unwrap().is_none() && !index::delete(&case).unwrap());
    assert!(case.recent_log(5).unwrap().iter().any(|l| l.action == "index-delete"));
    let _ = IndexOptions::default();
}

#[test]
fn a_substring_index_finds_text_inside_words() {
    use crate::index::{self, SearchOptions, Store, Tokenizer};
    use hfs_analyze::text::Doc;
    let dir = tmpdir();
    let (mut case, _, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    let ids: HashMap<String, i64> = case.load_entries(vid).unwrap().into_iter().map(|(id, e)| (e.path, id)).collect();
    let s = Store::open_write(&index::index_path(case.path()), &case.case_id().unwrap(), Tokenizer::Substring).unwrap();
    s.add(&[(ids["big.bin"], vid, Doc { part: String::new(), text: "Installed VeraCrypt-1.24 setup.exe".into() }, false)]).unwrap();
    drop(s);
    let o = SearchOptions::default();
    assert_eq!(index::search(&case, "crypt", &o).unwrap().total, 1);
    assert_eq!(index::search(&case, "\"racry\"", &o).unwrap().total, 1);
    assert_eq!(index::search(&case, "setup.exe", &o).unwrap().total, 1, "punctuation is part of the text");
    assert!(index::search(&case, "ab", &o).unwrap_err().to_string().contains("too short"));
    assert_eq!(index::search(&case, "VERACRYPT", &o).unwrap().total, 1);
}

#[test]
fn unallocated_strings_are_searchable_and_an_older_index_file_is_upgraded() {
    use crate::index::{self, SearchOptions, Store, Tokenizer};
    let dir = tmpdir();
    let (mut case, _, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    let ids: HashMap<String, i64> = case.load_entries(vid).unwrap().into_iter().map(|(id, e)| (e.path, id)).collect();
    let path = index::index_path(case.path());
    let id = case.case_id().unwrap();
    {
        // An index file from before kind and offset existed: made by hand with the old tables.
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE docs (id INTEGER PRIMARY KEY, file_id INTEGER NOT NULL, volume_id INTEGER NOT NULL, part TEXT NOT NULL DEFAULT '', chars INTEGER NOT NULL, truncated INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE volumes (volume_id INTEGER PRIMARY KEY, built_at TEXT NOT NULL, complete INTEGER NOT NULL, files_read INTEGER NOT NULL, docs INTEGER NOT NULL, text_bytes INTEGER NOT NULL, skipped TEXT NOT NULL, options TEXT NOT NULL);
             CREATE VIRTUAL TABLE text USING fts5(content, tokenize = 'unicode61 remove_diacritics 2');",
        )
        .unwrap();
        conn.execute("INSERT INTO meta VALUES ('case_id', ?)", [&id]).unwrap();
        conn.execute("INSERT INTO meta VALUES ('tokenizer', 'words')", []).unwrap();
    }
    let s = Store::open_write(&path, &id, Tokenizer::Words).unwrap();
    s.add(&[(ids["docs/hello.txt"], vid, hfs_analyze::text::Doc { part: String::new(), text: "a file with the word zebra in it".into() }, false)]).unwrap();
    s.add_unallocated(vid, &[(0x1234000, "deleted memo about the zebra crossing\nsecret zebra plan".into()), (0x5000000, "unrelated strings".into())]).unwrap();
    drop(s);
    let r = index::search(&case, "zebra", &SearchOptions::default()).unwrap();
    assert_eq!(r.total, 2);
    let un = r.hits.iter().find(|h| h.unallocated).unwrap();
    assert_eq!((un.path.as_str(), un.part.as_str(), un.offset, un.file_id, un.volume_id), ("(unallocated space)", "unallocated @ 0x1234000", Some(0x1234000), 0, vid));
    let f = r.hits.iter().find(|h| !h.unallocated).unwrap();
    assert_eq!((f.path.as_str(), f.offset), ("docs/hello.txt", None));
    // Bookmarks are for files; unallocated hits are left out.
    assert_eq!(index::bookmark_hits(&mut case, "zebra", &r.hits).unwrap(), 1);
    assert_eq!(index::search(&case, "unrelated", &SearchOptions::default()).unwrap().hits[0].offset, Some(0x5000000));
    // Indexing a volume again replaces everything of it, unallocated chunks included.
    let s = Store::open_write(&path, &id, Tokenizer::Words).unwrap();
    s.delete_volume(vid).unwrap();
    drop(s);
    assert_eq!(index::search(&case, "zebra", &SearchOptions::default()).unwrap().total, 0);
}

#[test]
fn strings_of_binary_data_keep_ascii_and_utf16_text_once() {
    use hfs_analyze::text::{strings, StringsOptions};
    let mut d: Vec<u8> = vec![0, 1, 2, 0xFF, 0xFE];
    d.extend_from_slice(b"C:\\Windows\\System32\\config\\SAM");
    d.extend_from_slice(&[0, 0, 7, 9]);
    d.extend("password manager.exe".encode_utf16().flat_map(u16::to_le_bytes));
    d.extend_from_slice(&[0xAA, 0xBB]);
    d.push(0); // odd alignment for the next UTF-16 string
    d.extend("odd aligned text".encode_utf16().flat_map(u16::to_le_bytes));
    d.extend_from_slice(&[0, 0, 0xFF, 0xFF]);
    d.extend_from_slice(b"C:\\Windows\\System32\\config\\SAM"); // repeated: kept once
    d.extend_from_slice(b"short\x00ab\x00");
    let t = strings(&d, &StringsOptions { min_len: 6, max_bytes: 1 << 20 });
    let lines: Vec<&str> = t.lines().collect();
    assert_eq!(lines.iter().filter(|l| **l == "C:\\Windows\\System32\\config\\SAM").count(), 1);
    assert!(lines.contains(&"password manager.exe") && lines.contains(&"odd aligned text"), "{lines:?}");
    assert!(!lines.iter().any(|l| l.len() < 6));
    let capped = strings(&d, &StringsOptions { min_len: 6, max_bytes: 40 });
    assert!(capped.len() <= 40 && !capped.is_empty());
}

#[test]
fn files_are_bookmarked_in_bulk_once_per_folder() {
    let dir = tmpdir();
    let (mut case, _, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    let ids: HashMap<String, i64> = case.load_entries(vid).unwrap().into_iter().map(|(id, e)| (e.path, id)).collect();
    let pick = [ids["docs/hello.txt"], ids["big.bin"]];
    assert_eq!(case.bookmark_files(&pick, "Gallery selection", "selected in the gallery").unwrap(), 2);
    assert_eq!(case.bookmark_files(&pick, "Gallery selection", "again").unwrap(), 0, "once per file and folder");
    assert_eq!(case.bookmark_files(&pick[..1], "Another folder", "x").unwrap(), 1);
    let b = case.bookmarks().unwrap();
    assert_eq!(b.len(), 3);
    assert!(b.iter().any(|x| x.folder == "Gallery selection" && x.path.as_deref() == Some("docs/hello.txt") && x.comment == "selected in the gallery"));
    assert!(case.recent_log(5).unwrap().iter().any(|l| l.action == "bookmark-files"));
}

#[test]
fn quick_report_content_escaping_and_log() {
    let dir = tmpdir();
    let (mut case, _eid, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    case.add_bookmark(Some(vid), Some("docs/hello.txt"), "Key findings", "has <script>alert(1)</script> & \"quotes\"").unwrap();
    case.add_bookmark(None, None, "Case notes", "just a note").unwrap();
    // A bookmarked timeline row (an artifact) with markup in its name and detail.
    let mark = crate::timemarks::TimelineMark { kind: "artifact".into(), volume_id: Some(vid), ref_id: 1, time: Some(1_572_993_325), category: "Program execution".into(), source: "BAM".into(), name: "notepad <b>.exe".into(), detail: "Run count: 3 & more".into() };
    case.bookmark_timeline(&[mark], "Key findings", "seen at the time").unwrap();

    let out = dir.join("r.html");
    let r = report::quick_report(&case, &out, &report::ReportOptions::default()).unwrap();
    let html = std::fs::read_to_string(&out).unwrap();
    // Escaped, never raw markup from the case.
    assert!(!html.contains("<script>alert"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;quotes&quot;"));
    assert!(html.contains("Test case") && html.contains("J. Examiner") && html.contains("Laptop"));
    assert!(html.contains("docs/hello.txt") && html.contains("(case note)"));
    assert!(html.contains("Hash chain intact"));
    assert_eq!(r.bookmarks, 3);
    assert!(r.log_intact);
    // The timeline row: what it was, its time (evidence zone and UTC) and what it said, escaped.
    assert!(html.contains("notepad &lt;b&gt;.exe") && !html.contains("notepad <b>"), "{html}");
    assert!(html.contains("Program execution: BAM") && html.contains("2019-11-05 22:35:25") && html.contains("Run count: 3 &amp; more"));
    assert!(html.contains("seen at the time"));

    // The CSV is written beside it, and the report's hash is in the audit log.
    let csv = std::fs::read_to_string(r.csv.as_ref().unwrap()).unwrap();
    assert!(csv.lines().next().unwrap().ends_with("Item kind,Item time (evidence zone),Item time (UTC),Item category,Item source,Item name,Item detail,Flag,Part,Excerpt"));
    assert!(csv.contains("artifact,") && csv.contains("2019-11-05 22:35:25") && csv.contains("notepad <b>.exe"));
    assert!(csv.starts_with("Folder,Comment,Evidence") && csv.contains("\"has <script>alert(1)</script> & \"\"quotes\"\"\""));
    let logged = case.recent_log(1).unwrap().remove(0);
    assert_eq!(logged.action, "report");
    assert!(logged.detail.contains(&r.sha256));
    use sha2::{Digest, Sha256};
    let actual: String = Sha256::digest(std::fs::read(&out).unwrap()).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(actual, r.sha256);
    assert!(case.verify_log().unwrap().broken_at.is_none());

    // Never overwrites; a folder filter leaves the other folder out.
    assert!(report::quick_report(&case, &out, &report::ReportOptions::default()).is_err());
    let o2 = dir.join("r2.html");
    let opts = report::ReportOptions { folders: Some(vec!["Case notes".into()]), csv: false, log_rows: 0, ..Default::default() };
    let r2 = report::quick_report(&case, &o2, &opts).unwrap();
    assert_eq!(r2.bookmarks, 1);
    assert!(!std::fs::read_to_string(&o2).unwrap().contains("docs/hello.txt"));
    assert!(r2.csv.is_none() && !dir.join("r2-bookmarks.csv").exists());
    // Single bookmarks can be picked by id: all three, then one, then none.
    let ids: Vec<i64> = case.conn.prepare("SELECT id FROM bookmarks ORDER BY id").unwrap().query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    assert_eq!(ids.len(), 3);
    for (pick, want) in [(ids.clone(), 3), (vec![ids[0]], 1), (vec![], 0)] {
        let o = dir.join(format!("pick{want}.html"));
        let opts = report::ReportOptions { bookmarks: Some(pick), csv: false, log_rows: 0, ..Default::default() };
        assert_eq!(report::quick_report(&case, &o, &opts).unwrap().bookmarks, want);
    }
}

#[test]
fn event_presets_select_the_right_rows_and_xml_round_trips() {
    use std::io::Write;
    let dir = tmpdir();
    let (case, _eid, vid) = with_evidence(&dir);
    case.conn.execute("INSERT INTO event_logs(volume_id, path, name, size, events, problems, read_at) VALUES (?, 'Windows/System32/winevt/Logs/Security.evtx', 'Security.evtx', 1, 5, 0, 't')", [vid]).unwrap();
    let log_id = case.conn.last_insert_rowid();
    let add = |id: i64, provider: &str, event_id: i64, data: &str| {
        case.conn.execute("INSERT INTO events(log_id, record_id, filetime, time, event_id, level, provider, summary, data) VALUES (?, ?, 0, 1000, ?, 4, ?, '', ?)", rusqlite::params![log_id, id, event_id, provider, data]).unwrap();
        case.conn.last_insert_rowid()
    };
    let sec = "Microsoft-Windows-Security-Auditing";
    let a = add(1, sec, 4624, "LogonType=10");
    add(2, sec, 4625, "");
    add(3, "Other-Provider", 4624, ""); // same id, wrong provider: not a logon
    add(4, "Microsoft-Windows-Kernel-PnP", 410, "DeviceInstanceId=USBSTOR#Disk&Ven_PNY");
    add(5, "Microsoft-Windows-Kernel-PnP", 410, "DeviceInstanceId=SWD#PRINTENUM#x"); // a virtual device: left out of "usb"
    let count = |p: &str| -> i64 {
        let q = format!("SELECT COUNT(*) FROM event_rows WHERE {}", events::preset(p).unwrap().condition());
        match &query_values(case.path(), &q, &[]).unwrap().rows[0][0] {
            SqlValue::Integer(n) => *n,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(count("logons"), 2);
    assert_eq!(count("failed-logons"), 1);
    assert_eq!(count("usb"), 1);
    assert_eq!(count("services"), 0);
    assert!(events::preset("LOGONS").is_some() && events::preset("nope").is_none());

    // XML is stored compressed and comes back as written.
    let xml = "<Event><System><EventID>4624</EventID></System></Event>";
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    z.write_all(xml.as_bytes()).unwrap();
    case.conn.execute("INSERT INTO event_xml(event_id, xml) VALUES (?, ?)", rusqlite::params![a, z.finish().unwrap()]).unwrap();
    assert_eq!(events::xml_of(&case, a).unwrap(), xml);
    // Deleting a log removes its events and their XML.
    case.conn.execute("DELETE FROM event_logs WHERE id = ?", [log_id]).unwrap();
    let left: i64 = case.conn.query_row("SELECT (SELECT COUNT(*) FROM events) + (SELECT COUNT(*) FROM event_xml)", [], |r| r.get(0)).unwrap();
    assert_eq!(left, 0);
}

#[test]
fn removing_evidence_is_soft_logged_and_restorable() {
    let dir = tmpdir();
    let (case, eid, _vid) = with_evidence(&dir);
    assert!(case.remove_evidence(eid, "  ", "AB").is_err(), "a reason is required");
    case.remove_evidence(eid, "wrong device", "AB").unwrap();
    let ev = case.evidence_by_id(eid).unwrap();
    let r = ev.removed.expect("removed");
    assert_eq!((r.reason.as_str(), r.by.as_str()), ("wrong device", "AB"));
    assert!(case.remove_evidence(eid, "again", "AB").is_err());
    assert_eq!(case.volumes(eid).unwrap().len(), 1, "nothing is deleted");
    case.restore_evidence(eid, "AB").unwrap();
    assert!(case.evidence_by_id(eid).unwrap().removed.is_none());
    assert!(case.restore_evidence(eid, "AB").is_err());
    let actions: Vec<String> = case.recent_log(10).unwrap().into_iter().map(|l| l.action).collect();
    assert!(actions.contains(&"remove-evidence".to_string()) && actions.contains(&"restore-evidence".to_string()));
    assert!(case.verify_log().unwrap().broken_at.is_none());
}

#[test]
fn gps_pictures_are_listed_exported_to_kml_and_follow_removal() {
    let dir = tmpdir();
    let (mut case, eid, vid) = with_evidence(&dir);
    case.ingest_files(vid, &[entry(10, 5, "DCIM/a.jpg", false, false), entry(11, 5, "DCIM/nofix.jpg", false, false)]).unwrap();
    let ids: Vec<i64> = ["DCIM/a.jpg", "DCIM/nofix.jpg"].iter().map(|p| case.conn.query_row("SELECT id FROM files WHERE path = ?", [p], |r| r.get(0)).unwrap()).collect();
    for (id, pos) in [(ids[0], "34.058333, -118.245833"), (ids[1], "0.000000, 0.000000")] {
        case.conn.execute("INSERT INTO file_metadata(file_id, grp, key, value) VALUES (?, 'GPS', 'Position', ?)", rusqlite::params![id, pos]).unwrap();
    }
    case.conn.execute("INSERT INTO file_metadata(file_id, grp, key, value) VALUES (?, 'Date', 'Taken (EXIF DateTimeOriginal)', '2019:10:24 15:57:44')", [ids[0]]).unwrap();
    let pics = case.gps_pictures().unwrap();
    assert_eq!(pics.len(), 1, "the (0, 0) position is not a fix");
    assert_eq!((pics[0].lat, pics[0].lon, pics[0].taken.as_str()), (34.058333, -118.245833, "2019:10:24 15:57:44"));
    let out = dir.join("gps.kml");
    let (_, n) = case.export_gps_kml(&out).unwrap();
    assert_eq!(n, 1);
    let kml = std::fs::read_to_string(&out).unwrap();
    assert!(kml.contains("<coordinates>-118.245833,34.058333,0</coordinates>") && kml.contains("DCIM/a.jpg"));
    assert!(case.export_gps_kml(&out).is_err(), "never overwrites");
    assert!(case.recent_log(5).unwrap().iter().any(|l| l.action == "export-gps-kml"));
    case.remove_evidence(eid, "test", "AB").unwrap();
    assert!(case.gps_pictures().unwrap().is_empty(), "removed evidence is left out");
}

#[test]
fn antivirus_verdicts_are_stored_listed_and_removed_with_the_files() {
    use crate::av::{flush_batch, Stored};
    let dir = tmpdir();
    let (mut case, _, vid) = with_evidence(&dir);
    case.ingest_files(vid, &tree()).unwrap();
    let loaded = case.load_entries(vid).unwrap();
    let id_of = |p: &str| loaded.iter().find(|(_, e)| e.path == p).unwrap().0;
    let mut batch = vec![
        Stored { file_id: id_of("big.bin"), verdict: "Infected", signature: Some("Win.Trojan.Agent-1".into()), detail: None },
        Stored { file_id: id_of("docs/hello.txt"), verdict: "Clean", signature: None, detail: None },
    ];
    flush_batch(&mut case, &mut batch, "ClamAV 1.4.2/27500/test").unwrap();
    assert!(batch.is_empty());
    let t = crate::query_values(&dir.join("t.hfscase"), "SELECT path, signature, engine FROM av_findings", &[]).unwrap();
    assert_eq!(t.rows.len(), 1, "only the infected file is a finding");
    assert_eq!(format!("{:?}", t.rows[0][0]), "Text(\"big.bin\")");
    // A second verdict for the same file replaces the first rather than adding a row.
    let mut again = vec![Stored { file_id: id_of("big.bin"), verdict: "Clean", signature: None, detail: None }];
    flush_batch(&mut case, &mut again, "ClamAV 1.4.2/27501/test").unwrap();
    let t = crate::query_values(&dir.join("t.hfscase"), "SELECT COUNT(*) FROM av_results", &[]).unwrap();
    assert_eq!(format!("{:?}", t.rows[0][0]), "Integer(2)");
    // The export preview counts flagged and unscanned files under the selected paths.
    let mut batch = vec![Stored { file_id: id_of("big.bin"), verdict: "Infected", signature: Some("Win.Trojan.Agent-1".into()), detail: None }];
    flush_batch(&mut case, &mut batch, "ClamAV 1.4.2/27502/test").unwrap();
    let all = crate::export::av_preview(&dir.join("t.hfscase"), vid, &[String::new()], true).unwrap();
    assert_eq!(all.infected, vec![("big.bin".to_string(), "Win.Trojan.Agent-1".to_string())]);
    assert_eq!(all.files, tree().iter().filter(|e| !e.is_dir).count());
    assert_eq!(all.not_scanned, all.files - 2, "only two files have a verdict, so the rest were not scanned");
    let docs = crate::export::av_preview(&dir.join("t.hfscase"), vid, &["docs".to_string()], true).unwrap();
    assert!(docs.infected.is_empty(), "big.bin is outside docs/");
    // Loading the file list again drops the verdicts with the old rows.
    case.ingest_files(vid, &tree()[..2]).unwrap();
    let t = crate::query_values(&dir.join("t.hfscase"), "SELECT COUNT(*) FROM av_results", &[]).unwrap();
    assert_eq!(format!("{:?}", t.rows[0][0]), "Integer(0)");
}
