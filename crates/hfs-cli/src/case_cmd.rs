//! `hfs case ...`: create and work with a case database.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use hfs_analyze::hashset::KnownHashes;
use hfs_case::ops::{self, Progress, ScanOptions};
use hfs_case::{Case, EvidenceRow, VolumeRow};

pub const CASE_USAGE: &str = "  hfs case new <case> [--name NAME] [--examiner NAME]
  hfs case add <case> <image> [--label TEXT] [--verify] [--tz ZONE]   register evidence and load its file listings
  hfs case tz <case> [ZONE] [--evidence N]                   show or set an evidence item's time zone (IANA name, e.g. America/New_York)
  hfs case verify <case> [--evidence N]                      hash the image, compare with the stored hashes
  hfs case reload <case> [--evidence N] [--part N]           read a volume's file listing again (drops its hash results)
  hfs case info <case>
  hfs case scan <case> [--evidence N] [--part N] [--known FILE]... [--deleted] [--max-size MB] [--threads N] [--no-streams]
  hfs case usn <case> [--evidence N] [--part N]              load the NTFS change journal
  hfs case carve <case> [--evidence N] [--part N] [--types jpg,pdf,...] [--custom NAME,...] [--no-builtin] [--known FILE]... [--raw] [--align N] [--out DIR] [--append]
                                                             find the chosen kinds of file (default: all; `hfs carve --list-types`)
                                                             in unallocated space (or, with --raw, the whole partition) from their
                                                             content; results go to the `carved` table (--append keeps earlier results,
                                                             --out also saves the files)
  hfs case export <case> <path>... --out DIR [--evidence N] [--part N] [--deleted] [--streams] [--full-paths]
                                                             copy files and folders (`/` = the whole volume) of a loaded volume to DIR,
                                                             hashing as it copies; writes export-manifest-<time>.csv there and never
                                                             overwrites; --deleted adds deleted files inside folders, --streams adds
                                                             alternate streams (name@stream), --full-paths keeps the whole path
  hfs case eztool <case> <tool> [<path>...] [--evidence N] [--part N] [--tools DIR]
                                                             run an Eric Zimmerman tool (PECmd, MFTECmd) on a copy of what it reads (hashed, audit-logged); see `hfs eztools`
  hfs case eztool-open <case> <program> <path>... [--evidence N] [--part N] [--tools DIR]
                                                             open a copy of the files in an Eric Zimmerman window program (Registry Explorer, JumpList Explorer, MFT Explorer, ShellBags Explorer; quote the name)
  hfs case history <case> [--evidence N] [--part N]            internet history of the volumes (Chrome, Edge, Brave, Opera, Vivaldi, Firefox, Internet Explorer), summed up per user
  hfs case vss <case> [--evidence N] [--load PART] [--from A --to B [--csv | --results] [--limit N]]
                                                             shadow copies: list them, load one's file listing, or show what changed between two
                                                             loaded volumes (a snapshot and a later snapshot or the live volume)
  hfs case history-show <case> [--user U] [--browser B] [--type visits|downloads|searches] [--text T] [--limit N] [--csv]
  hfs case mail <case> [--evidence N] [--part N] [--no-deleted] [--no-recover]
                                                             read the email files (.eml, mbox, Thunderbird folders) of the loaded volumes into the case
  hfs case mail-show <case> [--text T] [--limit N] [--csv] | --id N [--raw FILE | --attachments DIR]
                                                             list messages, or show one in full / write its raw bytes / its attachments
  hfs case entropy <case> [<path>...] [--evidence N] [--part N] [--deleted] [--min-size KB] [--limit N]
  hfs case entropy <case> --volume [--evidence N] [--part N] [--sample MB]
                                                             does the data look encrypted? Tests files (those the hash scan found to have
                                                             entropy of 7.5 or more, or the named paths) with entropy, chi-square, serial
                                                             correlation, Monte Carlo pi and a per-block view, and lists the most suspicious.
                                                             --volume tests a whole partition's raw bytes (sampled above --sample MB,
                                                             default 512) - how an encrypted partition shows
  hfs case bookmark <case> add [<path>] --comment TEXT [--folder NAME] [--evidence N] [--part N]
  hfs case bookmark <case> list
  hfs case timeline <case> export --out FILE.csv   write only the bookmarked timeline rows to a CSV, in time order
  hfs case timeline <case> imports                 list the tool CSVs added to the Timeline (Tool Results tab: Add to Timeline...)
  hfs case timeline <case> delete-import ID        take an imported CSV out of the Timeline
  hfs case timeline <case> filters                 list the saved Timeline filters
  hfs case notes <case>                            check the case notes file against its hash of record and list the saved versions
  hfs case bookmark <case> artifact|event ID... [--folder NAME] [--comment TEXT]   bookmark rows of the artifacts / events table (ids as in `case sql`)
  hfs case bookmark <case> move FOLDER ID...      move bookmarks to a folder (made if new)
  hfs case bookmark <case> flag NAME|none ID...   flag bookmarks (Follow up, Interesting, Relevant, ...); flags lists them
  hfs case bookmark <case> comment TEXT ID...     replace the comment of bookmarks
  hfs case bookmark <case> delete ID...           delete bookmarks
  hfs case bookmark <case> rename OLD NEW         rename a folder (an existing NEW merges the two)
  hfs case bookmark <case> delete-folder NAME     delete a folder with its bookmarks
  hfs case report <case> --out FILE[.html] [--format html,docx,pdf] [--title T] [--notes TEXT] [--folder NAME]... [--log N] [--no-thumbnails] [--no-metadata]
                         [--no-hashsets] [--no-keywords] [--no-encryption] [--no-carved] [--case-notes] [--no-csv]
                                                             Quick Report: one HTML file (print it to PDF from a browser) with the evidence and
                                                             its verification, case totals, the bookmarks by folder (picture thumbnails from the
                                                             Gallery cache, hashes, times, metadata), hash set matches, keyword searches, data that
                                                             looks encrypted, carved files and the audit log with its hash-chain check; also
                                                             FILE-bookmarks.csv. Never overwrites; the report's SHA-256 goes into the audit log
  hfs case log <case> [--limit N] [--verify]
  hfs case sql <case> \"SELECT ...\" [--csv]                   read-only query
  hfs case triage <case> [--evidence N] [--part N] [--refresh] [--case-type LIST|general]
                                                             one-click triage of a Windows volume: reads the registry artifacts and event logs if
                                                             the case has none (--refresh: again), then writes execution, logon, persistence, file
                                                             and findings CSVs into a run folder shown in the Tool Results tab
  hfs case type <case> [show | list | set LIST | suggest [--evidence N --part N]]
                                                             the case type (software-piracy, email-harassment; several allowed; general = none) that
                                                             triage targets: it adds findings and lists them first, never hides one. `suggest` says
                                                             which types the case's contents point to. LIST is comma-separated
  hfs case hashmatch <case> [--set NAME|FILE]...             match stored hashes against hash sets (default: all in the library); see `hfs hashset`
  hfs case hashsets <case>                                   the hash sets matched in a case
  hfs case metadata <case> [--evidence N --part N] [--deleted] [--no-pictures] [--no-documents] [--no-programs] [--no-media] [--max-size MB]
                                                             read the metadata inside files (photo EXIF and GPS, Office and PDF properties, program
                                                             headers and version info, media tags) into the case table file_metadata (view
                                                             file_metadata_files), for SQL and the gallery filters
  hfs case artifacts <case> [--evidence N --part N]        Windows artifacts from the registry hives of a volume (system, installed programs,
                                                             autoruns, USB devices, networks, BAM/UserAssist/Amcache/ShimCache program traces, ShellBags,
                                                             MRU lists, mounted devices, Recycle Bin ($I/$R pairs), Jump Lists, Recent shortcuts, thumbnail caches and Windows Timeline (ActivitiesCache.db) (all on any volume), local accounts),
                                                             hive transaction logs applied in memory, rows kept in table `artifacts` (view `artifact_rows`)
  hfs case events <case> [--evidence N --part N] [--deleted]  read the Windows event logs (.evtx) of a volume into the case (tables `events`,
                                                             `event_xml`, view `event_rows`): every record decoded, a plain-language summary line each
  hfs case events-show <case> [--preset NAME] [--id N,N] [--text T] [--log NAME] [--limit N] [--csv] [--list-presets]
                                                             list stored events; presets: logons, failed-logons, rdp, services, new-services, tasks,
                                                             processes, cleared, accounts, powershell, usb, defender, boot, installs, shares
  hfs case index <case> [--evidence N --part N] [--substring] [--max-size MB] [--threads N] [--min-len N]
                         Looks everywhere by default: deleted files, strings of every non-text file, unallocated space. Narrow it with
                         [--no-deleted] [--no-unallocated] [--no-strings | --strings data,other,programs] [--skip-os-programs]
                         [--exclude PATTERN]...   leave out a folder (Windows, Users/Public/Music), a file name or wildcard (*.dll, thumbs.db)
                                                             OPTIONAL full-text index of the files' text, kept in <case>.hfsindex beside the case
                                                             file (default: every volume with a file listing); --substring also finds text inside
                                                             words but is about three times larger. --strings also indexes the readable
                                                             strings of files that are not text (data files: registry hives, event logs,
                                                             databases, shortcuts, dumps; other: files of unknown type; programs: exe, dll,
                                                             not those in Windows and Program Files unless --keep-os-programs); --unallocated
                                                             indexes the strings of unallocated space (a volume with no readable file system:
                                                             the whole partition); both make the index much bigger and slower
  hfs case index-info <case> | index-delete <case>
  hfs case index-search <case> \"words, \\\"a phrase\\\", a OR b, NOT c, pre*\" [--limit N]   or   --saved NAME   (each keyword of a saved list)
  hfs case keyword <case> (--terms a,b | --list FILE | --saved NAME) [--regex] [--match-case] [--word] [--enc ascii,utf16le,utf16be]
                          [--evidence N --part N] [--folder PATH] [--deleted] [--no-streams] [--max-size MB] [--max-hits N] [--name TEXT]
                                                             search the files' contents (ZIP-based documents part by part); hits are stored
                                                             in the case; default: every volume with a file listing
  hfs case keyword-searches <case>                           the searches done in a case
  hfs case keyword-hits <case> [--search ID] [--term T] [--limit N]
  hfs case keyword-bookmark <case> [--search ID] [--term T,T]   bookmark the files with hits (one bookmark per file and keyword)
  hfs case hashset-create <case> --name NAME [--kind good|bad|notable] [--add] [--hash-missing] [--deleted]
                              (<path>... [--evidence N --part N] | --bookmarks | --sql \"SELECT id FROM files WHERE ...\")
                                                             make a hash set from files of this case (folders include what is under them),
                                                             or --add to an existing one; --hash-missing hashes files not yet hashed";

const VALUE_FLAGS: &[&str] = &["format", "kape", "modules", "name", "examiner", "label", "evidence", "part", "known", "max-size", "threads", "comment", "folder", "bookmark", "limit", "tz", "types", "align", "out", "custom", "sample", "min-size", "set", "kind", "sql", "terms", "saved", "enc", "search", "term", "max-hits", "list", "strings", "min-len", "title", "notes", "log", "preset", "id", "text", "tools", "raw", "attachments", "user", "browser", "type", "exclude", "load", "from", "to", "case-type"];

#[derive(Debug, Default)]
struct Args {
    pos: Vec<String>,
    values: HashMap<String, Vec<String>>,
    switches: HashSet<String>,
}

impl Args {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut a = Args::default();
        let mut it = args.iter();
        while let Some(t) = it.next() {
            match t.strip_prefix("--") {
                Some(flag) if VALUE_FLAGS.contains(&flag) => {
                    let v = it.next().ok_or_else(|| format!("--{flag} needs a value"))?;
                    a.values.entry(flag.to_string()).or_default().push(v.clone());
                }
                Some(flag) if ["verify", "deleted", "no-streams", "csv", "raw", "append", "no-builtin", "streams", "full-paths", "volume", "add", "hash-missing", "bookmarks", "regex", "match-case", "word", "substring", "keep-os-programs", "unallocated", "no-pictures", "no-documents", "no-programs", "no-media", "no-thumbnails", "list-presets", "no-metadata", "no-hashsets", "no-keywords", "no-encryption", "no-carved", "case-notes", "no-csv", "refresh", "leave-out-malware", "no-strings", "no-unallocated", "skip-os-programs", "results", "no-recover"].contains(&flag) => {
                    a.switches.insert(flag.to_string());
                }
                Some(flag) => return Err(format!("unknown option --{flag}")),
                None => a.pos.push(t.clone()),
            }
        }
        Ok(a)
    }

    fn value(&self, k: &str) -> Option<&str> {
        self.values.get(k).and_then(|v| v.last()).map(String::as_str)
    }

    fn number<T: std::str::FromStr>(&self, k: &str) -> io::Result<Option<T>> {
        self.value(k)
            .map(|v| v.parse::<T>().map_err(|_| invalid(format!("--{k}: '{v}' is not a valid number"))))
            .transpose()
    }

    fn on(&self, k: &str) -> bool {
        self.switches.contains(k)
    }
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn db(e: hfs_case::Error) -> io::Error {
    io::Error::other(e.to_string())
}

fn human(n: u64) -> String {
    let (mut v, mut unit) = (n as f64, "B");
    for u in ["KB", "MB", "GB", "TB"] {
        if v < 1024.0 {
            break;
        }
        v /= 1024.0;
        unit = u;
    }
    if unit == "B" { format!("{n} B") } else { format!("{v:.1} {unit}") }
}

pub fn run(args: &[String]) -> io::Result<ExitCode> {
    let Some((sub, rest)) = args.split_first() else {
        eprintln!("usage:\n{CASE_USAGE}");
        return Ok(ExitCode::from(2));
    };
    let a = Args::parse(rest).map_err(invalid)?;
    let Some(case_path) = a.pos.first().map(Path::new) else {
        eprintln!("usage:\n{CASE_USAGE}");
        return Ok(ExitCode::from(2));
    };
    match (sub.as_str(), a.pos.len()) {
        ("new", 1) => new(case_path, &a),
        ("add", 2) => add(case_path, &a),
        ("tz", 1 | 2) => tz(case_path, &a),
        ("verify", 1) => verify(case_path, &a),
        ("reload", 1) => reload(case_path, &a),
        ("info", 1) => info(case_path),
        ("scan", 1) => scan(case_path, &a),
        ("usn", 1) => usn(case_path, &a),
        ("carve", 1) => carve(case_path, &a),
        ("export", 2..) => export(case_path, &a),
        ("eztool", 2..) => eztool(case_path, &a),
        ("kape", 2..) => kape_run(case_path, &a),
        ("triage", 1) => triage_run(case_path, &a),
        ("type", 1..) => case_type_cmd(case_path, &a),
        ("gps", 1..) => gps(case_path, &a),
        ("eztool-open", 3..) => eztool_open(case_path, &a),
        ("entropy", 1..) => entropy(case_path, &a),
        ("hashmatch", 1) => hashmatch(case_path, &a),
        ("hashsets", 1) => hashsets_list(case_path),
        ("metadata", 1) => metadata_cmd(case_path, &a),
        ("index", 1) => index_build(case_path, &a),
        ("index-info", 1) => index_info(case_path),
        ("index-search", 1..=2) => index_search(case_path, &a),
        ("index-delete", 1) => index_delete(case_path),
        ("keyword", 1) => keyword(case_path, &a),
        ("keyword-searches", 1) => keyword_searches(case_path),
        ("keyword-hits", 1) => keyword_show(case_path, &a),
        ("keyword-bookmark", 1) => keyword_bookmark(case_path, &a),
        ("hashset-create", 1..) => hashset_create(case_path, &a),
        ("report", 1) => report(case_path, &a),
        ("artifacts", 1) => artifacts_cmd(case_path, &a),
        ("events", 1) => events_cmd(case_path, &a),
        ("history", 1) => history_cmd(case_path, &a),
        ("history-show", 1) => history_show(case_path, &a),
        ("vss", 1) => vss_cmd(case_path, &a),
        ("mail", 1) => mail_cmd(case_path, &a),
        ("mail-show", 1) => mail_show(case_path, &a),
        ("events-show", 1) => events_show(case_path, &a),
        ("bookmark", 2..) => bookmark(case_path, &a),
        ("timeline", 2..) => timeline_cmd(case_path, &a),
        ("notes", 1..) => notes_cmd(case_path),
        ("log", 1) => log(case_path, &a),
        ("sql", 2) => sql(case_path, &a),
        _ => {
            eprintln!("usage:\n{CASE_USAGE}");
            return Ok(ExitCode::from(2));
        }
    }
    .map(|()| ExitCode::SUCCESS)
}

fn open_case(path: &Path) -> io::Result<Case> {
    Case::open(path).map_err(db)
}

fn new(path: &Path, a: &Args) -> io::Result<()> {
    let name = a.value("name").map(str::to_string).unwrap_or_else(|| {
        path.file_stem().map_or_else(|| "Untitled case".to_string(), |s| s.to_string_lossy().into_owned())
    });
    Case::create(path, &name, a.value("examiner").unwrap_or("")).map_err(db)?;
    println!("created case \"{name}\" at {}", path.display());
    println!("next: hfs case add {} <image>", path.display());
    Ok(())
}

/// The evidence named by `--evidence`, or the only one in the case.
fn pick_evidence(case: &Case, a: &Args) -> io::Result<EvidenceRow> {
    if let Some(id) = a.number::<i64>("evidence")? {
        return case.evidence_by_id(id).map_err(db);
    }
    let mut all = case.evidence().map_err(db)?;
    match all.len() {
        0 => Err(invalid("the case has no evidence yet (hfs case add ...)".into())),
        1 => Ok(all.remove(0)),
        _ => Err(invalid(format!(
            "the case has {} evidence items; choose one with --evidence ({})",
            all.len(),
            all.iter().map(|e| format!("{} = {}", e.id, e.label)).collect::<Vec<_>>().join(", ")
        ))),
    }
}

/// The volume named by `--part`, or the first one whose file listing has been loaded.
fn pick_volume(case: &Case, ev: &EvidenceRow, a: &Args) -> io::Result<VolumeRow> {
    ops::pick_volume(case, ev.id, a.number::<usize>("part")?).map_err(db)
}

/// Prints progress of a long operation on stderr.
fn progress_printer() -> impl FnMut(Progress<'_>) {
    let mut next = 0u64;
    move |p| match p {
        Progress::Note(s) => eprintln!("{s}"),
        Progress::Hashing { done, total } => {
            if done >= next {
                eprint!("\rhashing... {}%", done * 100 / total);
                next = done + total / 100 + 1;
            }
            if done >= total {
                eprintln!("\rhashing... done  ");
            }
        }
        Progress::Scanning { done, total } => eprint!("\r{done}/{total} items"),
        Progress::Entropy { done, total } => eprint!("\r{done}/{total} tested"),
        Progress::Exporting { done, total, bytes } => eprint!("\r{done}/{total} items, {} written", human(bytes)),
        Progress::Carving { done, total } => eprint!("\r{:.0}% of the unallocated space searched", done as f64 * 100.0 / total.max(1) as f64),
    }
}

fn print_verification(v: &ops::VerifyReport) {
    println!("MD5   {}\nSHA1  {}", v.md5, v.sha1);
    println!(
        "{}",
        match v.verified {
            Some(true) => "every stored hash matches",
            Some(false) => "MISMATCH with a stored hash",
            None => "the container stores no hash to compare with",
        }
    );
}

fn add(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let report = ops::add_image_in_zone(&mut case, Path::new(&a.pos[1]), a.value("label"), a.on("verify"), a.value("tz"), &mut progress_printer()).map_err(db)?;
    println!("evidence {}: {} image, {}, {} partition(s)", report.evidence_id, report.format, human(report.size_bytes), report.volumes.len());
    if let Some(v) = &report.verification {
        print_verification(v);
    }
    for v in &report.volumes {
        match (v.entries, &v.note) {
            (Some(n), _) => println!("  partition {}: {} ({}): {n} entries loaded in {:.1}s", v.index, v.fs, human(v.size_bytes), v.seconds),
            (None, Some(note)) => println!("  partition {}: {} ({}), {note}", v.index, v.fs, human(v.size_bytes)),
            (None, None) => {}
        }
    }
    Ok(())
}

/// `hfs case tz <case> [ZONE]`: show every evidence item's zone, or set it (for `--evidence N`, or the only item).
fn tz(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let Some(zone) = a.pos.get(1) else {
        for ev in case.evidence().map_err(db)? {
            println!("evidence {}  \"{}\"  {}", ev.id, ev.label, ev.tz);
        }
        return Ok(());
    };
    let row = pick_evidence(&case, a)?;
    let n = case.set_evidence_tz(row.id, zone).map_err(db)?;
    let now = case.evidence_by_id(row.id).map_err(db)?.tz;
    println!("evidence {} \"{}\": time zone {} -> {now}; {n} file(s) with local (FAT-style) times re-read", row.id, row.label, row.tz);
    println!("NTFS and journal times are UTC and unchanged; views show every time in this zone.");
    Ok(())
}

fn verify(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let row = pick_evidence(&case, a)?;
    let report = ops::verify_evidence(&mut case, row.id, &mut progress_printer()).map_err(db)?;
    print_verification(&report);
    Ok(())
}

fn reload(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let row = pick_evidence(&case, a)?;
    let r = ops::reload_volume(&mut case, row.id, a.number::<usize>("part")?).map_err(db)?;
    println!(
        "evidence {} partition {}: {} entries reloaded in {:.1}s (earlier hash results for this volume were dropped; scan again)",
        r.evidence_id, r.partition, r.entries, r.seconds
    );
    Ok(())
}

fn info(path: &Path) -> io::Result<()> {
    let case = open_case(path)?;
    let meta = |k: &str| case.meta(k).ok().flatten().unwrap_or_default();
    println!("Case      {}   examiner: {}", meta("name"), if meta("examiner").is_empty() { "-".into() } else { meta("examiner") });
    println!("File      {}", std::path::absolute(case.path())?.display());
    println!("Created   {} UTC by {}", meta("created_at"), meta("tool"));
    for ev in case.evidence().map_err(db)? {
        let verified = match ev.hash_verified {
            Some(true) => "hashes verified",
            Some(false) => "HASH MISMATCH",
            None if ev.computed_md5.is_some() => "hashed (nothing stored to compare)",
            None => "not verified",
        };
        println!("\nEvidence {}  \"{}\"  {} {}  [{verified}]  time zone {}", ev.id, ev.label, ev.format, human(ev.size_bytes), ev.tz);
        println!("  {}", ev.path);
        if let Some(md5) = &ev.stored_md5 {
            println!("  stored MD5 {md5}");
        }
        for v in case.volumes(ev.id).map_err(db)? {
            let files = v.file_count.map_or("listing not loaded".to_string(), |n| format!("{n} entries"));
            println!("  partition {:<2} {:<8} {:>9} sectors from LBA {:<10} {files}", v.idx, v.fs, v.sectors, v.start_lba);
        }
    }
    let s = case.summary().map_err(db)?;
    println!(
        "\nTotals    {} files, {} folders ({} deleted), {} alternate streams",
        s.files, s.folders, s.deleted, s.streams
    );
    println!("          {} hashed ({} read errors, {} known), {} journal records, {} bookmarks", s.hashed, s.hash_errors, s.known, s.usn_records, s.bookmarks);
    println!("\nRecent activity:");
    for l in case.recent_log(6).map_err(db)?.into_iter().rev() {
        println!("  {}  {:<14} {}", l.at, l.action, l.detail);
    }
    Ok(())
}

fn entropy(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let row = pick_evidence(&case, a)?;
    let part = a.number::<usize>("part")?;
    if a.on("volume") {
        let r = hfs_case::entropy::test_volume(&mut case, row.id, part, a.number::<u64>("sample")?.unwrap_or(512), &mut progress_printer()).map_err(db)?;
        eprintln!();
        println!("{}: {} bytes examined, {:.4} bits per byte, chi-square p {:.4}, serial correlation {:.5}", r.verdict.label(), r.bytes, r.entropy, r.chi_p, r.serial_correlation);
        for n in &r.notes {
            println!("  {n}");
        }
        return Ok(());
    }
    let paths: Vec<String> = a.pos[1..].iter().map(|p| if p == "/" { String::new() } else { p.clone() }).collect();
    let opts = hfs_case::entropy::EntropyOptions { paths, include_deleted: a.on("deleted"), min_size: a.number::<u64>("min-size")?.unwrap_or(0) * 1024, threads: None };
    let s = hfs_case::entropy::test_files(&mut case, row.id, part, &opts, &mut progress_printer()).map_err(db)?;
    let vol = ops::pick_volume(&case, row.id, part).map_err(db)?;
    eprintln!("\rtested {} file(s) in {:.1}s, {} unreadable", s.tested, s.seconds, s.failed);
    for (k, v) in &s.by_verdict {
        eprintln!("  {k:<13} {v}");
    }
    let limit = a.number::<usize>("limit")?.unwrap_or(25);
    let q = hfs_case::query_readonly(
        path,
        &format!(
            "SELECT e.verdict, e.confidence AS conf, printf('%.4f', e.entropy) AS entropy, printf('%.3f', e.chi_p) AS chi_p, printf('%.4f', e.serial) AS serial, e.random_blocks || '/' || e.blocks AS rand_blocks, COALESCE(h.status, '') AS ext, e.total_bytes AS size, COALESCE(f.path, '(whole volume)') AS path \
             FROM entropy_tests e LEFT JOIN files f ON f.id = e.file_id LEFT JOIN hashes h ON h.file_id = f.id AND h.stream = '' WHERE e.volume_id = {} \
             ORDER BY CASE e.verdict WHEN 'encrypted' THEN 0 WHEN 'not-uniform' THEN 1 WHEN 'known-format' THEN 2 ELSE 3 END, CASE e.confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, (h.status = 'MISMATCH') DESC, e.entropy DESC LIMIT {limit}",
            vol.id
        ),
    )
    .map_err(db)?;
    println!("{}", q.columns.join("  "));
    for r in &q.rows {
        println!("{}", r.join("  "));
    }
    Ok(())
}

fn export(path: &Path, a: &Args) -> io::Result<()> {
    let case = open_case(path)?;
    let row = pick_evidence(&case, a)?;
    let out = a.value("out").ok_or_else(|| invalid("export needs --out DIR".into()))?;
    let paths: Vec<String> = a.pos[1..].iter().map(|p| if p == "/" { String::new() } else { p.clone() }).collect();
    let opts = hfs_case::export::ExportOptions { dest: Path::new(out), include_deleted: a.on("deleted"), include_streams: a.on("streams"), full_paths: a.on("full-paths"), flagged: if a.on("leave-out-malware") { hfs_case::export::Flagged::LeaveOut } else { hfs_case::export::Flagged::Include } };
    let r = hfs_case::export::export_paths(&case, row.id, a.number::<usize>("part")?, &paths, &opts, &mut progress_printer()).map_err(db)?;
    eprintln!("\rexported {} file(s) and {} folder(s), {} in {:.1}s; {} failed", r.files, r.folders, human(r.bytes), r.seconds, r.failed);
    println!("manifest {} (SHA-256 {})", r.manifest.display(), r.manifest_sha256);
    Ok(())
}

/// `hfs case kape CASE TARGET [--modules A,B] [--evidence N] [--part N] [--kape FOLDER]`.
fn kape_run(path: &Path, a: &Args) -> io::Result<()> {
    let case = open_case(path)?;
    let row = pick_evidence(&case, a)?;
    let kape = a.value("kape").map(std::path::PathBuf::from).or_else(hfs_case::kape::kape_dir).ok_or_else(|| invalid("no KAPE folder: use `hfs kape set-dir FOLDER` or --kape FOLDER".into()))?;
    let modules: Vec<String> = a.value("modules").map(|m| m.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()).unwrap_or_default();
    let job = hfs_case::kape::Job { kape: &kape, evidence_id: row.id, part: a.number::<usize>("part")?, target: Some(&a.pos[1]), modules: &modules };
    let r = hfs_case::kape::run(&case, &job, &mut progress_printer()).map_err(db)?;
    eprintln!();
    println!("{}: {} file(s) collected, exit code {:?}, {:.1}s", r.tool, r.inputs, r.exit_code, r.seconds);
    for o in &r.outputs {
        println!("  {}  {} bytes  SHA-256 {}", o.name, o.size, o.sha256);
    }
    println!("folder {} (run.json, log.txt, in, out); it is listed in the Tool Results tab", r.folder.display());
    Ok(())
}

/// `hfs case type CASE [show | list | set LIST | suggest [--evidence N --part N]]`.
fn case_type_cmd(path: &Path, a: &Args) -> io::Result<()> {
    use hfs_case::casetype;
    let case = open_case(path)?;
    let action = a.pos.get(1).map(String::as_str).unwrap_or("show");
    match action {
        "show" => {
            let t = casetype::selected(&case).map_err(db)?;
            println!("case type: {} (indicator list version {})", casetype::labels(&t), casetype::PROFILE_VERSION);
        }
        "list" => {
            for t in casetype::ALL {
                println!("{:<18} {}  {}", t.key(), t.label(), t.blurb());
            }
            println!("general            no type: triage as before");
        }
        "set" => {
            let list = a.pos.get(2).ok_or_else(|| invalid("hfs case type CASE set LIST  (for example software-piracy, or general)".into()))?;
            let t = casetype::parse_list(list).map_err(invalid)?;
            casetype::set_selected(&case, &t).map_err(db)?;
            println!("case type set to {}", casetype::labels(&t));
        }
        "suggest" => {
            let vol = match (a.number::<i64>("evidence")?, a.number::<usize>("part")?) {
                (Some(e), Some(p)) => Some(case.volume(e, p).map_err(db)?.id),
                _ => None,
            };
            let s = casetype::suggest(&case, vol).map_err(db)?;
            if s.is_empty() {
                println!("nothing in the case points to a particular type (general triage fits)");
            }
            for x in &s {
                println!("{} {} (score {}, suggested at {})", if x.suggested { "SUGGESTED" } else { "possible " }, x.ty.label(), x.score, casetype::SUGGEST_AT);
                for r in &x.reasons {
                    println!("    {r}");
                }
            }
        }
        other => return Err(invalid(format!("unknown action '{other}' (show, list, set, suggest)"))),
    }
    Ok(())
}

/// `hfs case triage CASE [--evidence N] [--part N] [--refresh]`.
fn triage_run(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let row = pick_evidence(&case, a)?;
    let case_types = match a.value("case-type") {
        Some(v) => Some(hfs_case::casetype::parse_list(&v).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?),
        None => None,
    };
    let o = hfs_case::triage::Options { evidence_id: row.id, part: a.number::<usize>("part")?, refresh: a.on("refresh"), case_types };
    let r = hfs_case::triage::run(&mut case, &o, &mut progress_printer()).map_err(db)?;
    eprintln!();
    println!("triage of evidence {}: {} finding(s) ({} high, {} medium), {:.1}s", row.id, r.findings, r.high, r.medium, r.seconds);
    for s in &r.steps {
        println!("  [{:<13}] {}: {} row(s){}", s.status, s.name, s.rows, if s.note.is_empty() { String::new() } else { format!(" - {}", s.note) });
    }
    println!("folder {} (run.json, log.txt, out); it is listed in the Tool Results tab", r.folder.display());
    Ok(())
}

fn eztool(path: &Path, a: &Args) -> io::Result<()> {
    let case = open_case(path)?;
    let row = pick_evidence(&case, a)?;
    let tools = a.value("tools").map(std::path::PathBuf::from).or_else(hfs_case::eztools::tools_dir).ok_or_else(|| invalid("no tools folder: use `hfs eztools set-dir FOLDER` or --tools FOLDER".into()))?;
    let part = a.number::<usize>("part")?;
    let r = if a.pos.len() > 2 {
        hfs_case::eztools::run_selected(&case, &a.pos[1], &tools, row.id, part, &a.pos[2..], &mut progress_printer())
    } else {
        hfs_case::eztools::run(&case, &a.pos[1], &tools, row.id, part, &mut progress_printer())
    }
    .map_err(db)?;
    eprintln!();
    println!("{} {}: {} input file(s), exit code {:?}, {:.1}s", r.tool, r.version, r.inputs, r.exit_code, r.seconds);
    println!("command: {}", r.command);
    for o in &r.outputs {
        println!("  {}  {} bytes  SHA-256 {}", o.name, o.size, o.sha256);
    }
    println!("folder {} (run.json, log.txt, in, out)", r.folder.display());
    Ok(())
}

fn eztool_open(path: &Path, a: &Args) -> io::Result<()> {
    let case = open_case(path)?;
    let row = pick_evidence(&case, a)?;
    let tools = a.value("tools").map(std::path::PathBuf::from).or_else(hfs_case::eztools::tools_dir).ok_or_else(|| invalid("no tools folder: use `hfs eztools set-dir FOLDER` or --tools FOLDER".into()))?;
    let r = hfs_case::eztools::open_with(&case, &a.pos[1], &tools, row.id, a.number::<usize>("part")?, &a.pos[2..], &mut progress_printer()).map_err(db)?;
    eprintln!();
    println!("started {} on a copy: {}", r.tool, r.staged.first().map(|p| p.display().to_string()).unwrap_or_default());
    if !r.loaded_by_argument {
        println!("this program does not take a file on its command line: open the copy from its File menu (File Explorer was opened on it)");
    }
    println!("folder {}", r.folder.display());
    Ok(())
}

fn status_word(s: &hfs_case::eztools::Status) -> &'static str {
    match s {
        hfs_case::eztools::Status::Ready(_) => "installed",
        hfs_case::eztools::Status::InZip(_) => "in a zip",
        hfs_case::eztools::Status::Missing => "missing",
    }
}

/// `hfs kape [list | set-dir FOLDER | targets | modules | rules TARGET | plan MODULE]`.
pub fn kape_cmd(rest: &[String]) -> io::Result<ExitCode> {
    use hfs_case::kape;
    match rest.first().map(String::as_str) {
        Some("set-dir") if rest.len() == 2 => {
            kape::set_kape_dir(Path::new(&rest[1])).map_err(db)?;
            println!("KAPE folder set to {}", rest[1]);
            return Ok(ExitCode::SUCCESS);
        }
        _ => {}
    }
    let dir = kape::kape_dir().ok_or_else(|| invalid("no KAPE folder: use `hfs kape set-dir FOLDER` (the folder that holds Targets and Modules)".into()))?;
    match rest.first().map(String::as_str) {
        None | Some("list") => {
            println!("KAPE folder: {}", dir.display());
            println!("{} target(s), {} module(s)", kape::list_targets(&dir).len(), kape::list_modules(&dir).len());
        }
        Some("targets") => {
            for t in kape::list_targets(&dir) {
                println!("{}{:<34} {}", if t.compound { "*" } else { " " }, t.name, t.description);
            }
        }
        Some("modules") => {
            for m in kape::list_modules(&dir) {
                println!("{}{:<34} {:<18} {}", if m.compound { "*" } else { " " }, m.name, m.category, m.description);
            }
        }
        Some("rules") if rest.len() == 2 => {
            for r in kape::rules_for(&dir, &rest[1]).map_err(db)? {
                println!("{:<28} /{}{} {} {}", r.name, r.segments.join("/"), if r.is_folder { "/" } else { "" }, if r.mask.is_empty() { "" } else { &r.mask }, if r.recursive { "(recursive)" } else { "" });
            }
        }
        Some("plan") if rest.len() == 2 => {
            let p = kape::plan_module(&dir, &rest[1]).map_err(db)?;
            for c in &p.commands {
                println!("run   {} {}{}", c.exe.display(), c.args, c.per_file.as_ref().map(|m| format!("   (for each file {m})")).unwrap_or_default());
            }
            for s in &p.skipped {
                println!("skip  {s}");
            }
        }
        _ => {
            eprintln!("usage: hfs kape [list | set-dir FOLDER | targets | modules | rules TARGET | plan MODULE]");
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// `hfs eztools [list | set-dir FOLDER | unpack]`.
pub fn eztools_cmd(rest: &[String]) -> io::Result<ExitCode> {
    match rest.first().map(String::as_str) {
        Some("set-dir") if rest.len() == 2 => {
            hfs_case::eztools::set_tools_dir(Path::new(&rest[1])).map_err(db)?;
            println!("tools folder set to {}", rest[1]);
        }
        Some("unpack") => {
            let dir = hfs_case::eztools::tools_dir().ok_or_else(|| invalid("no tools folder: use `hfs eztools set-dir FOLDER`".into()))?;
            println!("unpacking the zip files in {} into {}", dir.display(), hfs_case::eztools::cache_dir().display());
            for (name, r) in hfs_case::eztools::unpack_tools(&dir) {
                match r {
                    hfs_case::eztools::Unpacked::Done(n) => println!("  {name}: {n} file(s) unpacked"),
                    hfs_case::eztools::Unpacked::Current => println!("  {name}: already unpacked"),
                    hfs_case::eztools::Unpacked::Failed(e) => println!("  {name}: FAILED: {e}"),
                }
            }
        }
        None | Some("list") => {
            let dir = hfs_case::eztools::tools_dir();
            match &dir {
                Some(d) => println!("tools folder: {}", d.display()),
                None => println!("tools folder: not set (hfs eztools set-dir FOLDER, or $HFS_EZTOOLS)"),
            }
            for t in hfs_case::eztools::GUI_TOOLS {
                let found = hfs_case::eztools::status(dir.as_deref(), t.exe);
                println!("  {:<18} {:<9} opens {} (window program)", t.name, status_word(&found), t.reads);
            }
            for t in hfs_case::eztools::TOOLS {
                let found = hfs_case::eztools::status(dir.as_deref(), t.exe);
                println!("  {:<10} {:<9} reads {}{}", t.name, status_word(&found), t.reads, if t.checked { "" } else { " (not yet run on real data)" });
            }
        }
        _ => {
            eprintln!("usage: hfs eztools [list | set-dir FOLDER | unpack]");
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn scan(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let row = pick_evidence(&case, a)?;
    let mut known = None;
    if !a.values.get("known").is_none_or(|v| v.is_empty()) {
        let mut k = KnownHashes::new();
        for f in &a.values["known"] {
            let n = k.load(Path::new(f))?;
            eprintln!("loaded {n} hash lines from {f} ({} distinct hashes in total)", k.len());
        }
        known = Some(k);
    }
    let opts = ScanOptions {
        include_deleted: a.on("deleted"),
        include_streams: !a.on("no-streams"),
        max_bytes: a.number::<u64>("max-size")?.map(|m| m * 1024 * 1024),
        threads: a.number::<usize>("threads")?,
        known: known.as_ref(),
        only: None,
    };
    let report = ops::scan_volume(&mut case, row.id, a.number::<usize>("part")?, &opts, &mut progress_printer()).map_err(db)?;
    eprintln!("\rdone: {} items in evidence {} partition {} in {:.1}s", report.items, report.evidence_id, report.partition, report.seconds);
    for (k, v) in &report.counts {
        eprintln!("  {k:<8} {v}");
    }
    if known.is_some() {
        eprintln!("  known    {} (matched the hash set)", report.known_matches);
    }
    Ok(())
}

fn carve(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let row = pick_evidence(&case, a)?;
    let mut known = None;
    if !a.values.get("known").is_none_or(|v| v.is_empty()) {
        let mut k = KnownHashes::new();
        for f in &a.values["known"] {
            let n = k.load(Path::new(f))?;
            eprintln!("loaded {n} hash lines from {f} ({} distinct hashes in total)", k.len());
        }
        known = Some(k);
    }
    let out = a.value("out").map(std::path::PathBuf::from);
    let custom = match a.value("custom") {
        Some(names) => hfs_carve::pick_signatures(&names.split(',').map(|s| s.trim().to_string()).collect::<Vec<_>>()).map_err(invalid)?,
        None => Vec::new(),
    };
    if a.on("no-builtin") && custom.is_empty() {
        return Err(invalid("--no-builtin needs --custom NAME (see `hfs sig list`)".into()));
    }
    let opts = ops::CarveOptions {
        raw: a.on("raw"),
        align: a.number::<u64>("align")?,
        types: if a.on("no-builtin") { Some(Vec::new()) } else { a.value("types").map(|t| t.split(',').map(|s| s.trim().to_string()).collect()) },
        known: known.as_ref(),
        export_dir: out.as_deref(),
        append: a.on("append"),
        custom,
    };
    let r = ops::carve_volume(&mut case, row.id, a.number::<usize>("part")?, &opts, &mut progress_printer()).map_err(db)?;
    eprintln!();
    println!(
        "evidence {} partition {}: {} file(s) carved from {:.1} MiB in {} extent(s) in {:.1}s ({} header match(es) rejected: the structure did not hold)",
        r.evidence_id,
        r.partition,
        r.hits,
        r.space_bytes as f64 / 1048576.0,
        r.extents,
        r.seconds,
        r.rejected
    );
    for (ext, n) in &r.by_ext {
        println!("  {ext:<7} {n}");
    }
    if known.is_some() {
        println!("  known   {} (matched the hash set)", r.known_matches);
    }
    println!("see them with: hfs case sql {} \"SELECT offset, length, ext, md5 FROM carved\"", path.display());
    Ok(())
}

fn usn(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let row = pick_evidence(&case, a)?;
    let r = ops::load_journal(&mut case, row.id, a.number::<usize>("part")?).map_err(db)?;
    println!(
        "{} journal records loaded in {:.1}s ({} with a fully resolved parent folder); {:.1} MB read of a {:.1} MB stream",
        r.records,
        r.seconds,
        r.resolved,
        r.allocated_bytes as f64 / 1e6,
        r.stream_size as f64 / 1e6
    );
    Ok(())
}

/// The ids given as positional arguments from `from` on.
fn ids(a: &Args, from: usize) -> io::Result<Vec<i64>> {
    let ids: Vec<i64> = a.pos.iter().skip(from).map(|s| s.parse().map_err(|_| invalid(format!("'{s}' is not an id")))).collect::<io::Result<_>>()?;
    if ids.is_empty() {
        return Err(invalid("give at least one id".into()));
    }
    Ok(ids)
}

fn notes_cmd(path: &Path) -> io::Result<()> {
    let case = open_case(path)?;
    let (check, _) = case.notes_check().map_err(db)?;
    println!("notes file: {}", case.notes_path().display());
    println!("check: {}", check.describe());
    for v in case.notes_history().map_err(db)? {
        println!("version {:<3} {}  {} bytes  SHA-256 {}", v.id, v.saved_at, v.bytes, v.sha256);
    }
    if check.is_problem() {
        return Err(invalid("the notes file does not match the hash of record".into()));
    }
    Ok(())
}

fn timeline_cmd(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    match a.pos[1].as_str() {
        "export" => {
            let out = a.value("out").ok_or_else(|| invalid("export needs --out FILE.csv".into()))?;
            let n = case.export_bookmarked_timeline(Path::new(out)).map_err(db)?;
            println!("{n} bookmarked timeline row(s) written to {out}");
            Ok(())
        }
        "imports" => {
            let list = case.timeline_imports().map_err(db)?;
            if list.is_empty() {
                println!("no tool CSVs have been added to the Timeline");
            }
            for i in list {
                println!("#{:<3} {} - {} row(s), {} without a readable time; from {} ({}), time column {}, zone-less times read as {}, added {}", i.id, i.name, i.rows, i.skipped, i.source_path, if i.tool.is_empty() { "unknown tool" } else { &i.tool }, i.time_column, i.zone, i.imported_at);
            }
            Ok(())
        }
        "delete-import" => {
            let id: i64 = a.pos.get(2).and_then(|s| s.parse().ok()).ok_or_else(|| invalid("delete-import needs an import ID (see `timeline imports`)".into()))?;
            let n = case.delete_timeline_import(id).map_err(db)?;
            println!("{n} row(s) removed from the Timeline");
            Ok(())
        }
        "filters" => {
            let list = case.timeline_filters().map_err(db)?;
            if list.is_empty() {
                println!("no saved Timeline filters");
            }
            for (name, settings) in list {
                println!("{name}: {settings}");
            }
            Ok(())
        }
        other => Err(invalid(format!("unknown timeline command \"{other}\" (export, imports, delete-import, filters)"))),
    }
}

fn bookmark(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    match a.pos[1].as_str() {
        "list" => {
            for b in case.bookmarks().map_err(db)? {
                let place = match (&b.item, &b.evidence, &b.path) {
                    // A bookmarked timeline row: when, what kind of row, and what it was.
                    (Some(i), e, _) => format!("{}: {} / {} at {}: {}", e.as_deref().unwrap_or("?"), i.category, i.source, i.time.map_or_else(|| "no time".to_string(), hfs_analyze::regviews::unix_text), i.name),
                    (None, Some(e), Some(p)) => format!("{e}: {p}"),
                    (None, None, Some(p)) => format!("{p} (file listing since reloaded)"),
                    _ => String::new(),
                };
                println!("#{:<3} [{}] {}{}{}", b.id, b.folder, place, if place.is_empty() { "" } else { " : " }, b.comment);
            }
            Ok(())
        }
        "add" => {
            let comment = a.value("comment").ok_or_else(|| invalid("a bookmark needs --comment TEXT".into()))?;
            let target = a.pos.get(2).map(String::as_str);
            let volume = if target.is_some() {
                let row = pick_evidence(&case, a)?;
                Some(pick_volume(&case, &row, a)?.id)
            } else {
                None
            };
            let id = case.add_bookmark(volume, target, a.value("folder").unwrap_or("My Bookmarks"), comment).map_err(db)?;
            println!("bookmark {id} added");
            Ok(())
        }
        which @ ("artifact" | "event") => {
            let ids = ids(a, 2)?;
            let (folder, comment) = (a.value("folder").unwrap_or("My Bookmarks"), a.value("comment").unwrap_or(""));
            let n = if which == "artifact" { case.bookmark_artifacts(&ids, folder, comment) } else { case.bookmark_events(&ids, folder, comment) }.map_err(db)?;
            println!("{n} of {} {which} row(s) bookmarked in \"{folder}\"", ids.len());
            Ok(())
        }
        "flag" => {
            // bookmark flag "Follow up" ID...   (use "none" to clear the flag)
            let name = a.pos.get(2).ok_or_else(|| invalid("bookmark flag needs a flag name (or none) and bookmark ids".into()))?;
            let name = if name.eq_ignore_ascii_case("none") { "" } else { name.as_str() };
            let n = case.set_flag(&ids(a, 3)?, name).map_err(db)?;
            println!("{n} bookmark(s) flagged \"{name}\"");
            Ok(())
        }
        "flags" => {
            for f in hfs_case::flags::FLAGS {
                println!("{:<14} {}", f.name, f.about);
            }
            Ok(())
        }
        "move" => {
            let folder = a.pos.get(2).ok_or_else(|| invalid("bookmark move needs a folder and bookmark ids".into()))?;
            let (moved, same) = case.move_bookmarks(&ids(a, 3)?, folder).map_err(db)?;
            println!("{moved} bookmark(s) moved to \"{folder}\" ({same} already there)");
            Ok(())
        }
        "comment" => {
            let text = a.pos.get(2).ok_or_else(|| invalid("bookmark comment needs the new text and bookmark ids".into()))?;
            println!("comment of {} bookmark(s) changed", case.set_bookmark_comment(&ids(a, 3)?, text).map_err(db)?);
            Ok(())
        }
        "delete" => {
            println!("{} bookmark(s) deleted", case.delete_bookmarks(&ids(a, 2)?).map_err(db)?);
            Ok(())
        }
        "rename" => {
            let (old, new) = (a.pos.get(2), a.pos.get(3));
            let (Some(old), Some(new)) = (old, new) else { return Err(invalid("bookmark rename needs the old and the new folder name".into())) };
            println!("{} bookmark(s) moved from \"{old}\" to \"{new}\"", case.rename_bookmark_folder(old, new).map_err(db)?);
            Ok(())
        }
        "delete-folder" => {
            let name = a.pos.get(2).ok_or_else(|| invalid("bookmark delete-folder needs a folder name".into()))?;
            println!("folder \"{name}\" deleted with {} bookmark(s)", case.delete_bookmark_folder(name).map_err(db)?);
            Ok(())
        }
        other => Err(invalid(format!("unknown bookmark command '{other}' (use add, list, artifact, event, flag, flags, move, comment, delete, rename or delete-folder)"))),
    }
}

fn log(path: &Path, a: &Args) -> io::Result<()> {
    let case = open_case(path)?;
    if a.on("verify") {
        let c = case.verify_log().map_err(db)?;
        return match &c.broken_at {
            None => {
                println!("audit log intact: {} rows, head {}", c.rows, c.head);
                Ok(())
            }
            Some((id, why)) => {
                println!("audit log BROKEN at row {id}: {why}\n{} rows verified before it, head {}", c.rows, c.head);
                Err(io::Error::other("audit log failed verification"))
            }
        };
    }
    let limit = a.number::<usize>("limit")?.unwrap_or(20);
    for l in case.recent_log(limit).map_err(db)?.into_iter().rev() {
        println!("{}  {:<14} {}", l.at, l.action, l.detail);
    }
    Ok(())
}

fn sql(path: &Path, a: &Args) -> io::Result<()> {
    let q = hfs_case::query_readonly(path, &a.pos[1]).map_err(db)?;
    let mut out = io::stdout().lock();
    if a.on("csv") {
        writeln!(out, "{}", q.columns.iter().map(|c| crate::csv_field(c)).collect::<Vec<_>>().join(","))?;
        for r in &q.rows {
            writeln!(out, "{}", r.iter().map(|c| crate::csv_field(c)).collect::<Vec<_>>().join(","))?;
        }
    } else {
        const MAX: usize = 70;
        let clip = |s: &str| if s.chars().count() > MAX { format!("{}…", s.chars().take(MAX - 1).collect::<String>()) } else { s.to_string() };
        let widths: Vec<usize> = (0..q.columns.len())
            .map(|i| q.rows.iter().map(|r| clip(&r[i]).chars().count()).chain([q.columns[i].chars().count()]).max().unwrap_or(0))
            .collect();
        let line = |cells: Vec<String>| cells.iter().zip(&widths).map(|(c, w)| format!("{c:<w$}")).collect::<Vec<_>>().join("  ");
        writeln!(out, "{}", line(q.columns.clone()))?;
        writeln!(out, "{}", line(widths.iter().map(|w| "-".repeat(*w)).collect()))?;
        for r in &q.rows {
            writeln!(out, "{}", line(r.iter().map(|c| clip(c)).collect()))?;
        }
    }
    out.flush()?;
    eprintln!("{} row(s)", q.rows.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn options_and_positionals_are_separated() {
        let a = Args::parse(&args(&["c.hfscase", "img.e01", "--label", "Laptop", "--verify", "--known", "a.csv", "--known", "b.txt"])).unwrap();
        assert_eq!(a.pos, ["c.hfscase", "img.e01"]);
        assert_eq!(a.value("label"), Some("Laptop"));
        assert!(a.on("verify") && !a.on("csv"));
        assert_eq!(a.values["known"], ["a.csv", "b.txt"]);
        assert_eq!(a.number::<usize>("part").unwrap(), None);
    }

    #[test]
    fn bad_options_are_reported() {
        assert!(Args::parse(&args(&["--bogus"])).unwrap_err().contains("unknown option --bogus"));
        assert!(Args::parse(&args(&["--label"])).unwrap_err().contains("needs a value"));
        let a = Args::parse(&args(&["--part", "x"])).unwrap();
        assert!(a.number::<usize>("part").unwrap_err().to_string().contains("not a valid number"));
    }

    #[test]
    fn sizes_are_human_readable() {
        assert_eq!(human(0), "0 B");
        assert_eq!(human(1023), "1023 B");
        assert_eq!(human(1536), "1.5 KB");
        assert_eq!(human(40 * 1024 * 1024 * 1024), "40.0 GB");
    }
}

fn hashmatch(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let sets: Vec<std::path::PathBuf> = match a.values.get("set") {
        Some(names) => names.iter().map(|n| hfs_case::hashsets::find(n)).collect::<Result<_, _>>().map_err(db)?,
        None => hfs_case::hashsets::library().into_iter().map(|e| e.path).collect(),
    };
    if sets.is_empty() {
        return Err(invalid("no hash sets: import one first (`hfs hashset import`)".into()));
    }
    let r = hfs_case::hashsets::match_case(&mut case, &sets, &mut progress_printer()).map_err(db)?;
    eprintln!("\r{} stored hashes and carved files examined in {:.1}s", r.examined, r.seconds);
    for s in &r.sets {
        println!("{:<30} {:<10} {:>12} hashes: {} file(s), {} carved file(s) matched", s.name, s.kind.label(), s.hashes, s.files, s.carved);
    }
    Ok(())
}

fn hashsets_list(path: &Path) -> io::Result<()> {
    let case = open_case(path)?;
    let sets = case.hash_sets().map_err(db)?;
    if sets.is_empty() {
        println!("no hash sets matched in this case");
    }
    for s in sets {
        println!("{:<30} {:<8} {:>12} hashes  {} file(s), {} carved  matched {}  SHA-256 {}", s.name, s.kind, s.hashes, s.files, s.carved, s.matched_at, s.file_sha256);
    }
    Ok(())
}

fn hashset_create(path: &Path, a: &Args) -> io::Result<()> {
    use hfs_analyze::hashlib::Kind;
    let mut case = open_case(path)?;
    let name = a.value("name").ok_or_else(|| invalid("hashset-create needs --name NAME".into()))?;
    let kind = match a.value("kind") {
        Some(k) => Kind::from_key(k).ok_or_else(|| invalid(format!("--kind must be good, bad or notable, not \"{k}\"")))?,
        None => Kind::KnownBad,
    };
    let paths: Vec<String> = a.pos[1..].iter().map(|p| if p == "/" { String::new() } else { p.clone() }).collect();
    let mut ids: Vec<i64> = Vec::new();
    if !paths.is_empty() {
        let row = pick_evidence(&case, a)?;
        let vol = pick_volume(&case, &row, a)?;
        ids.extend(hfs_case::hashsets::files_under(&case, vol.id, &paths, a.on("deleted")).map_err(db)?);
    }
    if a.on("bookmarks") {
        ids.extend(hfs_case::hashsets::bookmarked_files(&case).map_err(db)?);
    }
    if let Some(sql) = a.value("sql") {
        ids.extend(hfs_case::hashsets::files_by_query(path, sql).map_err(db)?);
    }
    if ids.is_empty() {
        return Err(invalid("choose files: PATH... (with --evidence/--part), --bookmarks, or --sql \"SELECT id FROM files WHERE ...\"".into()));
    }
    let opts = hfs_case::hashsets::FromFilesOptions { add_to_existing: a.on("add"), hash_missing: a.on("hash-missing") };
    let r = hfs_case::hashsets::create_from_files(&mut case, &hfs_case::hashsets::library_dir(), name, kind, &ids, &opts, &mut progress_printer()).map_err(db)?;
    eprintln!();
    let c = r.meta.counts;
    println!(
        "{}: {} - {} of {} selected file(s) contributed ({} hashed now, {} left out); {} hashes ({} MD5, {} SHA-1, {} SHA-256) in {}",
        r.meta.name,
        r.meta.kind.label(),
        r.contributed,
        r.selected,
        r.hashed_now,
        r.skipped,
        r.meta.total(),
        c[0],
        c[1],
        c[2],
        r.path.display()
    );
    Ok(())
}

fn keyword_options(a: &Args, base: hfs_analyze::keyword::Options) -> io::Result<hfs_analyze::keyword::Options> {
    use hfs_analyze::keyword::Encoding;
    let mut o = base;
    if a.on("regex") {
        o.regex = true;
    }
    if a.on("match-case") {
        o.case_insensitive = false;
    }
    if a.on("word") {
        o.whole_word = true;
    }
    if let Some(list) = a.value("enc") {
        let mut encs = Vec::new();
        for k in list.split(',') {
            encs.push(Encoding::from_key(k).ok_or_else(|| invalid(format!("--enc: unknown encoding \"{k}\" (use ascii, utf16le, utf16be)")))?);
        }
        o.ascii = encs.contains(&Encoding::Ascii);
        o.utf16le = encs.contains(&Encoding::Utf16Le);
        o.utf16be = encs.contains(&Encoding::Utf16Be);
    }
    Ok(o)
}

fn keyword(path: &Path, a: &Args) -> io::Result<()> {
    use hfs_case::keyword::{search_volumes, SearchOptions};
    let mut case = open_case(path)?;
    let mut options = hfs_analyze::keyword::Options::default();
    let mut terms: Vec<String> = Vec::new();
    if let Some(name) = a.value("saved") {
        let l = hfs_case::keywords::find(name).map_err(db)?;
        options = l.options;
        terms.extend(l.terms);
    }
    if let Some(t) = a.value("terms") {
        terms.extend(t.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
    }
    for f in a.values.get("list").into_iter().flatten() {
        terms.extend(hfs_case::keywords::read_text_list(Path::new(f)).map_err(db)?);
    }
    if terms.is_empty() {
        return Err(invalid("give keywords: --terms \"a,b\", --list FILE (one per line) or --saved NAME".into()));
    }
    let options = keyword_options(a, options)?;
    // Volumes: the chosen one, or every volume with a file listing.
    let mut targets: Vec<(i64, usize)> = Vec::new();
    if a.value("evidence").is_some() || a.value("part").is_some() {
        let row = pick_evidence(&case, a)?;
        targets.push((row.id, pick_volume(&case, &row, a)?.idx));
    } else {
        for ev in case.evidence().map_err(db)? {
            for v in case.volumes(ev.id).map_err(db)? {
                if v.ingested_at.is_some() {
                    targets.push((ev.id, v.idx));
                }
            }
        }
    }
    let o = SearchOptions {
        name: a.value("name").unwrap_or("").to_string(),
        terms,
        options,
        folder: a.value("folder").map(str::to_string),
        include_deleted: a.on("deleted"),
        include_streams: !a.on("no-streams"),
        max_bytes: a.number::<u64>("max-size")?.map(|m| m * 1024 * 1024),
        threads: a.number::<usize>("threads")?,
        max_hits_per_file: a.number::<usize>("max-hits")?.unwrap_or(1000),
        ..Default::default()
    };
    let r = search_volumes(&mut case, &targets, &o, &mut progress_printer()).map_err(db)?;
    eprintln!("\rsearch {}: {} file(s) read ({}), {} hit(s) in {} file(s), {:.1}s", r.search_id, r.files, human(r.bytes), r.hits, r.files_with_hits, r.seconds);
    for (t, n) in &r.per_term {
        println!("{n:>8}  {t}");
    }
    for n in &r.notes {
        eprintln!("note: {n}");
    }
    keyword_hits_for(path, r.search_id, None, a.number::<usize>("limit")?.unwrap_or(20))
}

fn keyword_hits_for(path: &Path, search: i64, term: Option<&str>, limit: usize) -> io::Result<()> {
    let filter = term.map(|t| format!(" AND k.term = '{}'", t.replace('\'', "''"))).unwrap_or_default();
    let q = hfs_case::query_readonly(
        path,
        &format!(
            "SELECT k.term, f.path || CASE WHEN k.stream <> '' THEN ':' || k.stream ELSE '' END || CASE WHEN k.part <> '' THEN ' [' || k.part || ']' ELSE '' END AS file, k.offset, k.encoding, k.before || '[' || k.matched || ']' || k.after AS context FROM keyword_hits k JOIN files f ON f.id = k.file_id WHERE k.search_id = {search}{filter} ORDER BY f.path, k.offset LIMIT {limit}"
        ),
    )
    .map_err(db)?;
    for r in &q.rows {
        println!("{} | {} @{} {} | {}", r[0], r[1], r[2], r[3], r[4]);
    }
    Ok(())
}

fn keyword_searches(path: &Path) -> io::Result<()> {
    let case = open_case(path)?;
    let s = case.keyword_searches().map_err(db)?;
    if s.is_empty() {
        println!("no keyword searches in this case");
    }
    for r in s {
        println!("{:>4}  {}  {:<28} {:>8} hit(s) in {} file(s) read  [{}; {}]", r.id, r.created_at, r.name, r.hits, r.files, r.options, r.scope);
    }
    Ok(())
}

fn keyword_show(path: &Path, a: &Args) -> io::Result<()> {
    let case = open_case(path)?;
    let id = match a.number::<i64>("search")? {
        Some(i) => i,
        None => case.keyword_searches().map_err(db)?.first().map(|s| s.id).ok_or_else(|| invalid("no keyword searches in this case".into()))?,
    };
    keyword_hits_for(path, id, a.value("term"), a.number::<usize>("limit")?.unwrap_or(50))
}

fn report(path: &Path, a: &Args) -> io::Result<()> {
    let out = a.value("out").ok_or_else(|| invalid("report needs --out FILE".into()))?;
    let case = open_case(path)?;
    let formats = a.value("format").unwrap_or("html").to_lowercase();
    let opts = hfs_case::report::ReportOptions {
        title: a.value("title").map(str::to_string),
        notes: a.value("notes").unwrap_or("").to_string(),
        folders: a.values.get("folder").cloned(),
        // --folder NAME (repeatable) picks folders; --bookmark ID (repeatable) picks single bookmarks.
        bookmarks: a.values.get("bookmark").map(|v| v.iter().filter_map(|s| s.parse().ok()).collect()),
        thumbnails: !a.on("no-thumbnails"),
        metadata: !a.on("no-metadata"),
        hash_hits: !a.on("no-hashsets"),
        keywords: !a.on("no-keywords"),
        encryption: !a.on("no-encryption"),
        carved: !a.on("no-carved"),
        case_notes: a.on("case-notes"),
        log_rows: a.number::<usize>("log")?.unwrap_or(100),
        csv: !a.on("no-csv"),
        html: formats.contains("html"),
        docx: formats.contains("docx"),
        pdf: formats.contains("pdf"),
    };
    let r = hfs_case::report::quick_report(&case, Path::new(out), &opts).map_err(db)?;
    println!("Report   {} ({}, {} bookmark(s), {} thumbnail(s))", r.html.display(), human(r.bytes), r.bookmarks, r.thumbnails);
    for f in [&r.docx, &r.pdf].into_iter().flatten() {
        println!("         {}", f.display());
    }
    if let Some(c) = &r.csv {
        println!("CSV      {}", c.display());
    }
    println!("SHA-256  {}", r.sha256);
    if !r.log_intact {
        println!("WARNING  the audit log's hash chain is broken (the report says so)");
    }
    Ok(())
}

fn keyword_bookmark(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let id = match a.number::<i64>("search")? {
        Some(i) => i,
        None => case.keyword_searches().map_err(db)?.first().map(|s| s.id).ok_or_else(|| invalid("no keyword searches in this case".into()))?,
    };
    let only: Option<Vec<String>> = a.value("term").map(|t| t.split(',').map(|s| s.trim().to_string()).collect());
    let n = case.bookmark_keyword_hits(id, only.as_deref()).map_err(db)?;
    println!("{n} bookmark(s) added for search {id}");
    Ok(())
}

fn volume_targets(case: &Case, a: &Args) -> io::Result<Vec<(i64, usize)>> {
    let mut targets = Vec::new();
    if a.value("evidence").is_some() || a.value("part").is_some() {
        let row = pick_evidence(case, a)?;
        targets.push((row.id, pick_volume(case, &row, a)?.idx));
    } else {
        for ev in case.evidence().map_err(db)? {
            for v in case.volumes(ev.id).map_err(db)? {
                if v.ingested_at.is_some() {
                    targets.push((ev.id, v.idx));
                }
            }
        }
    }
    Ok(targets)
}

fn index_build(path: &Path, a: &Args) -> io::Result<()> {
    use hfs_case::index::{self, IndexOptions, Tokenizer};
    let mut case = open_case(path)?;
    let targets = volume_targets(&case, a)?;
    let o = IndexOptions {
        tokenizer: if a.on("substring") { Tokenizer::Substring } else { Tokenizer::Words },
        include_deleted: !a.on("no-deleted"),
        max_file_bytes: a.number::<u64>("max-size")?.unwrap_or(64) * 1024 * 1024,
        threads: a.number::<usize>("threads")?,
        exclude: a.values.get("exclude").cloned().unwrap_or_default(),
        strings: match a.value("strings") {
            _ if a.on("no-strings") => None,
            None => Some(index::StringsPlan { skip_os_programs: a.on("skip-os-programs"), ..Default::default() }),
            Some(kinds) => {
                let mut p = index::StringsPlan { programs: false, data_files: false, other_files: false, skip_os_programs: a.on("skip-os-programs"), ..Default::default() };
                if let Some(n) = a.number::<usize>("min-len")? {
                    p.min_len = n.max(3);
                }
                for k in kinds.split(',') {
                    match k.trim() {
                        "programs" => p.programs = true,
                        "data" => p.data_files = true,
                        "other" => p.other_files = true,
                        "all" => (p.programs, p.data_files, p.other_files) = (true, true, true),
                        x => return Err(invalid(format!("--strings: unknown kind \"{x}\" (use data, other, programs or all)"))),
                    }
                }
                Some(p)
            }
        },
        unallocated: !a.on("no-unallocated"),
        ..Default::default()
    };
    let r = index::build(&mut case, &targets, &o, &mut progress_printer()).map_err(db)?;
    eprintln!("\r{} file(s) seen, {} with text, {} document(s), {} of text, {:.1}s", r.files_seen, r.files_read, r.docs, human(r.text_bytes), r.seconds);
    if o.unallocated {
        eprintln!("  unallocated space: {} read, {} chunk(s) with strings", human(r.unalloc_bytes), r.unalloc_docs);
    }
    for (k, v) in &r.skipped {
        eprintln!("  not indexed: {k}: {v}");
    }
    for n in &r.notes {
        eprintln!("note: {n}");
    }
    index_info(path)
}

fn index_info(path: &Path) -> io::Result<()> {
    let case = open_case(path)?;
    match hfs_case::index::info(&case).map_err(db)? {
        None => println!("no index for this case (build one with `hfs case index`)"),
        Some(i) => {
            println!("{}  {}  created {}  {} matching", i.path.display(), human(i.size_bytes), i.created_at, i.tokenizer.label());
            println!("{} document(s), {} characters of text", i.docs, i.text_chars);
            for v in i.volumes {
                println!("  volume {}: {} file(s), {} doc(s), {}{}  built {}", v.volume_id, v.files_read, v.docs, human(v.text_bytes), if v.complete { "" } else { "  INCOMPLETE (stopped)" }, v.built_at);
                for l in v.skipped.lines() {
                    println!("      not indexed: {l}");
                }
            }
        }
    }
    Ok(())
}

fn index_search(path: &Path, a: &Args) -> io::Result<()> {
    use hfs_case::index::{self, SearchOptions, MARK_END, MARK_START};
    let case = open_case(path)?;
    let o = SearchOptions { limit: a.number::<usize>("limit")?.unwrap_or(20), ..Default::default() };
    let show = |h: &index::IndexHit| {
        let snippet = h.snippet.replace(MARK_START, "[").replace(MARK_END, "]");
        println!("{}{}  | {snippet}", h.path, if h.part.is_empty() { String::new() } else { format!(" [{}]", h.part) });
        if let Some(off) = h.offset.filter(|_| h.unallocated) {
            println!("    (volume {} at byte offset {off})", h.volume_id);
        }
    };
    if let Some(name) = a.value("saved") {
        let l = hfs_case::keywords::find(name).map_err(db)?;
        let (hits, counts, problems) = index::search_list(&case, &l.terms, &o).map_err(db)?;
        for (t, n) in counts {
            println!("{n:>8}  {t}");
        }
        for p in problems {
            eprintln!("problem: {p}");
        }
        for (i, h) in hits {
            print!("{}: ", l.terms[i]);
            show(&h);
        }
        return Ok(());
    }
    let q = a.pos.get(1).ok_or_else(|| invalid("give a query: hfs case index-search CASE \"words\" (or --saved NAME)".into()))?;
    let r = index::search(&case, q, &o).map_err(db)?;
    println!("{} matching document(s) for {}", r.total, r.fts_query);
    for h in &r.hits {
        show(h);
    }
    Ok(())
}

fn index_delete(path: &Path) -> io::Result<()> {
    let case = open_case(path)?;
    println!("{}", if hfs_case::index::delete(&case).map_err(db)? { "index deleted" } else { "this case has no index" });
    Ok(())
}

fn events_cmd(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let targets = volume_targets(&case, a)?;
    let o = hfs_case::events::EventsOptions { include_deleted: a.on("deleted") };
    let r = hfs_case::events::collect(&mut case, &targets, &o, &mut progress_printer()).map_err(db)?;
    eprintln!("\r{} log(s), {} event(s) in {:.1}s", r.logs, r.events, r.seconds);
    let mut by: Vec<_> = r.by_log.iter().collect();
    by.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
    for (name, n) in by.iter().take(15) {
        println!("{n:>8}  {name}");
    }
    for n in r.notes.iter().take(20) {
        println!("note: {n}");
    }
    Ok(())
}

fn events_show(path: &Path, a: &Args) -> io::Result<()> {
    use hfs_case::events::{preset, PRESETS};
    use hfs_case::SqlValue;
    if a.on("list-presets") {
        for p in PRESETS {
            println!("{:<14} {}", p.name, p.about);
        }
        return Ok(());
    }
    let mut cond: Vec<String> = Vec::new();
    let mut params: Vec<SqlValue> = Vec::new();
    if let Some(n) = a.value("preset") {
        let p = preset(n).ok_or_else(|| invalid(format!("unknown preset '{n}' (see --list-presets)")))?;
        cond.push(p.condition());
    }
    if let Some(ids) = a.value("id") {
        let list: Vec<String> = ids.split(',').map(|x| x.trim().parse::<u32>().map(|n| n.to_string()).map_err(|_| invalid(format!("--id: '{x}' is not a number")))).collect::<io::Result<_>>()?;
        cond.push(format!("event_id IN ({})", list.join(",")));
    }
    if let Some(t) = a.value("text") {
        cond.push("(summary LIKE ? OR data LIKE ? OR provider LIKE ?)".to_string());
        for _ in 0..3 {
            params.push(SqlValue::Text(format!("%{t}%")));
        }
    }
    if let Some(l) = a.value("log") {
        cond.push("log LIKE ?".to_string());
        params.push(SqlValue::Text(format!("%{l}%")));
    }
    let limit = a.number::<usize>("limit")?.unwrap_or(200);
    let sql = format!(
        "SELECT time, event_id, level, provider, log, summary FROM event_rows {} ORDER BY time, record_id LIMIT {limit}",
        if cond.is_empty() { String::new() } else { format!("WHERE {}", cond.join(" AND ")) }
    );
    let r = hfs_case::query_values(path, &sql, &params).map_err(db)?;
    let text = |v: &SqlValue| match v {
        SqlValue::Null => String::new(),
        SqlValue::Integer(i) => i.to_string(),
        SqlValue::Real(f) => f.to_string(),
        SqlValue::Text(t) => t.clone(),
        SqlValue::Blob(_) => String::new(),
    };
    if a.on("csv") {
        println!("Time,Event ID,Level,Provider,Log,Summary");
    }
    for row in &r.rows {
        let c: Vec<String> = row.iter().map(text).collect();
        if a.on("csv") {
            println!("{}", c.iter().map(|x| format!("\"{}\"", x.replace('"', "\"\""))).collect::<Vec<_>>().join(","));
        } else {
            println!("{:<19} {:>5} L{} {:<34} {}", c[0], c[1], c[2], c[3].chars().take(34).collect::<String>(), c[5]);
        }
    }
    eprintln!("{} event(s) shown{}", r.rows.len(), if r.rows.len() == limit { " (limit reached; raise --limit)" } else { "" });
    Ok(())
}

fn mail_cmd(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let targets = volume_targets(&case, a)?;
    let o = hfs_case::mail::MailOptions { include_deleted: !a.on("no-deleted"), recover_pst: !a.on("no-recover") };
    let r = hfs_case::mail::collect(&mut case, &targets, &o, &mut progress_printer()).map_err(db)?;
    eprintln!("\r{} mail file(s), {} message(s), {} attachment(s) in {:.1}s", r.files, r.messages, r.attachments, r.seconds);
    for n in r.notes.iter().take(30) {
        println!("note: {n}");
    }
    Ok(())
}

/// `hfs case mail-show CASE [--text T] [--limit N] [--csv]`, or `--id N` for one message in full, `--id N --raw FILE`
/// to write it out, `--id N --attachments DIR` to write its attachments.
fn mail_show(path: &Path, a: &Args) -> io::Result<()> {
    use hfs_case::SqlValue;
    if let Some(id) = a.number::<i64>("id")? {
        let case = open_case(path)?;
        let m = hfs_case::mail::message_of(&case, id).map_err(db)?;
        if let Some(f) = a.value("raw") {
            let raw = hfs_case::mail::raw_of(&case, id).map_err(db)?;
            if std::path::Path::new(f).exists() {
                return Err(invalid(format!("{f} exists; not overwriting")));
            }
            std::fs::write(f, raw)?;
            println!("wrote {f}");
            return Ok(());
        }
        if let Some(dir) = a.value("attachments") {
            std::fs::create_dir_all(dir)?;
            for (k, at) in m.attachments.iter().enumerate() {
                let base = hfs_case::export::safe_component(if at.name.is_empty() { "attachment" } else { &at.name });
                let p = std::path::Path::new(dir).join(format!("{}-{k}-{base}", id));
                if p.exists() {
                    return Err(invalid(format!("{} exists; not overwriting", p.display())));
                }
                std::fs::write(&p, &at.data)?;
                println!("wrote {} ({} bytes, SHA-256 {})", p.display(), at.size, at.sha256);
            }
            return Ok(());
        }
        println!("Subject: {}", m.subject);
        println!("From:    {}", m.from.iter().map(|x| x.display()).collect::<Vec<_>>().join("; "));
        println!("To:      {}", m.to.iter().map(|x| x.display()).collect::<Vec<_>>().join("; "));
        println!("Date:    {}", m.date_text);
        println!("Message-ID: {}", m.message_id);
        for (i, h) in m.received.iter().enumerate() {
            println!("Hop {}: {}{}", i + 1, h.raw, if h.ips.is_empty() { String::new() } else { format!("  [IPs {}]", h.ips.join(", ")) });
        }
        for at in &m.attachments {
            println!("Attachment: {} ({}, {} bytes, SHA-256 {})", at.name, at.content_type, at.size, at.sha256);
        }
        println!();
        println!("{}", m.body_text());
        return Ok(());
    }
    let mut cond: Vec<String> = Vec::new();
    let mut params: Vec<SqlValue> = Vec::new();
    if let Some(t) = a.value("text") {
        cond.push("message_pk IN (SELECT id FROM messages WHERE subject LIKE ? OR sender LIKE ? OR recipients LIKE ? OR body LIKE ?)".to_string());
        for _ in 0..4 {
            params.push(SqlValue::Text(format!("%{t}%")));
        }
    }
    let limit = a.number::<usize>("limit")?.unwrap_or(200);
    let sql = format!("SELECT message_pk, date, sender, subject, attachments, deleted FROM mail_rows {} ORDER BY utime, message_pk LIMIT {limit}", if cond.is_empty() { String::new() } else { format!("WHERE {}", cond.join(" AND ")) });
    let r = hfs_case::query_values(path, &sql, &params).map_err(db)?;
    let text = |v: &SqlValue| match v {
        SqlValue::Null => String::new(),
        SqlValue::Integer(i) => i.to_string(),
        SqlValue::Real(f) => f.to_string(),
        SqlValue::Text(t) => t.clone(),
        SqlValue::Blob(_) => String::new(),
    };
    if a.on("csv") {
        println!("Id,Date,From,Subject,Attachments,Deleted file");
    }
    for row in &r.rows {
        let c: Vec<String> = row.iter().map(text).collect();
        if a.on("csv") {
            println!("{}", c.iter().map(|x| format!("\"{}\"", x.replace('"', "\"\""))).collect::<Vec<_>>().join(","));
        } else {
            println!("{:>6} {:<19} {:<30} {}{}{}", c[0], c[1], c[2].chars().take(30).collect::<String>(), c[3], if c[4] != "0" { format!("  [{} attachment(s)]", c[4]) } else { String::new() }, if c[5] == "1" { "  [deleted file]" } else { "" });
        }
    }
    eprintln!("{} message(s) shown{}", r.rows.len(), if r.rows.len() == limit { " (limit reached; raise --limit)" } else { "" });
    Ok(())
}

fn artifacts_cmd(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let targets = volume_targets(&case, a)?;
    let r = hfs_case::artifacts::collect(&mut case, &targets, &mut progress_printer()).map_err(db)?;
    eprintln!("\r{} hive(s) read, {} row(s) in {:.1}s", r.hives, r.rows, r.seconds);
    for (c, n) in &r.by_category {
        println!("{c:<22} {n:>6}");
    }
    for n in &r.notes {
        println!("note: {n}");
    }
    Ok(())
}

/// `hfs case history CASE [--evidence N] [--part N]`: read the internet history (Chrome, Edge, Brave, Opera, Vivaldi,
/// Firefox, Internet Explorer / legacy Edge) of the volumes and print what each user did in each browser.
fn history_cmd(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let targets = volume_targets(&case, a)?;
    let r = hfs_case::history::collect(&mut case, &targets, &mut progress_printer()).map_err(db)?;
    eprintln!("\r{} row(s) in {:.1}s", r.rows, r.seconds);
    for (b, n) in &r.by_browser {
        println!("{b:<28} {n:>7}");
    }
    for n in r.notes.iter().take(40) {
        println!("note: {n}");
    }
    for (ev, part) in &targets {
        let vol = hfs_case::ops::pick_volume(&case, *ev, Some(*part)).map_err(db)?;
        let sum = hfs_case::history::by_user(&case, vol.id).map_err(db)?;
        if !sum.is_empty() {
            println!("\nevidence {ev} partition {part}:");
            println!("  {:<20} {:<26} {:>8} {:>10} {:>9}  {:<19}  {}", "User", "Browser", "Visits", "Downloads", "Searches", "First", "Last");
            for s in sum {
                let t = |x: Option<i64>| x.map(hfs_fs::time::format_utc).unwrap_or_default();
                println!("  {:<20} {:<26} {:>8} {:>10} {:>9}  {:<19}  {}", s.user, s.browser, s.visits, s.downloads, s.searches, t(s.first), t(s.last));
            }
        }
    }
    Ok(())
}

/// `hfs case history-show CASE [--user U] [--browser B] [--type visits|downloads|searches] [--text T] [--limit N] [--csv]`
fn history_show(path: &Path, a: &Args) -> io::Result<()> {
    use hfs_case::SqlValue;
    let mut cond: Vec<String> = vec!["category IN ('Web history', 'Web download', 'Web search')".into()];
    let mut params: Vec<SqlValue> = Vec::new();
    if let Some(u) = a.value("user") {
        cond.push("user = ? COLLATE NOCASE".into());
        params.push(SqlValue::Text(u.to_string()));
    }
    if let Some(b) = a.value("browser") {
        cond.push(format!("{} LIKE ?", hfs_case::history::BROWSER_SQL.replace("detail", "a.detail")));
        params.push(SqlValue::Text(format!("%{b}%")));
    }
    match a.value("type") {
        Some("visits") => cond.push("category = 'Web history'".into()),
        Some("downloads") => cond.push("category = 'Web download'".into()),
        Some("searches") => cond.push("category = 'Web search'".into()),
        Some(other) => return Err(invalid(format!("--type is visits, downloads or searches, not {other}"))),
        None => {}
    }
    if let Some(t) = a.value("text") {
        cond.push("(a.name LIKE ? OR a.detail LIKE ?)".into());
        params.push(SqlValue::Text(format!("%{t}%")));
        params.push(SqlValue::Text(format!("%{t}%")));
    }
    let limit = a.number::<usize>("limit")?.unwrap_or(200);
    let sql = format!(
        "SELECT hfs_local_time(a.time, e.tz), COALESCE(a.user, ''), {} AS browser, a.category, a.name, a.detail FROM artifacts a JOIN volumes v ON v.id = a.volume_id JOIN evidence e ON e.id = v.evidence_id WHERE {} ORDER BY a.time, a.id LIMIT {limit}",
        hfs_case::history::BROWSER_SQL.replace("detail", "a.detail"),
        cond.join(" AND ").replace("category IN", "a.category IN").replace("category =", "a.category =").replace("user =", "a.user =")
    );
    let r = hfs_case::query_values(path, &sql, &params).map_err(db)?;
    let text = |v: &SqlValue| match v {
        SqlValue::Null => String::new(),
        SqlValue::Integer(i) => i.to_string(),
        SqlValue::Real(f) => f.to_string(),
        SqlValue::Text(t) => t.clone(),
        SqlValue::Blob(_) => String::new(),
    };
    if a.on("csv") {
        println!("Time,User,Browser,Type,URL or item,Detail");
    }
    for row in &r.rows {
        let c: Vec<String> = row.iter().map(text).collect();
        let kind = match c[3].as_str() {
            "Web history" => "Visit",
            "Web download" => "Download",
            _ => "Search",
        };
        if a.on("csv") {
            let cells = [c[0].clone(), c[1].clone(), c[2].clone(), kind.to_string(), c[4].clone(), c[5].clone()];
            println!("{}", cells.iter().map(|x| format!("\"{}\"", x.replace('"', "\"\""))).collect::<Vec<_>>().join(","));
        } else {
            println!("{:<19} {:<12} {:<10} {:<8} {}", c[0], c[1].chars().take(12).collect::<String>(), c[2].chars().take(10).collect::<String>(), kind, c[4]);
        }
    }
    eprintln!("{} row(s) shown{}", r.rows.len(), if r.rows.len() == limit { " (limit reached; raise --limit)" } else { "" });
    Ok(())
}

fn metadata_cmd(path: &Path, a: &Args) -> io::Result<()> {
    use hfs_case::metadata::{extract_volumes, MetadataOptions};
    let mut case = open_case(path)?;
    let targets = volume_targets(&case, a)?;
    let o = MetadataOptions {
        include_deleted: a.on("deleted"),
        pictures: !a.on("no-pictures"),
        documents: !a.on("no-documents"),
        programs: !a.on("no-programs"),
        media: !a.on("no-media"),
        max_file_bytes: a.number::<u64>("max-size")?.unwrap_or(64) * 1024 * 1024,
        threads: a.number::<usize>("threads")?,
    };
    let r = extract_volumes(&mut case, &targets, &o, &mut progress_printer()).map_err(db)?;
    eprintln!("\r{} file(s) read, {} with metadata, {} item(s) in {:.1}s", r.files_read, r.files_with, r.items, r.seconds);
    let q = hfs_case::query_readonly(path, "SELECT grp, key, count(*) AS files FROM file_metadata GROUP BY grp, key ORDER BY files DESC LIMIT 25").map_err(db)?;
    for row in q.rows {
        println!("{:<10} {:<36} {:>8}", row[0], row[1], row[2]);
    }
    Ok(())
}

/// `hfs case gps CASE [OUT.kml]`: list the pictures with GPS positions; with a file name, write them as KML for Google Earth.
fn gps(path: &Path, a: &Args) -> io::Result<()> {
    let case = open_case(path)?;
    let pics = case.gps_pictures().map_err(db)?;
    for p in &pics {
        println!("{:.6}, {:.6}  {}  {}  {}", p.lat, p.lon, if p.taken.is_empty() { "-" } else { &p.taken }, p.path, hfs_case::gps::map_url(p.lat, p.lon));
    }
    eprintln!("{} picture(s) with a GPS position (the links above open an online map: the coordinates go to Google)", pics.len());
    if let Some(out) = a.pos.get(1) {
        let (file, n) = case.export_gps_kml(Path::new(out)).map_err(db)?;
        println!("{n} placemark(s) written to {}", file.display());
    }
    Ok(())
}

/// `hfs case vss CASE [--evidence N] [--find] [--load PART] [--from A --to B [--csv | --results] [--limit N]]`
fn vss_cmd(path: &Path, a: &Args) -> io::Result<()> {
    let mut case = open_case(path)?;
    let row = pick_evidence(&case, a)?;
    let found = hfs_case::vss::register_snapshots(&mut case, row.id).map_err(db)?;
    if found > 0 {
        println!("{found} shadow copy volume(s) registered for evidence {}", row.id);
    }
    if let Some(part) = a.number::<usize>("load")? {
        let r = ops::reload_volume(&mut case, row.id, Some(part)).map_err(db)?;
        println!("partition {}: {} entries loaded in {:.1}s", r.partition, r.entries, r.seconds);
    }
    if let (Some(from), Some(to)) = (a.number::<usize>("from")?, a.number::<usize>("to")?) {
        let va = case.volume(row.id, from).map_err(db)?;
        let vb = case.volume(row.id, to).map_err(db)?;
        for v in [&va, &vb] {
            if v.ingested_at.is_none() {
                return Err(invalid(format!("partition {} has no file listing loaded (use --load {})", v.idx, v.idx)));
            }
        }
        if a.on("results") {
            let r = hfs_case::vss::compare_to_results(&mut case, row.id, from, to).map_err(db)?;
            println!("{} change(s): {}", r.total, r.counts.iter().map(|(k, n)| format!("{n} {}", k.label().to_lowercase())).collect::<Vec<_>>().join(", "));
            println!("written to {} (open it in the Tool Results tab)", r.folder.display());
            return Ok(());
        }
        let changes = hfs_case::vss::compare(&case, va.id, vb.id).map_err(db)?;
        let limit = a.number::<usize>("limit")?.unwrap_or(usize::MAX);
        let csv = a.on("csv");
        let tz = hfs_fs::time::Zone::parse(&row.tz).unwrap_or_else(|_| hfs_fs::time::Zone::utc());
        let when = |t: Option<i64>| t.map(|t| tz.format(t)).unwrap_or_default();
        if csv {
            println!("change,path,new_path,size_before,size_after,modified_before,modified_after");
        }
        let mut counts: std::collections::BTreeMap<&str, usize> = Default::default();
        for c in &changes {
            *counts.entry(c.kind.label()).or_default() += 1;
        }
        for c in changes.iter().take(limit) {
            if csv {
                println!(
                    "{},{},{},{},{},{},{}",
                    c.kind.label(),
                    crate::csv_field(&c.path),
                    crate::csv_field(c.new_path.as_deref().unwrap_or("")),
                    c.size_a.map(|s| s.to_string()).unwrap_or_default(),
                    c.size_b.map(|s| s.to_string()).unwrap_or_default(),
                    when(c.modified_a),
                    when(c.modified_b)
                );
            } else {
                let to = c.new_path.as_ref().map(|p| format!("  ->  {p}")).unwrap_or_default();
                println!("{:<9} {}{}  ({} -> {} bytes)", c.kind.label(), c.path, to, c.size_a.map(|s| s.to_string()).unwrap_or("-".into()), c.size_b.map(|s| s.to_string()).unwrap_or("-".into()));
            }
        }
        eprintln!("{}", counts.iter().map(|(k, n)| format!("{n} {k}")).collect::<Vec<_>>().join(", "));
        return Ok(());
    }
    for v in case.volumes(row.id).map_err(db)?.into_iter().filter(|v| v.kind == "Shadow copy") {
        let files = v.file_count.map_or("listing not loaded".to_string(), |n| format!("{n} entries"));
        println!("partition {:<5} {}  {files}", v.idx, v.label);
    }
    Ok(())
}
