mod case_cmd;
mod ese_cmd;
mod logfile_cmd;
mod evtx_cmd;
mod hashset_cmd;
mod keywords_cmd;
mod lnk_cmd;
mod mail_cmd;
mod reg_cmd;
mod text_cmd;
mod pst_cmd;
mod thumb_cmd;
mod vss_cmd;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use hfs_analyze::hashset::KnownHashes;
use hfs_analyze::SigStatus;
use hfs_fs::ntfs::Ntfs;
use hfs_fs::time::Zone;
use hfs_fs::usn::PathResolver;
use hfs_fs::{Entry, FileSystem};
use hfs_image::ImageSource;
use hfs_process::scan::{self as pscan, Outcome, ScanItem};
use hfs_process::Evidence;
use hfs_volume::{FsKind, Partition, Scheme};

const USAGE: &str = "usage (see also `hfs case` for case databases):
  hfs info <image>
  hfs hashset import|list|remove|export ...                the hash set library (see `hfs hashset`)
  hfs evtx <file.evtx> [--id N] [--xml|--jsonl|--count]      read a Windows event log (see `hfs evtx`)
  hfs mail <file.eml|mbox>... [--jsonl] [--attachments DIR]   read email files
  hfs lnk <file.lnk>... | hfs jumplist <file>... [--jsonl]   read shortcut files and Jump Lists (see `hfs lnk`)
  hfs thumbcache <thumbcache_*.db>... [--out DIR]           list the pictures in Windows thumbnail caches and write them out
  hfs reg info|ls|get|dump <hive> ...                       read a registry hive file (see `hfs reg`)
  hfs pst <file.pst|ost> [--messages] [--eml DIR]            look inside an Outlook PST/OST file (see `hfs pst`)
  hfs vss list|ls|dump|explain <image> ...                  shadow copies inside a Windows volume (see `hfs vss`)
  hfs text <file> [--strings]                              text extracted from a file (as the index sees it)
  hfs meta <file>                                           metadata read from a file (EXIF, GPS, Office and PDF properties, PE info, tags)
  hfs keywords list|show|save|remove|export ...            saved keyword lists (see `hfs keywords`)
  hfs verify <image>
  hfs ls   <image> [path] [--part N] [--deleted] [--all] [--tz ZONE]   (alternate data streams shown as rows flagged 's')
                      times are shown in UTC, or in ZONE (IANA name, e.g. America/New_York); FAT times carry no zone and
                      are read as ZONE's wall clock (`ls`, `scan --csv` and `usn` take --tz)
  hfs cat  <image> <path|#id> [--part N]
  hfs unalloc <image> [--part N] [--csv] [--limit N]   unallocated space: free clusters, including deleted files' clusters
  hfs carve --list-types                               the kinds of file that can be chosen
  hfs sig learn <sample file>... [--name N] [--ext E] [--save]
                      work out a carving signature for a kind of file the tool does not know, from sample files
                      (header, where the file ends), test it on the samples, and with --save keep it
  hfs sig list | hfs sig remove <name>                 the saved signatures
                      (carve with them: hfs carve <image> --custom NAME[,NAME|all] [--no-builtin])
  hfs carve <image> [--part N] [--types jpg,png,...] [--out DIR] [--csv] [--raw] [--align N]
                      find files in unallocated space from their content (sized from their own structure); --raw
                      scans the whole partition instead (for a file system that cannot be read); --out saves the files
  hfs scan <image> [dir] [--part N] [--deleted] [--mismatch] [--csv] [--threads N] [--max-size MB] [--no-streams] [--known FILE]... [--unknown-only]
                      hash every file once (MD5/SHA-1/SHA-256), check file signature vs extension, entropy
  hfs hex  <image> <offset> [length] [--part N]   (offset is partition-relative with --part, else absolute)
  hfs usn  <image> [--part N] [--csv] [--name TEXT] [--reason FLAG] [--limit N]
                      NTFS change journal (create/delete/rename/... timeline)
  hfs stat <image> <path|#id> [--part N]   (NTFS: show MFT record attributes)";

#[derive(Default)]
struct Opts {
    pos: Vec<String>,
    part: Option<usize>,
    deleted: bool,
    all: bool,
    mismatch: bool,
    csv: bool,
    no_streams: bool,
    name_filter: Option<String>,
    reason_filter: Option<String>,
    limit: Option<usize>,
    known: Vec<String>,
    unknown_only: bool,
    threads: Option<usize>,
    max_mb: Option<u64>,
    tz: Option<String>,
    raw: bool,
    list_types: bool,
    no_builtin: bool,
    save: bool,
    name: Option<String>,
    ext: Option<String>,
    custom: Option<Vec<String>>,
    align: Option<u64>,
    types: Option<Vec<String>>,
    out: Option<PathBuf>,
}

impl Opts {
    /// The zone times are shown in (UTC unless `--tz`). FAT times, which carry no zone, are read as this zone's wall clock.
    fn zone(&self) -> io::Result<Zone> {
        match &self.tz {
            Some(name) => Zone::parse(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e)),
            None => Ok(Zone::utc()),
        }
    }
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--part" => {
                let v = it.next().ok_or("--part needs a number")?;
                o.part = Some(v.parse().map_err(|_| format!("bad partition number '{v}'"))?);
            }
            "--deleted" | "-d" => o.deleted = true,
            "--all" | "-a" => o.all = true,
            "--mismatch" => o.mismatch = true,
            "--csv" => o.csv = true,
            "--no-streams" => o.no_streams = true,
            "--known" => o.known.push(it.next().ok_or("--known needs a file")?.clone()),
            "--unknown-only" => o.unknown_only = true,
            "--name" => {
                let v = it.next().ok_or("--name needs text")?;
                o.name = Some(v.clone()); // `sig learn` keeps the capitalisation
                o.name_filter = Some(v.to_lowercase()); // `usn` matches without regard to case
            }
            "--reason" => o.reason_filter = Some(it.next().ok_or("--reason needs a flag name")?.to_uppercase()),
            "--limit" => {
                let v = it.next().ok_or("--limit needs a number")?;
                o.limit = Some(v.parse().map_err(|_| format!("bad limit '{v}'"))?);
            }
            "--threads" => {
                let v = it.next().ok_or("--threads needs a number")?;
                o.threads = Some(v.parse().map_err(|_| format!("bad thread count '{v}'"))?);
            }
            "--raw" => o.raw = true,
            "--list-types" => o.list_types = true,
            "--no-builtin" => o.no_builtin = true,
            "--save" => o.save = true,
            "--ext" => o.ext = Some(it.next().ok_or("--ext needs an extension such as xyz")?.trim_start_matches('.').to_string()),
            "--custom" => o.custom = Some(it.next().ok_or("--custom needs signature names (or all); see `hfs sig list`")?.split(',').map(|s| s.trim().to_string()).collect()),
            "--align" => {
                let v = it.next().ok_or("--align needs a byte count")?;
                o.align = Some(v.parse().map_err(|_| format!("bad alignment '{v}'"))?);
            }
            "--types" => o.types = Some(it.next().ok_or("--types needs extensions such as jpg,png")?.split(',').map(|s| s.trim().to_string()).collect()),
            "--out" => o.out = Some(PathBuf::from(it.next().ok_or("--out needs a folder")?)),
            "--tz" => o.tz = Some(it.next().ok_or("--tz needs a zone name such as America/New_York")?.clone()),
            "--max-size" => {
                let v = it.next().ok_or("--max-size needs a size in MB")?;
                o.max_mb = Some(v.parse().map_err(|_| format!("bad size '{v}'"))?);
            }
            s if s.starts_with("--") => return Err(format!("unknown option {s}")),
            _ => o.pos.push(a.clone()),
        }
    }
    Ok(o)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if cmd == "--version" || cmd == "version" {
        println!("hfs {} (beta 25)", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if cmd == "meta" {
        return match text_cmd::run_meta(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "text" {
        return match text_cmd::run(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "kape" {
        return match case_cmd::kape_cmd(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "av" {
        return match rest.first().map(String::as_str) {
            Some("update") => match hfs_case::av::update_definitions(&mut |m| eprintln!("{m}")) {
                Ok(text) => {
                    println!("{}", text.trim());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("hfs: {e}");
                    ExitCode::FAILURE
                }
            },
            Some("status") | None => {
                let db = hfs_case::av::db_dir();
                match hfs_case::av::av_dir() {
                    Some(d) => println!("engine folder: {}", d.display()),
                    None => println!("engine folder: not found (install the Antivirus component or set HFS_AV)"),
                }
                println!("definitions folder: {} ({})", db.display(), if hfs_case::av::has_definitions(&db) { "has definitions" } else { "no definitions: run `hfs av update`" });
                ExitCode::SUCCESS
            }
            _ => {
                eprintln!("usage: hfs av [status|update]");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "eztools" {
        return match case_cmd::eztools_cmd(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "lnk" || cmd == "jumplist" {
        let r = if cmd == "lnk" { lnk_cmd::run_lnk(rest) } else { lnk_cmd::run_jumplist(rest) };
        return match r {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "mail" {
        return match mail_cmd::run(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "thumbcache" {
        return match thumb_cmd::run(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "logfile" {
        return match logfile_cmd::run(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "pst" {
        return match pst_cmd::run(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "vss" {
        return match vss_cmd::run(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "ese" {
        return match ese_cmd::run(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "evtx" {
        return match evtx_cmd::run(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "reg" {
        return match reg_cmd::run(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "keywords" {
        return match keywords_cmd::run(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "hashset" {
        return match hashset_cmd::run(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if cmd == "case" {
        return match case_cmd::run(rest) {
            Ok(code) => code,
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("hfs: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let opts = match parse(rest) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("hfs: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let res = match (cmd.as_str(), opts.pos.len()) {
        ("info", 1) => info(PathBuf::from(&opts.pos[0])),
        ("verify", 1) => match verify(PathBuf::from(&opts.pos[0])) {
            Ok(code) => return code,
            Err(e) => Err(e),
        },
        ("ls", 1 | 2) => ls(&opts),
        ("cat", 2) => cat(&opts),
        ("unalloc", 1) => unalloc(&opts),
        ("sig", 1..) => sig(&opts),
        ("carve", 0) if opts.list_types => list_carve_types(),
        ("carve", 1) => carve(&opts),
        ("stat", 2) => stat(&opts),
        ("usn", 1) => usn(&opts),
        ("scan", 1 | 2) => scan(&opts),
        ("hex", 2 | 3) => hex_dump(&opts),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hfs: {e}");
            ExitCode::FAILURE
        }
    }
}

fn info(path: PathBuf) -> io::Result<()> {
    let format = hfs_image::detect_format(&path)?;
    let img = hfs_image::open(&path)?;
    println!("Image:   {}", path.display());
    println!("Format:  {format:?}");
    println!("Size:    {} bytes ({} sectors)", img.size(), img.size() / hfs_volume::SECTOR);
    for (k, v) in img.metadata() {
        println!("{:<8} {v}", format!("{k}:"));
    }

    let layout = hfs_volume::scan(img.as_ref())?;
    let scheme = match layout.scheme {
        Scheme::None => "none",
        Scheme::Mbr => "MBR",
        Scheme::Gpt => "GPT",
    };
    println!("Scheme:  {scheme}");
    println!("{:<3} {:>12} {:>12}  {:<5} {:<8} Type / Label", "#", "Start LBA", "Sectors", "Boot", "FS");
    for p in &layout.partitions {
        let desc = if p.label.is_empty() { p.kind.clone() } else { format!("{} ({})", p.kind, p.label) };
        println!(
            "{:<3} {:>12} {:>12}  {:<5} {:<8} {}",
            p.index,
            p.start_lba,
            p.sectors,
            if p.bootable { "yes" } else { "" },
            p.fs.to_string(),
            desc
        );
    }
    Ok(())
}

/// Hash the whole logical image and compare with the hashes stored in the container.
fn verify(path: PathBuf) -> io::Result<ExitCode> {
    let img = hfs_image::open(&path)?;
    let meta = img.metadata();
    let stored = |k: &str| meta.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let mut next_report = 0u64;
    let (md5, sha1) = hfs_process::verify::hash_image(img.as_ref(), &mut |done, total| {
        if done >= next_report {
            eprint!("\rhashing... {}%", done * 100 / total);
            next_report = done + total / 100 + 1;
        }
        Ok(())
    })?;
    eprintln!("\rhashing... done  ");
    let mut ok = true;
    let mut report = |name: &str, computed: String, stored: Option<String>| match stored {
        Some(s) if s.eq_ignore_ascii_case(&computed) => println!("{name:<5} {computed}  MATCH"),
        Some(s) => {
            ok = false;
            println!("{name:<5} {computed}  MISMATCH (stored {s})");
        }
        None => println!("{name:<5} {computed}  (no stored hash)"),
    };
    report("MD5", md5, stored("Stored MD5"));
    report("SHA1", sha1, stored("Stored SHA1"));
    Ok(if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

fn open_evidence(opts: &Opts) -> io::Result<Evidence> {
    Evidence::open(std::path::Path::new(&opts.pos[0]))
}

/// The requested partition, or the first one with a readable file system.
fn select<'a>(ev: &'a Evidence, opts: &Opts) -> io::Result<&'a Partition> {
    match opts.part {
        Some(n) => ev.partition(n),
        None => ev.default_partition(),
    }
    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no matching partition (try `hfs info`)"))
}

/// Open the image and select a partition as a volume of its own.
fn open_volume(opts: &Opts) -> io::Result<(Arc<dyn ImageSource>, FsKind, usize)> {
    let ev = open_evidence(opts)?;
    let p = select(&ev, opts)?;
    Ok((ev.volume_image(p), p.fs, p.index))
}

fn mount(opts: &Opts) -> io::Result<Box<dyn FileSystem>> {
    let ev = open_evidence(opts)?;
    let p = select(&ev, opts)?;
    ev.mount(p)
}

/// Resolve `path` or `#id` to a file-system record id.
fn resolve(fs: &dyn FileSystem, target: &str) -> io::Result<u64> {
    if let Some(n) = target.strip_prefix('#') {
        return n.parse::<u64>().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("bad record number '{n}'")));
    }
    fs.lookup(target)?
        .map(|e| e.record)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{target}: no such path")))
}

/// A time on `zone`'s wall clock. A floating time (FAT) is first read as a wall-clock time of the zone.
fn ts(zone: &Zone, t: Option<i64>, floating: bool) -> String {
    t.map(|t| zone.format(if floating { zone.wall_to_unix(t) } else { t })).unwrap_or_else(|| "-".repeat(19))
}

/// A true-UTC time (change journal) on `zone`'s wall clock.
fn ts_utc(zone: &Zone, t: Option<i64>) -> String {
    ts(zone, t, false)
}

fn print_entry(e: &Entry, show_path: bool, zone: &Zone) {
    let flags = format!("{}{}-", if e.is_dir { 'd' } else { '-' }, if e.deleted { 'D' } else { '-' });
    let name = if show_path { &e.path } else { &e.name };
    let slash = if e.is_dir { "/" } else { "" };
    let modified = ts(zone, e.modified, e.floating.modified);
    println!("{flags} {:>12} {modified} {:>7}  {name}{slash}", e.size, e.record);
    for s in &e.streams {
        let dd = if e.deleted { 'D' } else { '-' };
        println!("-{dd}s {:>12} {modified} {:>7}  {name}:{}", s.size, e.record, s.name);
    }
}

fn ls(opts: &Opts) -> io::Result<()> {
    let fs = mount(opts)?;
    let zone = opts.zone()?;
    println!("{:<3} {:>12} {:<19} {:>7}  name", "flg", "size", format!("modified ({})", zone.name()), "record");
    if opts.all {
        for e in &fs.entries()? {
            print_entry(e, true, &zone);
        }
        return Ok(());
    }
    // One directory only: file systems that can read a single directory (ext) do not list the whole volume.
    let (dir, dir_path) = match opts.pos.get(1).map(String::as_str) {
        None | Some("/") | Some("\\") | Some("") => (fs.root_id(), String::new()),
        Some(p) => {
            let e = fs.lookup(p)?.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{p}: no such path")))?;
            if !e.is_dir {
                print_entry(&e, true, &zone);
                return Ok(());
            }
            (e.record, e.path)
        }
    };
    let all = fs.list_dir(dir, &dir_path)?;
    let mut kids: Vec<&Entry> = all.iter().filter(|e| opts.deleted || !e.deleted).collect();
    kids.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    for e in kids {
        print_entry(e, false, &zone);
    }
    Ok(())
}

/// `hfs unalloc`: the volume's unallocated space (free clusters, including the clusters of deleted files).
fn unalloc(opts: &Opts) -> io::Result<()> {
    let ev = open_evidence(opts)?;
    let p = select(&ev, opts)?;
    let fs = ev.mount(p)?;
    let free = fs.unallocated()?;
    let total: u64 = free.iter().map(|e| e.len).sum();
    let mut out = io::stdout().lock();
    if opts.csv {
        writeln!(out, "volume_offset,image_offset,length")?;
        for e in &free {
            writeln!(out, "{},{},{}", e.start, p.offset() + e.start, e.len)?;
        }
    } else {
        writeln!(out, "{:>14} {:>16} {:>14}", "volume offset", "image offset", "length")?;
        for e in free.iter().take(opts.limit.unwrap_or(20)) {
            writeln!(out, "{:>14} {:>16} {:>14}", e.start, p.offset() + e.start, e.len)?;
        }
        if free.len() > opts.limit.unwrap_or(20) {
            writeln!(out, "... {} more extents (--limit N to show more, --csv for all)", free.len() - opts.limit.unwrap_or(20))?;
        }
    }
    out.flush()?;
    let vol = p.size();
    eprintln!(
        "{} extents, {} bytes ({:.1} MiB, {:.1}% of the {:.1} MiB volume) of unallocated space; allocation unit {} bytes; largest extent {} bytes",
        free.len(),
        total,
        total as f64 / 1048576.0,
        total as f64 * 100.0 / vol.max(1) as f64,
        vol as f64 / 1048576.0,
        fs.cluster_size(),
        free.iter().map(|e| e.len).max().unwrap_or(0)
    );
    Ok(())
}

/// `hfs sig learn|list|remove`: the user's own carving signatures.
fn sig(opts: &Opts) -> io::Result<()> {
    let bad = |m: String| io::Error::new(io::ErrorKind::InvalidInput, m);
    match (opts.pos[0].as_str(), opts.pos.len()) {
        ("list", 1) => {
            let lib = hfs_carve::load_library().map_err(bad)?;
            if lib.is_empty() {
                println!("no saved signatures yet (learn one with: hfs sig learn <sample file>... --save)");
            }
            for s in &lib {
                println!("{}", hfs_carve::describe(s));
            }
            println!("library file: {}", hfs_carve::library_path().display());
            Ok(())
        }
        ("remove", 2) => {
            if hfs_carve::remove_signature(&opts.pos[1]).map_err(bad)? {
                println!("removed '{}'", opts.pos[1]);
                Ok(())
            } else {
                Err(bad(format!("no saved signature called '{}'", opts.pos[1])))
            }
        }
        ("learn", 2..) => {
            let mut samples = Vec::new();
            for p in &opts.pos[1..] {
                let data = std::fs::read(p).map_err(|e| io::Error::new(e.kind(), format!("{p}: {e}")))?;
                samples.push(hfs_carve::Sample { name: p.clone(), data });
            }
            let ext = opts.ext.clone().or_else(|| std::path::Path::new(&opts.pos[1]).extension().map(|e| e.to_string_lossy().to_lowercase())).ok_or_else(|| bad("give the extension with --ext (the sample has none)".into()))?;
            let name = opts.name.clone().unwrap_or_default();
            let p = hfs_carve::learn(&samples, &name, &ext).map_err(bad)?;
            let s = &p.signature;
            println!("Proposed signature: {} (.{})", s.name, s.ext);
            println!("  header   {}{}", s.header, if s.header_offset > 0 { format!("  (starting at byte {})", s.header_offset) } else { String::new() });
            println!("  strength {}", hfs_carve::strength_text(hfs_carve::fixed_bytes(&s.pattern().unwrap_or_default())));
            println!("  length   {}", hfs_carve::describe(s).split("; ").nth(1).unwrap_or(""));
            println!("  at most  {} bytes", s.max_len);
            for n in &p.notes {
                println!("  note: {n}");
            }
            println!("\nTested on your {} sample file(s) (each placed in empty space and carved with only this signature):", samples.len());
            let tests = hfs_carve::self_test(s, &samples);
            for t in &tests {
                let result = match t.carved {
                    Some(l) if t.exact => format!("carved exactly ({l} bytes)"),
                    Some(l) => format!("carved {l} bytes of {} (length estimated, not exact)", t.size),
                    None => "NOT found".to_string(),
                };
                println!("  {:<40} {result}", t.name);
            }
            if opts.save {
                hfs_carve::save_signature(s.clone()).map_err(bad)?;
                println!("\nsaved to {}; use it with: hfs carve <image> --custom \"{}\"", hfs_carve::library_path().display(), s.name);
            } else {
                println!("\nnot saved; repeat the command with --save to keep it (--name and --ext set its name and extension)");
            }
            Ok(())
        }
        _ => Err(bad("usage: hfs sig learn <sample>... [--name N] [--ext E] [--save] | hfs sig list | hfs sig remove <name>".into())),
    }
}

/// `hfs carve --list-types`: what can be chosen with `--types`.
fn list_carve_types() -> io::Result<()> {
    let mut group = "";
    for t in hfs_carve::catalog() {
        if t.group != group {
            println!("{}:", t.group);
            group = t.group;
        }
        println!("  {:<7} {}", t.key, t.label);
    }
    println!("\nUse --types with a comma-separated list of the names on the left, e.g. --types jpg,png,pdf");
    Ok(())
}

/// `hfs carve`: find files in unallocated space (or, with `--raw`, anywhere in the partition) from their content.
fn carve(opts: &Opts) -> io::Result<()> {
    let ev = open_evidence(opts)?;
    let p = select(&ev, opts)?;
    let vol = ev.volume_image(p);
    let (extents, align) = if opts.raw {
        (vec![hfs_fs::Extent { start: 0, len: p.size() }], 512)
    } else {
        let fs = ev.mount(p)?;
        (fs.unallocated()?, fs.cluster_size())
    };
    let custom = match &opts.custom {
        Some(names) => hfs_carve::pick_signatures(names).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
        None => Vec::new(),
    };
    // --no-builtin: only the user's own signatures (an empty list of built-in kinds).
    let types = if opts.no_builtin { Some(Vec::new()) } else { opts.types.clone() };
    if opts.no_builtin && custom.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "--no-builtin needs --custom NAME (see `hfs sig list`)"));
    }
    let copts = hfs_carve::Options { align: opts.align.unwrap_or(align), types, custom };
    if let Some(dir) = &opts.out {
        std::fs::create_dir_all(dir)?;
    }
    let space: u64 = extents.iter().map(|e| e.len).sum();
    eprintln!("carving {} extent(s), {:.1} MiB, headers tried every {} bytes", extents.len(), space as f64 / 1048576.0, copts.align);
    let mut out = io::stdout().lock();
    if opts.csv {
        writeln!(out, "volume_offset,image_offset,length,ext,kind,md5,sha1,sha256,entropy")?;
    } else {
        writeln!(out, "{:>12} {:>10} {:<5} {:<24} {:<32} sha256", "offset", "length", "ext", "kind", "md5")?;
    }
    let started = std::time::Instant::now();
    let mut by_ext: std::collections::BTreeMap<String, usize> = Default::default();
    let stats = hfs_carve::carve(
        vol.as_ref(),
        &extents,
        &copts,
        &mut |done, total| {
            eprint!("\r{:.0}%", done as f64 * 100.0 / total.max(1) as f64);
            Ok(())
        },
        &mut |hit| {
            let mut scanner = hfs_analyze::Scanner::new();
            let mut file = match &opts.out {
                Some(dir) => Some(std::fs::File::create(dir.join(format!("{:010}.{}", hit.offset, hit.ext)))?),
                None => None,
            };
            struct Tee<'a, W: Write>(&'a mut hfs_analyze::Scanner, Option<&'a mut W>);
            impl<W: Write> Write for Tee<'_, W> {
                fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                    self.0.write_all(b)?;
                    if let Some(f) = self.1.as_mut() {
                        f.write_all(b)?;
                    }
                    Ok(b.len())
                }
                fn flush(&mut self) -> io::Result<()> {
                    Ok(())
                }
            }
            hfs_carve::copy_hit(vol.as_ref(), &hit, &mut Tee(&mut scanner, file.as_mut()))?;
            let s = scanner.finish("");
            *by_ext.entry(hit.ext.clone()).or_default() += 1;
            if opts.csv {
                writeln!(out, "{},{},{},{},{},{},{},{},{:.2}", hit.offset, p.offset() + hit.offset, hit.len, hit.ext, csv_field(&hit.kind), s.md5, s.sha1, s.sha256, s.entropy)?;
            } else {
                writeln!(out, "{:>12} {:>10} {:<5} {:<24} {} {}", hit.offset, hit.len, hit.ext, hit.kind, s.md5, s.sha256)?;
            }
            Ok(())
        },
    )?;
    out.flush()?;
    eprintln!(
        "\r{} file(s) carved from {:.1} MiB in {:.1}s ({} header match(es) rejected because the structure did not hold)",
        stats.hits,
        space as f64 / 1048576.0,
        started.elapsed().as_secs_f64(),
        stats.rejected
    );
    for (ext, n) in &by_ext {
        eprintln!("  {ext:<7} {n}");
    }
    Ok(())
}

fn cat(opts: &Opts) -> io::Result<()> {
    let fs = mount(opts)?;
    // `path:stream` (or `#id:stream`) selects an NTFS alternate data stream; ':' cannot occur in NTFS names.
    let (target, stream) = if fs.kind() == "NTFS" { opts.pos[1].rsplit_once(':').unwrap_or((opts.pos[1].as_str(), "")) } else { (opts.pos[1].as_str(), "") };
    let record = resolve(fs.as_ref(), target)?;
    let mut out = io::stdout().lock();
    fs.copy_stream_to(record, stream, &mut out)?;
    out.flush()
}

fn stat(opts: &Opts) -> io::Result<()> {
    let (vol, kind, _) = open_volume(opts)?;
    if kind != FsKind::Ntfs {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "stat is only implemented for NTFS"));
    }
    let fs = Ntfs::open(vol)?;
    let record = resolve(&fs, &opts.pos[1])?;
    let r = fs.stat(record)?;
    println!("Record {}  seq {}  {}  {}  base record {}", r.record, r.sequence,
        if r.in_use { "in use" } else { "DELETED" }, if r.is_dir { "directory" } else { "file" }, r.base_record);
    if let Some(t) = r.reparse_tag {
        println!("Reparse tag: 0x{t:08X}{}", if t == hfs_fs::ntfs::REPARSE_TAG_WOF { "  (WOF: Windows compressed file)" } else { "" });
    }
    if let Some((provider, alg)) = r.wof {
        let alg = hfs_fs::wof::Algorithm::from_id(alg).map_or(format!("unknown ({alg})"), |a| a.name().to_string());
        let provider = if provider == 2 { "file".to_string() } else { format!("{provider} (not file-backed)") };
        println!("WOF: provider {provider}, algorithm {alg}");
    }
    println!("{:<6} {:<22} {:<28} {:<4} {:>12} {:>6} runs", "type", "name", "attribute", "res", "size", "flags");
    for a in &r.attrs {
        let runs = if a.resident {
            String::new()
        } else {
            format!("{} ({} sparse), initialized {}, first LCN {}", a.runs, a.sparse_runs, a.initialized,
                a.first_lcn.map_or("-".into(), |l| l.to_string()))
        };
        println!("0x{:<4X} {:<22} {:<28} {:<4} {:>12} 0x{:04X} {}", a.type_code, a.name, a.type_name,
            if a.resident { "yes" } else { "no" }, a.size, a.flags, runs);
    }
    Ok(())
}

fn parse_num(s: &str) -> io::Result<u64> {
    let r = match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16),
        None => s.parse(),
    };
    r.map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("bad number '{s}'")))
}

fn hex_dump(opts: &Opts) -> io::Result<()> {
    let offset = parse_num(&opts.pos[1])?;
    let len = opts.pos.get(2).map(|s| parse_num(s)).transpose()?.unwrap_or(256).min(1 << 20);
    let src: Arc<dyn ImageSource> = if opts.part.is_some() {
        open_volume(opts)?.0
    } else {
        Arc::from(hfs_image::open(&PathBuf::from(&opts.pos[0]))?)
    };
    let mut buf = vec![0u8; len as usize];
    let mut got = 0;
    while got < buf.len() {
        let n = src.read_at(offset + got as u64, &mut buf[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    for (i, row) in buf[..got].chunks(16).enumerate() {
        let hex: String = (0..16).map(|k| row.get(k).map_or("   ".to_string(), |b| format!("{b:02x} "))).collect();
        let txt: String = row.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
        println!("{:012x}  {hex} {txt}", offset + (i * 16) as u64);
    }
    Ok(())
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn scan(opts: &Opts) -> io::Result<()> {
    let zone = opts.zone()?;
    let fs = mount(opts)?;
    let entries = fs.entries()?;
    let planned = pscan::plan(&entries, opts.deleted, opts.pos.get(1).map(String::as_str), !opts.no_streams);
    let items: Vec<ScanItem> = planned.iter().map(|p| p.item.clone()).collect();
    let known = if opts.known.is_empty() {
        None
    } else {
        let mut k = KnownHashes::new();
        for f in &opts.known {
            let n = k.load(std::path::Path::new(f))?;
            eprintln!("loaded {n} hash lines from {f} ({} distinct hashes in total)", k.len());
        }
        Some(k)
    };
    if opts.unknown_only && known.is_none() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "--unknown-only needs --known FILE"));
    }
    let max_bytes = opts.max_mb.map(|m| m * 1024 * 1024);
    let threads = opts.threads.unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get())).clamp(1, 64);
    eprintln!("scanning {} files with {threads} thread(s)...", items.len());
    let started = std::time::Instant::now();

    let mut out = io::stdout().lock();
    if opts.csv {
        writeln!(out, "status,type,size,md5,sha1,sha256,entropy,deleted,record,modified,path,error,stream,known")?;
    } else {
        writeln!(out, "{:<8} {:<30} {:>12} {:<32} {:>4}  path", "status", "type", "size", "md5", "ent")?;
    }

    let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
    let mut bytes = 0u64;
    let mut known_count = 0usize;
    let mismatch_label = SigStatus::Mismatch.to_string();

    pscan::scan(fs.as_ref(), &items, threads, max_bytes, &mut |i, it, outcome| {
        let e = &entries[planned[i].entry];
        let path = if it.stream.is_empty() { e.path.clone() } else { format!("{}:{}", e.path, it.stream) };
        let (status, kind, scan, expected, err_text) = match &outcome {
            Outcome::Skipped => ("Skipped".to_string(), "(over --max-size)".to_string(), None, None, String::new()),
            Outcome::Failed(msg) => ("ERROR".to_string(), msg.clone(), None, None, msg.clone()),
            Outcome::Done(s) => {
                bytes += s.size;
                (s.sig.status.to_string(), s.sig.detected.clone(), Some(s), s.sig.expected, String::new())
            }
        };
        *counts.entry(status.clone()).or_default() += 1;
        // Some(true) = in the known set; None = no set loaded or nothing was hashed (error/skipped).
        let is_known = known.as_ref().and_then(|k| scan.map(|s| k.contains(s)));
        known_count += usize::from(is_known == Some(true));
        if (opts.mismatch && status != mismatch_label) || (opts.unknown_only && is_known == Some(true)) {
            return Ok(());
        }
        if opts.csv {
            let (md5, sha1, sha256, ent) =
                scan.map_or(Default::default(), |s| (s.md5.clone(), s.sha1.clone(), s.sha256.clone(), format!("{:.2}", s.entropy)));
            let kind = if status == "ERROR" { String::new() } else { kind };
            writeln!(
                out,
                "{status},{},{},{md5},{sha1},{sha256},{ent},{},{},{},{},{},{},{}",
                csv_field(&kind),
                it.size,
                e.deleted,
                e.record,
                e.modified.map(|_| ts(&zone, e.modified, e.floating.modified)).unwrap_or_default(),
                csv_field(&path),
                csv_field(&err_text),
                csv_field(&it.stream),
                is_known.map_or("", |k| if k { "true" } else { "false" })
            )?;
        } else {
            let md5 = scan.map_or("-".repeat(32), |s| s.md5.clone());
            let ent = scan.map_or("-".to_string(), |s| format!("{:.2}", s.entropy));
            let mut note = expected.map(|x| format!("   [extension implies: {x}]")).unwrap_or_default();
            if is_known == Some(true) {
                note.push_str("   [known]");
            }
            let del = if e.deleted { " (deleted)" } else { "" };
            let kind: String = kind.chars().take(30).collect();
            writeln!(out, "{status:<8} {kind:<30} {:>12} {md5} {ent:>4}  {path}{del}{note}", it.size)?;
        }
        if (i + 1) % 5000 == 0 {
            eprint!("\r{}/{} files", i + 1, items.len());
        }
        Ok(())
    })?;
    out.flush()?;
    eprintln!("\rdone: {} files, {:.1} MB hashed in {:.1}s", items.len(), bytes as f64 / 1e6, started.elapsed().as_secs_f64());
    for (k, v) in &counts {
        eprintln!("  {k:<8} {v}");
    }
    if known.is_some() {
        eprintln!("  known    {known_count} (matched the hash set)");
    }
    Ok(())
}

fn usn(opts: &Opts) -> io::Result<()> {
    let zone = opts.zone()?;
    let (vol, kind, _) = open_volume(opts)?;
    if kind != FsKind::Ntfs {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "the change journal exists only on NTFS"));
    }
    let fs = Ntfs::open(vol)?;
    let started = std::time::Instant::now();
    let scan = fs.read_usn_journal()?;
    let entries = fs.entries()?;
    let mut resolver = PathResolver::new(&entries);
    let (mut resolved, mut unresolved) = (0usize, 0usize);

    let mut out = io::stdout().lock();
    if opts.csv {
        writeln!(out, "time,usn,offset,reasons,source_info,attributes,file_record,file_seq,parent_record,parent_seq,name,parent_path,filetime")?;
    } else {
        writeln!(out, "{:<19} {:>12}  {:<46} path", format!("time ({})", zone.name()), "usn", "reasons")?;
    }
    let mut shown = 0usize;
    for r in &scan.records {
        resolver.observe(r);
        let (parent_path, complete) = resolver.parent_path(r);
        if complete {
            resolved += 1;
        } else {
            unresolved += 1;
        }
        let full = if parent_path.is_empty() { r.name.clone() } else { format!("{parent_path}/{}", r.name) };
        let reasons = r.reason_names().join("|");
        if opts.name_filter.as_ref().is_some_and(|n| !full.to_lowercase().contains(n.as_str())) {
            continue;
        }
        if opts.reason_filter.as_ref().is_some_and(|f| !r.reason_names().iter().any(|n| n.contains(f.as_str()))) {
            continue;
        }
        if opts.limit.is_some_and(|l| shown >= l) {
            break;
        }
        shown += 1;
        if opts.csv {
            writeln!(
                out,
                "{},{},{},{},{},{},{},{},{},{},{},{},{}",
                ts_utc(&zone, r.unix_time()),
                r.usn,
                r.offset,
                reasons,
                r.source_info,
                r.attributes,
                r.file_record(),
                r.file_seq(),
                r.parent_record(),
                r.parent_seq(),
                csv_field(&r.name),
                csv_field(&parent_path),
                r.filetime
            )?;
        } else {
            writeln!(out, "{} {:>12}  {:<46} {full}", ts_utc(&zone, r.unix_time()), r.usn, reasons)?;
        }
    }
    out.flush()?;
    eprintln!(
        "{} journal records ({} shown) from {} extent(s): {:.1} MB read of a {:.1} MB stream, in {:.1}s",
        scan.records.len(),
        shown,
        scan.extents,
        scan.allocated_bytes as f64 / 1e6,
        scan.stream_size as f64 / 1e6,
        started.elapsed().as_secs_f64()
    );
    eprintln!(
        "parent folder fully resolved for {resolved} records; {unresolved} have an ancestor that neither the journal nor the MFT can still name (shown as <#record>)"
    );
    if let (Some(a), Some(b)) = (scan.records.first(), scan.records.last()) {
        eprintln!("USN {} .. {}, {} .. {} ({})", a.usn, b.usn, ts_utc(&zone, a.unix_time()), ts_utc(&zone, b.unix_time()), zone.name());
    }
    Ok(())
}
