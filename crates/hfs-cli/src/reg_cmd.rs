//! `hfs reg ...`: read a registry hive file on disk (exported from evidence), with its transaction logs.

use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use hfs_analyze::registry::{filetime_to_unix, walk, Hive};

pub const REG_USAGE: &str = "  hfs reg views --root DIR [--category C] [--csv]            quick views (system, programs, autoruns, USB, networks, BAM, UserAssist, accounts,
                                                             Amcache, ShimCache, ShellBags, MRU lists, mounted devices) of the hives found under DIR (an exported Windows volume: Windows/System32/config,
                                                             Users/*/NTUSER.DAT, ...), logs applied
  hfs reg info <hive> [--log FILE]...                        hive details (name, last write, sequence numbers, notes)
  hfs reg ls <hive> [KEY] [--log FILE]...                    subkeys (with last-write times) and values of a key
  hfs reg get <hive> KEY [VALUE] [--log FILE]...             one value (or every value of the key)
  hfs reg dump <hive> [KEY] [--log FILE]...                  every key and value below KEY as tab-separated lines
                                                             (path, last write, value name, type, data; --raw gives the data as full hex); `<hive>.LOG1`/`.LOG2` beside the
                                                             file are applied automatically unless --no-logs";

fn invalid(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, m.into())
}

fn stamp(ft: u64) -> String {
    match filetime_to_unix(ft) {
        Some(s) => {
            let (d, t) = (s.div_euclid(86_400), s.rem_euclid(86_400));
            let z = d + 719_468;
            let era = z.div_euclid(146_097);
            let doe = z.rem_euclid(146_097);
            let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            let mp = (5 * doy + 2) / 153;
            let day = doy - (153 * mp + 2) / 5 + 1;
            let m = if mp < 10 { mp + 3 } else { mp - 9 };
            let y = yoe + era * 400 + i64::from(m <= 2);
            format!("{y:04}-{m:02}-{day:02} {:02}:{:02}:{:02}", t / 3600, t % 3600 / 60, t % 60)
        }
        None => String::new(),
    }
}

/// Open a hive and apply the logs named with --log, or `<hive>.LOG1/.LOG2` beside it.
pub fn load(path: &str, logs: &[String], no_logs: bool) -> io::Result<Hive> {
    let data = std::fs::read(path)?;
    let mut hive = Hive::parse(data).map_err(invalid)?;
    if !no_logs {
        let mut files: Vec<PathBuf> = logs.iter().map(PathBuf::from).collect();
        if files.is_empty() {
            for ext in ["LOG1", "LOG2"] {
                for e in [ext.to_string(), ext.to_lowercase()] {
                    let p = PathBuf::from(format!("{path}.{e}"));
                    if p.is_file() {
                        files.push(p);
                        break;
                    }
                }
            }
        }
        let blobs: Vec<Vec<u8>> = files.iter().filter_map(|p| std::fs::read(p).ok()).collect();
        if !blobs.is_empty() {
            let refs: Vec<&[u8]> = blobs.iter().map(|b| b.as_slice()).collect();
            hive.apply_logs(&refs);
        }
    }
    Ok(hive)
}

/// Find a file under `root` by a case-insensitive relative path.
fn find_ci(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut cur = root.to_path_buf();
    for part in rel.split('/') {
        let next = std::fs::read_dir(&cur).ok()?.filter_map(|e| e.ok()).find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(part))?;
        cur = next.path();
    }
    cur.is_file().then_some(cur)
}

fn views(root: &str, category: Option<&str>, csv: bool) -> io::Result<ExitCode> {
    use hfs_analyze::regviews::{run_all, unix_text, Hives, UserHives};
    let root = Path::new(root);
    let load_at = |rel: &str| -> Option<Hive> { find_ci(root, rel).and_then(|p| load(&p.to_string_lossy(), &[], false).ok()) };
    let system = load_at("Windows/System32/config/SYSTEM");
    let software = load_at("Windows/System32/config/SOFTWARE");
    let sam = load_at("Windows/System32/config/SAM");
    let amcache = load_at("Windows/AppCompat/Programs/Amcache.hve");
    let mut users: Vec<(String, Option<Hive>, Option<Hive>)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(root.join("Users")).or_else(|_| find_ci(root, "x").map(|_| unreachable!()).ok_or(io::Error::other("no Users folder"))) {
        for e in rd.filter_map(|e| e.ok()).filter(|e| e.path().is_dir()) {
            let name = e.file_name().to_string_lossy().to_string();
            let nt = find_ci(&e.path(), "NTUSER.DAT").and_then(|p| load(&p.to_string_lossy(), &[], false).ok());
            let uc = find_ci(&e.path(), "AppData/Local/Microsoft/Windows/UsrClass.dat").and_then(|p| load(&p.to_string_lossy(), &[], false).ok());
            if nt.is_some() || uc.is_some() {
                users.push((name, nt, uc));
            }
        }
    }
    let hives = Hives {
        system: system.as_ref(),
        software: software.as_ref(),
        sam: sam.as_ref(),
        amcache: amcache.as_ref(),
        users: users.iter().map(|(n, a, b)| UserHives { name: n.clone(), ntuser: a.as_ref(), usrclass: b.as_ref() }).collect(),
    };
    let mut rows = run_all(&hives);
    if let Some(c) = category {
        rows.retain(|r| r.category.eq_ignore_ascii_case(c));
    }
    rows.sort_by(|a, b| (a.category.as_str(), std::cmp::Reverse(a.time)).cmp(&(b.category.as_str(), std::cmp::Reverse(b.time))));
    let q = |t: &str| format!("\"{}\"", t.replace('"', "\"\""));
    if csv {
        println!("Category,Name,Detail,Time (UTC),Time is,User,Source");
    }
    for r in &rows {
        let t = r.time.map(|t| if r.floating { hfs_analyze::regviews::local_text(t) } else { unix_text(t) }).unwrap_or_default();
        if csv {
            println!("{},{},{},{},{},{},{}", q(&r.category), q(&r.name), q(&r.detail), q(&t), q(&r.time_note), q(&r.user), q(&r.source));
        } else {
            println!("[{}] {}{}\n    {}{}\n    {} {}", r.category, r.name, if r.user.is_empty() { String::new() } else { format!("  (user {})", r.user) }, if t.is_empty() { String::new() } else { format!("{t} ({}) ", r.time_note) }, "", r.detail, "");
        }
    }
    eprintln!("{} row(s)", rows.len());
    Ok(ExitCode::SUCCESS)
}

pub fn run(args: &[String]) -> io::Result<ExitCode> {
    if args.first().map(String::as_str) == Some("views") {
        let (mut root, mut category, mut csv) = (None, None, false);
        let mut it = args[1..].iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--root" => root = it.next().cloned(),
                "--category" => category = it.next().cloned(),
                "--csv" => csv = true,
                f => return Err(invalid(format!("unknown option {f}"))),
            }
        }
        let Some(root) = root else {
            eprintln!("usage:\n{REG_USAGE}");
            return Ok(ExitCode::from(2));
        };
        return views(&root, category.as_deref(), csv);
    }
    let mut pos: Vec<String> = Vec::new();
    let mut logs: Vec<String> = Vec::new();
    let mut no_logs = false;
    let mut raw = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--log" => logs.push(it.next().ok_or_else(|| invalid("--log needs a file"))?.clone()),
            "--no-logs" => no_logs = true,
            "--raw" => raw = true,
            f if f.starts_with("--") => return Err(invalid(format!("unknown option {f}"))),
            _ => pos.push(a.clone()),
        }
    }
    let (Some(sub), Some(file)) = (pos.first().cloned(), pos.get(1).cloned()) else {
        eprintln!("usage:\n{REG_USAGE}");
        return Ok(ExitCode::from(2));
    };
    let hive = load(&file, &logs, no_logs)?;
    let key_arg = pos.get(2).map(String::as_str).unwrap_or("");
    let key = |p: &str| hive.open(p).ok_or_else(|| invalid(format!("key not found: {p}")));
    match sub.as_str() {
        "info" => {
            println!("File:          {}", Path::new(&file).display());
            println!("Internal name: {}", hive.file_name);
            println!("Version:       {}.{}", hive.major, hive.minor);
            println!("Last written:  {} UTC", stamp(hive.last_written));
            println!("Sequence:      {} / {}", hive.seq1, hive.seq2);
            println!("Root key:      {}", hive.root().name());
            for n in &hive.notes {
                println!("Note:          {n}");
            }
        }
        "ls" => {
            let k = key(key_arg)?;
            println!("{}  (last written {} UTC)", if key_arg.is_empty() { "\\" } else { key_arg }, stamp(k.last_written()));
            for s in k.subkeys() {
                println!("  [key]  {:<48} {} UTC", s.name(), stamp(s.last_written()));
            }
            for v in k.values() {
                println!("  {:<20} {:<14} {}", if v.name.is_empty() { "(Default)" } else { &v.name }, v.kind.name(), v.display());
            }
        }
        "get" => {
            let k = key(key_arg)?;
            match pos.get(3) {
                Some(name) => {
                    let v = k.value(name).ok_or_else(|| invalid(format!("value not found: {name}")))?;
                    println!("{}", v.display());
                }
                None => {
                    for v in k.values() {
                        println!("{}\t{}\t{}", if v.name.is_empty() { "(Default)" } else { &v.name }, v.kind.name(), v.display());
                    }
                }
            }
        }
        "dump" => {
            let start = key(key_arg)?;
            let base = key_arg.trim_matches(['\\', '/']).to_string();
            let mut out = String::new();
            let clean = |s: &str| s.replace(['\t', '\r', '\n'], " ");
            walk(start, &base, &mut |path, k| {
                let t = stamp(k.last_written());
                let vals = k.values();
                if vals.is_empty() {
                    out.push_str(&format!("{}\t{t}\t\t\t\n", clean(path)));
                }
                for v in vals {
                    let shown = if raw { v.data.iter().map(|b| format!("{b:02x}")).collect::<String>() } else { clean(&v.display()) };
                    out.push_str(&format!("{}\t{t}\t{}\t{}\t{}\n", clean(path), clean(&v.name), v.kind.name(), shown));
                }
            });
            print!("{out}");
        }
        _ => {
            eprintln!("usage:\n{REG_USAGE}");
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}
