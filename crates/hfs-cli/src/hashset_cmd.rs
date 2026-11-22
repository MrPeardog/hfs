//! `hfs hashset ...`: the hash set library (import, list, remove, export).

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use hfs_analyze::hashlib::{HashSet, Kind};
use hfs_case::hashsets;

pub const HASHSET_USAGE: &str = "  hfs hashset import <file>... --name NAME [--kind good|bad|notable]
                                                             make a hash set from lists (one hash per line, CSV with md5/sha1/sha256
                                                             columns, NSRL RDS 2.x NSRLFile.txt, NSRL RDS 3.x .db, Project VIC / VICS .json)
  hfs hashset list                                           the library (%APPDATA%\\hfs\\hashsets, or $HFS_HASHSETS)
  hfs hashset remove <name>
  hfs hashset export <name> <file>                           write every hash, one per line
  hfs case hashmatch <case> [--set NAME|FILE]...             match a case's stored hashes against sets (default: the whole library)
  hfs case hashsets <case>                                   the sets matched in a case, with how many files each hit
  hfs case hashset-create <case> ...                         make or extend a set from files of a case (see `hfs case`)";

fn invalid(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, m.into())
}

fn db(e: hfs_case::Error) -> io::Error {
    io::Error::other(e.to_string())
}

pub fn run(args: &[String]) -> io::Result<ExitCode> {
    let Some((sub, rest)) = args.split_first() else {
        eprintln!("usage:\n{HASHSET_USAGE}");
        return Ok(ExitCode::from(2));
    };
    let (mut pos, mut name, mut kind) = (Vec::new(), None, Kind::KnownBad);
    let mut it = rest.iter();
    while let Some(t) = it.next() {
        match t.as_str() {
            "--name" => name = Some(it.next().ok_or_else(|| invalid("--name needs a value"))?.clone()),
            "--kind" => {
                let k = it.next().ok_or_else(|| invalid("--kind needs a value"))?;
                kind = Kind::from_key(k).ok_or_else(|| invalid(format!("--kind must be good, bad or notable, not \"{k}\"")))?;
            }
            f if f.starts_with("--") => return Err(invalid(format!("unknown option {f}"))),
            _ => pos.push(t.clone()),
        }
    }
    match (sub.as_str(), pos.len()) {
        ("import", 1..) => {
            let name = name.ok_or_else(|| invalid("import needs --name NAME"))?;
            let files: Vec<PathBuf> = pos.iter().map(PathBuf::from).collect();
            let r = hashsets::import(&files, &name, kind).map_err(db)?;
            for (f, n) in &r.sources {
                eprintln!("read {n} hashes from {f}");
            }
            let c = r.meta.counts;
            println!("{}: {} ({} MD5, {} SHA-1, {} SHA-256) saved as {}", r.meta.name, r.meta.kind.label(), c[0], c[1], c[2], r.path.display());
        }
        ("list", 0) => {
            let lib = hashsets::library();
            if lib.is_empty() {
                println!("no hash sets in {} (see `hfs hashset import`)", hashsets::library_dir().display());
            }
            for e in lib {
                let c = e.meta.counts;
                println!("{:<30} {:<10} {:>12} hashes ({} MD5, {} SHA-1, {} SHA-256)  {}", e.meta.name, e.meta.kind.label(), e.meta.total(), c[0], c[1], c[2], e.meta.created);
            }
        }
        ("remove", 1) => {
            if !hashsets::remove(&pos[0]).map_err(db)? {
                return Err(invalid(format!("no hash set called \"{}\"", pos[0])));
            }
            println!("removed {}", pos[0]);
        }
        ("export", 2) => {
            let set = HashSet::open(&hashsets::find(&pos[0]).map_err(db)?)?;
            let mut w = io::BufWriter::new(std::fs::File::create(&pos[1])?);
            for h in set.iter_hex() {
                writeln!(w, "{h}")?;
            }
            w.flush()?;
            println!("wrote {} hashes to {}", set.meta.total(), pos[1]);
        }
        _ => {
            eprintln!("usage:\n{HASHSET_USAGE}");
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}
