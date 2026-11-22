//! `hfs thumbcache FILE... [--out DIR]`: read Windows thumbnail cache files on disk (exported from evidence) and
//! optionally write their pictures out.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use hfs_analyze::thumbcache::{label_from_name, parse, sha256_hex};

fn invalid(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, m.into())
}

/// A path that does not exist yet: `name`, else `name~1`, `name~2`, ...
fn unused(dir: &Path, stem: &str, ext: &str) -> PathBuf {
    let first = dir.join(format!("{stem}.{ext}"));
    if !first.exists() {
        return first;
    }
    (1..).map(|n| dir.join(format!("{stem}~{n}.{ext}"))).find(|p| !p.exists()).unwrap()
}

pub fn run(args: &[String]) -> io::Result<ExitCode> {
    let mut files = Vec::new();
    let mut out: Option<PathBuf> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--out" => out = Some(PathBuf::from(it.next().ok_or_else(|| invalid("--out needs a folder"))?)),
            f if !f.starts_with("--") => files.push(f.to_string()),
            other => return Err(invalid(format!("unknown option {other}"))),
        }
    }
    if files.is_empty() {
        return Err(invalid("usage: hfs thumbcache <thumbcache_*.db>... [--out DIR]"));
    }
    let mut manifest = String::from("cache,identifier,width,height,kind,bytes,sha256,saved_as\n");
    let mut written = 0usize;
    for f in &files {
        let data = std::fs::read(f)?;
        let name = f.rsplit(['\\', '/']).next().unwrap_or(f);
        let cache = match parse(&data) {
            Ok(c) => c,
            Err(e) => {
                println!("{f}\n  not read: {e}");
                continue;
            }
        };
        let label = label_from_name(name).unwrap_or_else(|| cache.label().to_string());
        let with_image = cache.entries.iter().filter(|e| e.kind.is_some()).count();
        println!("{f}\n  version {:#x}, cache {label}, {} entries ({} with a picture)", cache.version, cache.entries.len(), with_image);
        for n in &cache.notes {
            println!("  note: {n}");
        }
        for e in &cache.entries {
            let kind = e.kind.map(|k| k.name()).unwrap_or("no picture");
            println!("  {:>8}  {:<40} {:>4}x{:<4} {:<8} {:>8} bytes", e.offset, e.identifier, e.width, e.height, kind, e.data_len);
            let (Some(dir), Some(kind)) = (&out, e.kind) else { continue };
            std::fs::create_dir_all(dir)?;
            // Shell keys are not file names: keep letters, digits and a few separators.
            let id: String = e.identifier.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
            let img = e.data(&data);
            let path = unused(dir, &format!("{label}_{id}"), kind.ext());
            std::fs::write(&path, img)?;
            written += 1;
            manifest.push_str(&format!("{label},{},{},{},{},{},{},{}\n", e.identifier.replace(',', ";"), e.width, e.height, kind.name(), e.data_len, sha256_hex(img), path.file_name().unwrap().to_string_lossy()));
        }
    }
    if let Some(dir) = &out {
        std::fs::create_dir_all(dir)?;
        let m = unused(dir, "thumbcache-manifest", "csv");
        std::fs::File::create(&m)?.write_all(manifest.as_bytes())?;
        println!("wrote {written} picture(s) and {}", m.display());
    }
    Ok(ExitCode::SUCCESS)
}
