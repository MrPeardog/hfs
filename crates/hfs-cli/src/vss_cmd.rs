//! `hfs vss list|ls|dump IMAGE [--part N] [--snapshot K]`: look at the Volume Shadow Copies stored in a Windows volume.

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use hfs_fs::ntfs::Ntfs;
use hfs_fs::time::Zone;
use hfs_fs::FileSystem;
use hfs_image::ImageSource;
use hfs_process::Evidence;
use hfs_volume::vss::VssSet;
use hfs_volume::FsKind;

const USAGE: &str = "usage:
  hfs vss list IMAGE [--part N]                      the shadow copies in each NTFS volume
  hfs vss ls IMAGE --part N --snapshot K [PATH]      list a folder of snapshot K (0 = oldest); no PATH counts all entries
  hfs vss dump IMAGE --part N --snapshot K --out F   write the whole snapshot volume to a raw file (for comparisons)
  hfs vss explain IMAGE --part N --snapshot K        how the blocks of a snapshot are resolved (counts)";

fn opt<'a>(a: &'a [String], name: &str) -> Option<&'a str> {
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1)).map(String::as_str)
}

pub fn run(rest: &[String]) -> io::Result<ExitCode> {
    let (Some(sub), Some(image)) = (rest.first(), rest.get(1)) else {
        eprintln!("{USAGE}");
        return Ok(ExitCode::from(2));
    };
    let ev = Evidence::open(Path::new(image))?;
    let want_part: Option<usize> = opt(rest, "--part").and_then(|p| p.parse().ok());
    let parts: Vec<_> = ev.layout.partitions.iter().filter(|p| p.fs == FsKind::Ntfs && p.snapshot.is_none() && want_part.is_none_or(|w| w == p.index)).collect();
    match sub.as_str() {
        "list" => {
            for p in parts {
                let vol = ev.volume_image(p);
                match VssSet::open(vol)? {
                    None => println!("partition {}: no shadow copy header", p.index),
                    Some(set) => {
                        println!("partition {}: volume {}  storage volume {}  {} snapshot(s)", p.index, set.volume_id, set.storage_volume_id, set.len());
                        let zone = Zone::utc();
                        for i in set.infos() {
                            println!(
                                "  #{}  created {}  copy {}  volume {} MiB  blocks stored {}  [{}]  machine '{}' / '{}'",
                                i.index,
                                zone.format(i.created),
                                i.copy_id,
                                i.volume_size >> 20,
                                i.blocks_stored,
                                i.attribute_text(),
                                i.operating_machine,
                                i.service_machine
                            );
                        }
                        for s in &set.skipped {
                            println!("  skipped: {s}");
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        "ls" | "dump" | "explain" => {
            let part = want_part.ok_or_else(|| io::Error::other("--part N is needed"))?;
            let k: usize = opt(rest, "--snapshot").and_then(|s| s.parse().ok()).ok_or_else(|| io::Error::other("--snapshot K is needed"))?;
            let p = parts.first().ok_or_else(|| io::Error::other(format!("partition {part} is not an NTFS volume")))?;
            let vol = ev.volume_image(p);
            let set = Arc::new(VssSet::open(vol)?.ok_or_else(|| io::Error::other("no shadow copies in this volume"))?);
            let snap = set.snapshot(k).ok_or_else(|| io::Error::other(format!("no snapshot {k}")))?;
            match sub.as_str() {
                "dump" => {
                    let out = opt(rest, "--out").ok_or_else(|| io::Error::other("--out FILE is needed"))?;
                    let mut f = std::io::BufWriter::new(std::fs::OpenOptions::new().write(true).create_new(true).open(out)?);
                    let mut buf = vec![0u8; 1 << 20];
                    let mut off = 0u64;
                    while off < snap.size() {
                        let n = (buf.len() as u64).min(snap.size() - off) as usize;
                        snap.read_exact_at(off, &mut buf[..n])?;
                        f.write_all(&buf[..n])?;
                        off += n as u64;
                    }
                    f.flush()?;
                    println!("wrote {off} bytes");
                }
                "explain" => {
                    let mut counts = std::collections::BTreeMap::new();
                    // --blocks FILE: only these block numbers (one per line)
                    let only: Option<Vec<u64>> = opt(rest, "--blocks").map(|f| std::fs::read_to_string(f).unwrap_or_default().lines().filter_map(|l| l.trim().parse().ok()).collect());
                    let all: Vec<u64> = only.unwrap_or_else(|| (0..snap.size().div_ceil(0x4000)).collect());
                    for b in all {
                        let free = match set.free_at_snapshot(k, b) {
                            Some(true) => "free",
                            Some(false) => "in use",
                            None => "?",
                        };
                        *counts.entry(format!("{:<34} bitmap says {free}", set.explain(k, b))).or_insert(0u64) += 1;
                    }
                    for (k, n) in counts {
                        println!("{n:10}  {k}");
                    }
                }
                _ => {
                    let ntfs = Ntfs::open(Arc::new(snap))?;
                    let entries = ntfs.entries()?;
                    match rest.iter().skip(2).find(|a| !a.starts_with("--") && Some(a.as_str()) != opt(rest, "--part") && Some(a.as_str()) != opt(rest, "--snapshot")) {
                        None => {
                            let live = entries.iter().filter(|e| !e.deleted).count();
                            println!("{} entries ({} not deleted)", entries.len(), live);
                        }
                        Some(path) => {
                            let dir = if path == "/" { Some(ntfs.root_id()) } else { hfs_fs::find_path(&entries, path).map(|e| e.record) };
                            let dir = dir.ok_or_else(|| io::Error::other("path not found"))?;
                            for e in hfs_fs::children_of(&entries, dir) {
                                println!("{}{}\t{}\t{}", if e.is_dir { "<DIR> " } else { "      " }, e.name, e.size, if e.deleted { "deleted" } else { "" });
                            }
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        _ => {
            eprintln!("{USAGE}");
            Ok(ExitCode::from(2))
        }
    }
}
