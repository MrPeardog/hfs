//! Hash set files (`.hfshs`): a compact, sorted, memory-mapped list of MD5, SHA-1 and SHA-256 values with a
//! name and a kind (known good, known bad, notable). Lookups are binary searches in the mapped file, so a
//! set of hundreds of millions of hashes opens instantly and uses no memory beyond the pages touched.
//!
//! Layout (little endian): magic `HFSHS\x01\0\0`, `u64` meta length, three `u64` counts (MD5, SHA-1, SHA-256),
//! the meta text (`key<TAB>value` lines, UTF-8), zero padding to a multiple of 8, then the three sorted,
//! duplicate-free sections of 16, 20 and 32 byte keys.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

const MAGIC: &[u8; 8] = b"HFSHS\x01\0\0";
const SIZES: [usize; 3] = [16, 20, 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Files to ignore (operating system and application files).
    KnownGood,
    /// Files to alert on (contraband, malware).
    KnownBad,
    /// Files of interest that are neither.
    Notable,
}

impl Kind {
    pub fn key(self) -> &'static str {
        match self {
            Kind::KnownGood => "good",
            Kind::KnownBad => "bad",
            Kind::Notable => "notable",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::KnownGood => "Known good",
            Kind::KnownBad => "Known bad",
            Kind::Notable => "Notable",
        }
    }

    pub fn from_key(k: &str) -> Option<Kind> {
        match k.trim().to_ascii_lowercase().as_str() {
            "good" | "known-good" | "known good" | "ignore" => Some(Kind::KnownGood),
            "bad" | "known-bad" | "known bad" | "alert" => Some(Kind::KnownBad),
            "notable" | "interest" => Some(Kind::Notable),
            _ => None,
        }
    }
}

/// What a set file says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub name: String,
    pub kind: Kind,
    /// Where the hashes came from (file names, a download), free text.
    pub source: String,
    /// `YYYY-MM-DD HH:MM:SS` UTC.
    pub created: String,
    /// Number of MD5, SHA-1 and SHA-256 values.
    pub counts: [u64; 3],
}

impl Meta {
    pub fn total(&self) -> u64 {
        self.counts.iter().sum()
    }
}

fn clean(s: &str) -> String {
    s.chars().map(|c| if c == '\t' || c == '\n' || c == '\r' { ' ' } else { c }).collect()
}

fn hex_decode(s: &str, out: &mut [u8]) -> bool {
    let b = s.as_bytes();
    if b.len() != out.len() * 2 {
        return false;
    }
    for (i, o) in out.iter_mut().enumerate() {
        let (Some(h), Some(l)) = ((b[2 * i] as char).to_digit(16), (b[2 * i + 1] as char).to_digit(16)) else { return false };
        *o = (h * 16 + l) as u8;
    }
    true
}

pub fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Collects hashes, then writes them as a set file.
pub struct Builder {
    pub name: String,
    pub kind: Kind,
    pub source: String,
    keys: [Vec<u8>; 3],
}

impl Builder {
    pub fn new(name: &str, kind: Kind, source: &str) -> Self {
        Builder { name: name.to_string(), kind, source: source.to_string(), keys: [Vec::new(), Vec::new(), Vec::new()] }
    }

    /// Add a hash given as hex (32, 40 or 64 digits, either case); false if it is not one.
    pub fn add_hex(&mut self, hash: &str) -> bool {
        let h = hash.trim().trim_matches('"');
        let Some(slot) = SIZES.iter().position(|&n| h.len() == n * 2) else { return false };
        let mut key = [0u8; 32];
        if !hex_decode(h, &mut key[..SIZES[slot]]) {
            return false;
        }
        self.keys[slot].extend_from_slice(&key[..SIZES[slot]]);
        true
    }

    /// Hashes added so far (before duplicates are removed).
    pub fn pending(&self) -> u64 {
        (0..3).map(|i| (self.keys[i].len() / SIZES[i]) as u64).sum()
    }

    /// Sort, drop duplicates and write the file (to a temporary name first, then renamed over `path`).
    pub fn write(mut self, path: &Path, created: &str) -> io::Result<Meta> {
        let mut counts = [0u64; 3];
        for i in 0..3 {
            let n = SIZES[i];
            let mut order: Vec<&[u8]> = self.keys[i].chunks_exact(n).collect();
            order.sort_unstable();
            order.dedup();
            counts[i] = order.len() as u64;
            let sorted: Vec<u8> = order.concat();
            self.keys[i] = sorted;
        }
        let meta = Meta { name: self.name.clone(), kind: self.kind, source: self.source.clone(), created: created.to_string(), counts };
        let text = format!("name\t{}\nkind\t{}\nsource\t{}\ncreated\t{}\n", clean(&meta.name), meta.kind.key(), clean(&meta.source), meta.created);
        let tmp = path.with_extension("hfshs.tmp");
        {
            let mut w = BufWriter::with_capacity(1 << 20, File::create(&tmp)?);
            w.write_all(MAGIC)?;
            w.write_all(&(text.len() as u64).to_le_bytes())?;
            for c in counts {
                w.write_all(&c.to_le_bytes())?;
            }
            w.write_all(text.as_bytes())?;
            let pad = (8 - text.len() % 8) % 8;
            w.write_all(&[0u8; 8][..pad])?;
            for k in &self.keys {
                w.write_all(k)?;
            }
            w.flush()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(meta)
    }
}

/// An opened set file.
pub struct HashSet {
    pub meta: Meta,
    map: memmap2::Mmap,
    starts: [usize; 3],
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

impl HashSet {
    pub fn open(path: &Path) -> io::Result<HashSet> {
        let file = File::open(path)?;
        // SAFETY: the file is only read; set files are replaced by renaming a new file over them, never edited in place.
        let map = unsafe { memmap2::Mmap::map(&file)? };
        if map.len() < 40 || &map[..8] != MAGIC {
            return Err(bad("not a hash set file"));
        }
        let u64_at = |o: usize| u64::from_le_bytes(map[o..o + 8].try_into().unwrap());
        let meta_len = u64_at(8) as usize;
        let counts = [u64_at(16), u64_at(24), u64_at(32)];
        let text_end = 40usize.checked_add(meta_len).ok_or_else(|| bad("bad header"))?;
        let data = text_end + (8 - meta_len % 8) % 8;
        let total: u64 = (0..3).map(|i| counts[i] * SIZES[i] as u64).sum();
        if data as u64 + total != map.len() as u64 {
            return Err(bad("hash set file is truncated or damaged"));
        }
        let text = std::str::from_utf8(&map[40..text_end]).map_err(|_| bad("bad header text"))?;
        let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k).and_then(|r| r.strip_prefix('\t'))).unwrap_or("").to_string();
        let kind = Kind::from_key(&get("kind")).ok_or_else(|| bad("unknown kind"))?;
        let meta = Meta { name: get("name"), kind, source: get("source"), created: get("created"), counts };
        let mut starts = [0usize; 3];
        let mut at = data;
        for i in 0..3 {
            starts[i] = at;
            at += counts[i] as usize * SIZES[i];
        }
        Ok(HashSet { meta, map, starts })
    }

    fn section(&self, i: usize) -> &[u8] {
        &self.map[self.starts[i]..self.starts[i] + self.meta.counts[i] as usize * SIZES[i]]
    }

    fn find(&self, slot: usize, key: &[u8]) -> bool {
        let n = SIZES[slot];
        let s = self.section(slot);
        let (mut lo, mut hi) = (0usize, s.len() / n);
        while lo < hi {
            let mid = (lo + hi) / 2;
            match s[mid * n..(mid + 1) * n].cmp(key) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        false
    }

    /// True if the hex hash (32, 40 or 64 digits) is in the set.
    pub fn contains_hex(&self, hash: &str) -> bool {
        let Some(slot) = SIZES.iter().position(|&n| hash.len() == n * 2) else { return false };
        let mut key = [0u8; 32];
        hex_decode(hash, &mut key[..SIZES[slot]]) && self.find(slot, &key[..SIZES[slot]])
    }

    /// True if any of the three hashes is in the set (a missing hash never matches).
    pub fn matches(&self, md5: Option<&str>, sha1: Option<&str>, sha256: Option<&str>) -> bool {
        [md5, sha1, sha256].into_iter().flatten().any(|h| self.contains_hex(h))
    }

    /// Every stored hash as hex, in file order (for export).
    pub fn iter_hex(&self) -> impl Iterator<Item = String> + '_ {
        (0..3).flat_map(move |i| self.section(i).chunks_exact(SIZES[i]).map(hex_encode))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("hfs-hashlib-{}-{name}", std::process::id()))
    }

    const MD5: &str = "900150983cd24fb0d6963f7d28e17f72";
    const SHA1: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";
    const SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn round_trip_with_duplicates_case_and_bad_input() {
        let mut b = Builder::new("test set", Kind::KnownBad, "unit test\tsource");
        assert!(b.add_hex(MD5));
        assert!(b.add_hex(&MD5.to_uppercase())); // duplicate in another case
        assert!(b.add_hex(SHA1));
        assert!(b.add_hex(&format!("\"{SHA256}\"")));
        assert!(!b.add_hex("abc"));
        assert!(!b.add_hex(&"g".repeat(32)));
        for i in 0..1000u32 {
            assert!(b.add_hex(&format!("{:032x}", i * 7919)));
        }
        let p = tmp("a.hfshs");
        let meta = b.write(&p, "2026-10-22 00:00:00").unwrap();
        assert_eq!(meta.counts, [1001, 1, 1]);
        let s = HashSet::open(&p).unwrap();
        assert_eq!(s.meta, Meta { source: "unit test source".into(), ..meta });
        assert_eq!(s.meta.kind, Kind::KnownBad);
        assert!(s.contains_hex(MD5) && s.contains_hex(SHA1) && s.contains_hex(SHA256));
        assert!(s.contains_hex(&format!("{:032x}", 500 * 7919)));
        assert!(!s.contains_hex(&format!("{:032x}", 500 * 7919 + 1)));
        assert!(!s.contains_hex("zz"));
        assert!(s.matches(None, Some(SHA1), None));
        assert!(!s.matches(Some("00000000000000000000000000000001"), None, None));
        assert_eq!(s.iter_hex().count(), 1003);
        drop(s);
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn empty_set_and_damaged_files() {
        let p = tmp("empty.hfshs");
        Builder::new("e", Kind::Notable, "").write(&p, "x").unwrap();
        let s = HashSet::open(&p).unwrap();
        assert!(!s.contains_hex(MD5) && s.meta.total() == 0);
        drop(s);
        let mut bytes = std::fs::read(&p).unwrap();
        bytes.push(0);
        std::fs::write(&p, &bytes).unwrap();
        assert!(HashSet::open(&p).is_err());
        std::fs::write(&p, b"nonsense").unwrap();
        assert!(HashSet::open(&p).is_err());
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn kinds_parse() {
        for k in [Kind::KnownGood, Kind::KnownBad, Kind::Notable] {
            assert_eq!(Kind::from_key(k.key()), Some(k));
        }
        assert_eq!(Kind::from_key("Known Bad"), Some(Kind::KnownBad));
        assert_eq!(Kind::from_key("x"), None);
    }
}
