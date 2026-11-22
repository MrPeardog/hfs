//! Windows thumbnail caches: `Users\<name>\AppData\Local\Microsoft\Windows\Explorer\thumbcache_<size>.db`
//! (Windows Vista and later). Explorer keeps a small picture of every file whose folder it showed as thumbnails,
//! one cache file per size (16, 32, 48, 96, 256, 768, 1280, 1920, 2560 pixels, and `sr`, `wide`, `exif`,
//! `wide_alternate`, `custom_stream`), so the pictures stay after the original is deleted.
//!
//! A cache file is a 24-byte header (`CMMM`, format version, cache type, offset of the first entry, offset where
//! the used part ends) followed by entries laid end to end:
//!
//! ```text
//! 0  "CMMM"   4  entry size (includes a few zero bytes of slack)   8  entry hash u64
//! 16 identifier size  20 padding size  24 data size  28 width  32 height  36 unknown
//! 40 data checksum u64  48 header checksum u64   56 identifier (UTF-16)  then padding, then the image
//! ```
//!
//! The identifier is the hash as hex (leading zeros dropped), or for shell folders a key such as
//! `::{645FF040-...}`. The hash is Windows' `System.ThumbnailCacheId`: it follows the file's identity and
//! modified time, not its path, and no way to compute it from a file was found (the algorithm is not public), so a
//! thumbnail cannot be tied to a file name from the cache alone. The two CRC64 checksums are not verified.
//!
//! Version 0x20 (Windows 10 1809 and later) was checked entry by entry against real caches. Other versions are
//! read with the same layout when it fits (the entry chain must end exactly where the header says) and say so.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    Bmp,
    Jpeg,
    Png,
    Gif,
    Unknown,
}

impl ImageKind {
    pub fn name(self) -> &'static str {
        match self {
            ImageKind::Bmp => "BMP",
            ImageKind::Jpeg => "JPEG",
            ImageKind::Png => "PNG",
            ImageKind::Gif => "GIF",
            ImageKind::Unknown => "unknown format",
        }
    }

    pub fn ext(self) -> &'static str {
        match self {
            ImageKind::Bmp => "bmp",
            ImageKind::Jpeg => "jpg",
            ImageKind::Png => "png",
            ImageKind::Gif => "gif",
            ImageKind::Unknown => "bin",
        }
    }

    fn of(data: &[u8]) -> ImageKind {
        if data.starts_with(b"BM") {
            ImageKind::Bmp
        } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
            ImageKind::Jpeg
        } else if data.starts_with(&[0x89, b'P', b'N', b'G']) {
            ImageKind::Png
        } else if data.starts_with(b"GIF8") {
            ImageKind::Gif
        } else {
            ImageKind::Unknown
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Offset of the entry in the file.
    pub offset: usize,
    pub hash: u64,
    /// The identifier string: the hash as hex, or a shell folder key.
    pub identifier: String,
    pub width: u32,
    pub height: u32,
    pub data_offset: usize,
    pub data_len: usize,
    /// `None` when the entry has no image (a placeholder Explorer keeps for files with no thumbnail).
    pub kind: Option<ImageKind>,
}

impl Entry {
    pub fn data<'a>(&self, file: &'a [u8]) -> &'a [u8] {
        &file[self.data_offset..self.data_offset + self.data_len]
    }
}

#[derive(Debug, Clone, Default)]
pub struct Cache {
    pub version: u32,
    pub cache_type: u32,
    pub entries: Vec<Entry>,
    pub notes: Vec<String>,
}

/// Names of the cache files by the header's cache type.
const TYPES: [&str; 14] = ["16", "32", "48", "96", "256", "768", "1280", "1920", "2560", "sr", "wide", "exif", "wide_alternate", "custom_stream"];

impl Cache {
    /// The size label of this cache (`96`, `256`, `wide`, ...), from the header's cache type.
    pub fn label(&self) -> &'static str {
        TYPES.get(self.cache_type as usize).copied().unwrap_or("?")
    }
}

/// The size label in a cache file name: `thumbcache_256.db` -> `256`.
pub fn label_from_name(name: &str) -> Option<String> {
    let n = name.to_lowercase();
    n.strip_prefix("thumbcache_")?.strip_suffix(".db").filter(|l| *l != "idx").map(str::to_string)
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    b.get(i..i + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()))
}

/// Read a thumbnail cache file.
pub fn parse(data: &[u8]) -> Result<Cache, String> {
    if data.len() < 24 || &data[..4] != b"CMMM" {
        return Err("not a thumbnail cache (no CMMM header)".into());
    }
    let mut c = Cache { version: u32_at(data, 4).unwrap(), cache_type: u32_at(data, 8).unwrap(), ..Default::default() };
    let first = u32_at(data, 16).unwrap() as usize;
    let used = (u32_at(data, 20).unwrap() as usize).min(data.len());
    if c.version != 0x20 {
        c.notes.push(format!("format version {:#x} is not the verified one (0x20); entries are read with the same layout", c.version));
    }
    if first < 24 || first > used {
        return Err(format!("first entry offset {first} is outside the file"));
    }
    let mut p = first;
    while p + 56 <= used {
        if &data[p..p + 4] != b"CMMM" {
            c.notes.push(format!("no entry signature at offset {p}: the {} entries before it were read", c.entries.len()));
            break;
        }
        let g = |i: usize| u32_at(data, p + i).unwrap() as usize;
        let (size, idsz, padsz, datasz) = (g(4), g(16), g(20), g(24));
        let body = 56usize.saturating_add(idsz).saturating_add(padsz).saturating_add(datasz);
        if size < body || p.saturating_add(size) > data.len() {
            if c.entries.is_empty() {
                return Err(format!("the first entry does not fit the layout (size {size}, needs {body})"));
            }
            c.notes.push(format!("entry at offset {p} does not fit the layout (size {size}, needs {body}): stopped after {} entries", c.entries.len()));
            break;
        }
        let hash = u64::from_le_bytes(data[p + 8..p + 16].try_into().unwrap());
        let ident: Vec<u16> = data[p + 56..p + 56 + idsz].chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
        let data_offset = p + 56 + idsz + padsz;
        let image = &data[data_offset..data_offset + datasz];
        c.entries.push(Entry {
            offset: p,
            hash,
            identifier: String::from_utf16_lossy(&ident),
            width: g(28) as u32,
            height: g(32) as u32,
            data_offset,
            data_len: datasz,
            kind: (datasz > 0).then(|| ImageKind::of(image)),
        });
        p += size;
    }
    if p != used && c.notes.is_empty() {
        c.notes.push(format!("the entries end at offset {p}, the header says the used part ends at {used}"));
    }
    Ok(c)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One entry as Windows 10 writes it: 56-byte header, UTF-16 identifier, padding, data, zero slack.
    pub fn entry(hash: u64, ident: &str, w: u32, h: u32, data: &[u8], slack: usize) -> Vec<u8> {
        let id: Vec<u8> = ident.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let pad = if data.is_empty() { 0 } else { 2 };
        let size = 56 + id.len() + pad + data.len() + slack;
        let mut e = b"CMMM".to_vec();
        e.extend((size as u32).to_le_bytes());
        e.extend(hash.to_le_bytes());
        for v in [id.len(), pad, data.len(), w as usize, h as usize, 0] {
            e.extend((v as u32).to_le_bytes());
        }
        e.extend([0u8; 16]);
        e.extend(id);
        e.extend(vec![0u8; pad]);
        e.extend(data);
        e.extend(vec![0u8; slack]);
        e
    }

    pub fn file(version: u32, cache_type: u32, entries: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = entries.concat();
        let used = 24 + body.len();
        let mut f = b"CMMM".to_vec();
        f.extend(version.to_le_bytes());
        f.extend(cache_type.to_le_bytes());
        f.extend(0u32.to_le_bytes());
        f.extend(24u32.to_le_bytes());
        f.extend((used as u32).to_le_bytes());
        f.extend(body);
        // The free-space block Windows leaves after the last entry.
        f.extend(b"CMMM");
        f.extend(vec![0u8; 1000]);
        f
    }

    #[test]
    fn entries_placeholders_slack_and_shell_keys() {
        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0, 1, 2, 3, 0xFF, 0xD9];
        let bmp = {
            let mut b = b"BM".to_vec();
            b.extend(30u32.to_le_bytes());
            b.extend(vec![0u8; 24]);
            b
        };
        let f = file(0x20, 3, &[entry(0xe892fa7f558be8fe, "e892fa7f558be8fe", 96, 96, &bmp, 0), entry(0x05d94815a0d019a6, "5d94815a0d019a6", 0, 0, &[], 6), entry(0x1, "::{645FF040-5081-101B-9F08-00AA002F954E}", 256, 256, &jpeg, 4)]);
        let c = parse(&f).unwrap();
        assert!(c.notes.is_empty(), "{:?}", c.notes);
        assert_eq!((c.version, c.label(), c.entries.len()), (0x20, "96", 3));
        let a = &c.entries[0];
        assert_eq!((a.hash, a.identifier.as_str(), a.width, a.height, a.kind), (0xe892fa7f558be8fe, "e892fa7f558be8fe", 96, 96, Some(ImageKind::Bmp)));
        assert_eq!(a.data(&f), &bmp[..]);
        // A placeholder has no image; its identifier keeps the dropped leading zero.
        assert_eq!((c.entries[1].kind, c.entries[1].identifier.as_str()), (None, "5d94815a0d019a6"));
        assert_eq!((c.entries[2].kind, c.entries[2].identifier.starts_with("::{")), (Some(ImageKind::Jpeg), true));
        assert_eq!(c.entries[2].data(&f), &jpeg[..]);
    }

    #[test]
    fn other_versions_and_damage() {
        let f = file(0x1E, 0, &[entry(1, "1", 32, 32, b"BMxx", 0)]);
        let c = parse(&f).unwrap();
        assert_eq!(c.entries.len(), 1);
        assert!(c.notes[0].contains("0x1e"));
        assert!(parse(b"nope").is_err());
        assert!(parse(&[0u8; 100]).is_err());
        // Damage in the middle keeps the entries before it and says so.
        let mut f = file(0x20, 1, &[entry(1, "1", 32, 32, b"BMxx", 0), entry(2, "2", 32, 32, b"BMyy", 0)]);
        let second = 24 + entry(1, "1", 32, 32, b"BMxx", 0).len();
        f[second] = b'X';
        let c = parse(&f).unwrap();
        assert_eq!(c.entries.len(), 1);
        assert!(c.notes[0].contains("no entry signature"));
        // A size field that overruns the file, and truncation at every length: never a panic.
        let mut f = file(0x20, 1, &[entry(1, "1", 32, 32, b"BMxx", 0)]);
        f[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse(&f).is_err());
        let f = file(0x20, 1, &[entry(1, "1", 32, 32, b"BMxx", 0), entry(2, "2", 32, 32, b"BMyy", 0)]);
        for n in 0..f.len().min(300) {
            let _ = parse(&f[..n]);
        }
        // Export writes the pictures and a manifest, and never overwrites.
        let f = file(0x20, 4, &[entry(0xAB, "ab", 32, 32, b"BMxx", 0), entry(2, "::{X-1}", 32, 32, b"\xFF\xD8\xFFyy", 0)]);
        let c = parse(&f).unwrap();
        let dir = std::env::temp_dir().join(format!("hfs-thumb-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (n, m) = export(&f, &c, "256", &dir).unwrap();
        assert_eq!(n, 2);
        assert_eq!(std::fs::read(dir.join("256_ab.bmp")).unwrap(), b"BMxx");
        assert!(std::fs::read_to_string(&m).unwrap().contains("256_X-1.jpg") || std::fs::read_to_string(&m).unwrap().contains("jpg"));
        let (_, m2) = export(&f, &c, "256", &dir).unwrap();
        assert!(dir.join("256_ab~1.bmp").exists() && m2 != m);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(label_from_name("ThumbCache_256.db").as_deref(), Some("256"));
        assert_eq!(label_from_name("thumbcache_idx.db"), None);
    }
}

/// SHA-256 of some bytes as lower-case hex (for manifests of extracted thumbnails).
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Write every picture of a cache into `dir` (never overwriting: `name~1` and so on) with a `<label>-manifest.csv` of
/// identifiers, sizes and SHA-256 values. Returns the number of pictures written and the manifest's path.
pub fn export(file: &[u8], cache: &Cache, label: &str, dir: &std::path::Path) -> std::io::Result<(usize, std::path::PathBuf)> {
    fn unused(dir: &std::path::Path, stem: &str, ext: &str) -> std::path::PathBuf {
        let first = dir.join(format!("{stem}.{ext}"));
        if !first.exists() {
            return first;
        }
        (1..).map(|n| dir.join(format!("{stem}~{n}.{ext}"))).find(|p| !p.exists()).unwrap()
    }
    std::fs::create_dir_all(dir)?;
    let mut manifest = String::from("cache,identifier,width,height,kind,bytes,sha256,saved_as\n");
    let mut written = 0;
    for e in &cache.entries {
        let Some(kind) = e.kind else { continue };
        let id: String = e.identifier.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
        let img = e.data(file);
        let path = unused(dir, &format!("{label}_{id}"), kind.ext());
        std::fs::write(&path, img)?;
        written += 1;
        manifest.push_str(&format!("{label},{},{},{},{},{},{},{}\n", e.identifier.replace(',', ";"), e.width, e.height, kind.name(), e.data_len, sha256_hex(img), path.file_name().unwrap().to_string_lossy()));
    }
    let m = unused(dir, &format!("{label}-manifest"), "csv");
    std::fs::write(&m, manifest)?;
    Ok((written, m))
}
