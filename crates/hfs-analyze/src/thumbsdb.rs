//! `Thumbs.db`: the thumbnail database Windows XP, Vista and later (for folders on network shares) keep inside a
//! folder. It is an OLE2 compound file (`cfb`). The `Catalog` stream lists the pictures (an id, the modified time of
//! the original and its file name, UTF-16); each picture is another stream named by the id's digits in reverse order
//! (id 12 is the stream `21`) holding a 12-byte header and a JPEG. Windows 7 and later write streams named like
//! `256_<hash>` with a different header; those are listed under their stream name, and the picture is found by its
//! signature near the start of the stream.
//!
//! Forensically the point is that the thumbnails stay after the original is deleted. A stream the Catalog does not
//! list is a picture whose entry was removed; it is reported as such, not dropped.

use crate::cfb::Cfb;
use crate::thumbcache::{sha256_hex, ImageKind};

#[derive(Debug, Clone)]
pub struct Item {
    /// The stream's name (`1`, `21`, `256_0123abcd`).
    pub stream: String,
    /// The original file's name, from the Catalog.
    pub name: Option<String>,
    /// The original file's modified time (Windows FILETIME), from the Catalog.
    pub modified: Option<u64>,
    /// Does the Catalog list this stream?
    pub in_catalog: bool,
    pub kind: Option<ImageKind>,
    pub width: u32,
    pub height: u32,
    /// The picture's bytes (empty when no picture was found in the stream).
    pub picture: Vec<u8>,
    /// Size of the whole stream.
    pub stream_len: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Db {
    pub items: Vec<Item>,
    pub notes: Vec<String>,
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    b.get(i..i + 2).map(|x| u16::from_le_bytes([x[0], x[1]]))
}
fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    b.get(i..i + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}
fn u64_at(b: &[u8], i: usize) -> Option<u64> {
    b.get(i..i + 8).map(|x| u64::from_le_bytes(x.try_into().unwrap()))
}

/// Windows FILETIME as `YYYY-MM-DD HH:MM:SS` UTC.
pub fn filetime_text(ft: u64) -> String {
    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Is `name` a Thumbs.db?
pub fn is_thumbs_db_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("thumbs.db")
}

/// Find the picture inside a stream: its kind and where it starts.
fn find_picture(s: &[u8]) -> Option<(ImageKind, usize)> {
    let limit = s.len().min(160);
    for o in 0..limit {
        let rest = &s[o..];
        if rest.starts_with(&[0xFF, 0xD8, 0xFF]) {
            return Some((ImageKind::Jpeg, o));
        }
        if rest.starts_with(&[0x89, b'P', b'N', b'G']) {
            return Some((ImageKind::Png, o));
        }
        if rest.starts_with(b"GIF8") {
            return Some((ImageKind::Gif, o));
        }
        // A bitmap only where a header or the start of a stream would put it.
        if (o == 0 || o == 12) && rest.starts_with(b"BM") && rest.len() > 26 {
            return Some((ImageKind::Bmp, o));
        }
    }
    None
}

/// Width and height from the picture's own header (0, 0 when it cannot be read).
fn dimensions(kind: ImageKind, d: &[u8]) -> (u32, u32) {
    match kind {
        ImageKind::Png => (u32_at(d, 16).map_or(0, u32::from_be), u32_at(d, 20).map_or(0, u32::from_be)).into_pair(),
        ImageKind::Bmp => (u32_at(d, 18).unwrap_or(0), (u32_at(d, 22).unwrap_or(0) as i32).unsigned_abs()),
        ImageKind::Gif => (u16_at(d, 6).map_or(0, u32::from), u16_at(d, 8).map_or(0, u32::from)),
        ImageKind::Jpeg => {
            let mut p = 2;
            while p + 9 < d.len() {
                if d[p] != 0xFF {
                    p += 1;
                    continue;
                }
                let m = d[p + 1];
                if m == 0xFF {
                    p += 1;
                    continue;
                }
                if (0xC0..=0xCF).contains(&m) && !matches!(m, 0xC4 | 0xC8 | 0xCC) {
                    let h = u16::from_be_bytes([d[p + 5], d[p + 6]]) as u32;
                    let w = u16::from_be_bytes([d[p + 7], d[p + 8]]) as u32;
                    return (w, h);
                }
                if m == 0xD8 || (0xD0..=0xD7).contains(&m) || m == 0x01 {
                    p += 2;
                    continue;
                }
                let len = u16::from_be_bytes([d[p + 2], d[p + 3]]) as usize;
                p += 2 + len.max(2);
            }
            (0, 0)
        }
        ImageKind::Unknown => (0, 0),
    }
}

trait IntoPair {
    fn into_pair(self) -> (u32, u32);
}
impl IntoPair for (u32, u32) {
    fn into_pair(self) -> (u32, u32) {
        self
    }
}

/// The Catalog: (stream id, modified FILETIME, file name) per entry.
fn catalog(c: &[u8]) -> Vec<(u32, u64, String)> {
    let mut out = Vec::new();
    let Some(mut p) = u16_at(c, 0).map(usize::from) else { return out };
    if !(8..=64).contains(&p) {
        return out;
    }
    let count = u32_at(c, 4).unwrap_or(0) as usize;
    while out.len() < count.max(1) * 2 && p + 16 <= c.len() {
        let size = u32_at(c, p).unwrap_or(0) as usize;
        if size < 20 || p + size > c.len() {
            break;
        }
        let id = u32_at(c, p + 4).unwrap_or(0);
        let ft = u64_at(c, p + 8).unwrap_or(0);
        let units: Vec<u16> = c[p + 16..p + size].chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).take_while(|&u| u != 0).collect();
        out.push((id, ft, String::from_utf16_lossy(&units)));
        p += size;
    }
    out
}

/// The stream name for a Catalog id: its decimal digits in reverse order.
fn stream_name(id: u32) -> String {
    id.to_string().chars().rev().collect()
}

pub fn parse(data: &[u8]) -> Result<Db, String> {
    let cfb = Cfb::parse(data).ok_or("not an OLE2 compound file (a Thumbs.db is one)")?;
    let streams = cfb.streams();
    let mut db = Db::default();
    let cat = streams.iter().find(|(n, _)| n.eq_ignore_ascii_case("Catalog")).map(|&(_, i)| catalog(&cfb.read(i))).unwrap_or_default();
    if cat.is_empty() {
        db.notes.push("no Catalog stream (or it is empty): pictures are listed by stream name only".into());
    }
    let mut seen = std::collections::HashSet::new();
    for (path, idx) in &streams {
        if path.eq_ignore_ascii_case("Catalog") {
            continue;
        }
        let entry = cat.iter().find(|(id, _, _)| stream_name(*id) == *path);
        let bytes = cfb.read(*idx);
        let (kind, picture) = match find_picture(&bytes) {
            Some((k, o)) => (Some(k), bytes[o..].to_vec()),
            None => (None, Vec::new()),
        };
        let (width, height) = kind.map_or((0, 0), |k| dimensions(k, &picture));
        seen.insert(path.clone());
        db.items.push(Item { stream: path.clone(), name: entry.map(|e| e.2.clone()), modified: entry.map(|e| e.1), in_catalog: entry.is_some(), kind, width, height, picture, stream_len: bytes.len() });
    }
    let orphans = db.items.iter().filter(|i| !i.in_catalog).count();
    if !cat.is_empty() && orphans > 0 {
        db.notes.push(format!("{orphans} picture stream(s) are not listed in the Catalog: the file they came from was removed from the folder, or the Catalog was altered"));
    }
    let gone = cat.iter().filter(|(id, _, _)| !seen.contains(&stream_name(*id))).count();
    if gone > 0 {
        db.notes.push(format!("{gone} Catalog entr(ies) have no picture stream"));
    }
    Ok(db)
}

/// Write every picture into `dir` (never overwriting) with a `thumbs-db-manifest.csv`. Returns the count and the
/// manifest's path.
pub fn export(db: &Db, dir: &std::path::Path) -> std::io::Result<(usize, std::path::PathBuf)> {
    fn unused(dir: &std::path::Path, stem: &str, ext: &str) -> std::path::PathBuf {
        let first = dir.join(format!("{stem}.{ext}"));
        if !first.exists() {
            return first;
        }
        (1..).map(|n| dir.join(format!("{stem}~{n}.{ext}"))).find(|p| !p.exists()).unwrap()
    }
    std::fs::create_dir_all(dir)?;
    let mut manifest = String::from("stream,original_name,modified_utc,in_catalog,width,height,kind,bytes,sha256,saved_as\n");
    let mut written = 0;
    for i in &db.items {
        let Some(kind) = i.kind else { continue };
        let safe = |s: &str| -> String { s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' }).collect() };
        let stem = match &i.name {
            Some(n) => format!("{}_{}", safe(&i.stream), safe(n)),
            None => safe(&i.stream),
        };
        let path = unused(dir, stem.trim_end_matches('.'), kind.ext());
        std::fs::write(&path, &i.picture)?;
        written += 1;
        let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
        manifest.push_str(&format!("{},{},{},{},{},{},{},{},{},{}\n", q(&i.stream), q(i.name.as_deref().unwrap_or("")), i.modified.map(filetime_text).unwrap_or_default(), i.in_catalog, i.width, i.height, kind.name(), i.picture.len(), sha256_hex(&i.picture), q(&path.file_name().unwrap().to_string_lossy())));
    }
    let m = unused(dir, "thumbs-db-manifest", "csv");
    std::fs::write(&m, manifest)?;
    Ok((written, m))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jpeg(w: u16, h: u16) -> Vec<u8> {
        let mut j = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x4A, 0x46];
        j.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08]);
        j.extend_from_slice(&h.to_be_bytes());
        j.extend_from_slice(&w.to_be_bytes());
        j.extend_from_slice(&[0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9]);
        j
    }

    fn stream(pic: &[u8]) -> Vec<u8> {
        let mut s = vec![0x0C, 0, 0, 0, 0x01, 0, 0, 0];
        s.extend_from_slice(&(pic.len() as u32).to_le_bytes());
        s.extend_from_slice(pic);
        s
    }

    fn cat_entry(id: u32, ft: u64, name: &str) -> Vec<u8> {
        let mut n: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        n.extend_from_slice(&[0, 0, 0, 0]);
        let mut e = ((16 + n.len()) as u32).to_le_bytes().to_vec();
        e.extend_from_slice(&id.to_le_bytes());
        e.extend_from_slice(&ft.to_le_bytes());
        e.extend_from_slice(&n);
        e
    }

    #[test]
    fn pictures_names_and_removed_entries() {
        let ft = (1_700_000_000u64 + 11_644_473_600) * 10_000_000;
        let mut cat = vec![0x10, 0, 0x07, 0, 2, 0, 0, 0, 96, 0, 0, 0, 96, 0, 0, 0];
        cat.extend(cat_entry(1, ft, "holiday.jpg"));
        cat.extend(cat_entry(12, ft, "cat.jpg"));
        let (a, b, orphan) = (jpeg(80, 60), jpeg(96, 72), jpeg(10, 20));
        let (sa, sb, so) = (stream(&a), stream(&b), stream(&orphan));
        let file = crate::cfb::tests::build(&[("Catalog", &cat), ("1", &sa), ("21", &sb), ("7", &so)]);
        let db = parse(&file).unwrap();
        assert_eq!(db.items.len(), 3);
        let one = db.items.iter().find(|i| i.stream == "1").unwrap();
        assert_eq!((one.name.as_deref(), one.width, one.height, one.in_catalog), (Some("holiday.jpg"), 80, 60, true));
        assert_eq!(one.picture, a);
        assert_eq!(db.items.iter().find(|i| i.stream == "21").unwrap().name.as_deref(), Some("cat.jpg"));
        let o = db.items.iter().find(|i| i.stream == "7").unwrap();
        assert!(!o.in_catalog && o.name.is_none());
        assert!(db.notes.iter().any(|n| n.contains("not listed in the Catalog")));
        assert_eq!(filetime_text(ft), "2023-11-14 22:13:20");
        let dir = std::env::temp_dir().join(format!("hfs-thumbsdb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (n, m) = export(&db, &dir).unwrap();
        assert_eq!(n, 3);
        assert!(std::fs::read_to_string(m).unwrap().contains("holiday.jpg"));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(parse(b"not an ole file at all").is_err());
        for n in 0..file.len().min(2000) {
            let _ = parse(&file[..n]);
        }
    }
}
