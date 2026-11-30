//! EnCase EWF-E01 reader (EWF v1: `.E01`, `.E02`, ... segments).
//!
//! Layout used here: a 13-byte file header, then a chain of sections, each with a
//! 76-byte descriptor (type, next-section offset, size, Adler-32). The `volume`
//! section gives the geometry, each `table` section lists chunk offsets for the
//! preceding `sectors` section, and chunks are zlib-compressed or stored raw
//! followed by an Adler-32.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use flate2::read::ZlibDecoder;

use crate::ImageSource;

const SIGNATURE: [u8; 8] = [b'E', b'V', b'F', 0x09, 0x0d, 0x0a, 0xff, 0x00];
const FILE_HEADER_LEN: u64 = 13;
const DESCRIPTOR_LEN: usize = 76;
const MAX_HEADER_BYTES: u64 = 1 << 20;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// Adler-32 checksum (RFC 1950).
pub fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for block in data.chunks(5552) {
        for &x in block {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

struct Section {
    kind: String,
    start: u64,
    next: u64,
    size: u64,
}

fn read_section(f: &mut File, pos: u64) -> io::Result<Section> {
    let mut d = [0u8; DESCRIPTOR_LEN];
    f.seek(SeekFrom::Start(pos))?;
    f.read_exact(&mut d)?;
    if adler32(&d[..72]) != u32le(&d, 72) {
        return Err(bad(format!("section descriptor checksum mismatch at offset {pos}")));
    }
    let end = d[..16].iter().position(|&c| c == 0).unwrap_or(16);
    Ok(Section {
        kind: String::from_utf8_lossy(&d[..end]).into_owned(),
        start: pos,
        next: u64le(&d, 16),
        size: u64le(&d, 24),
    })
}

fn read_body(f: &mut File, s: &Section, max: u64) -> io::Result<Vec<u8>> {
    let len = s.size.saturating_sub(DESCRIPTOR_LEN as u64);
    if len > max {
        return Err(bad(format!("section '{}' is unreasonably large", s.kind)));
    }
    let mut v = vec![0u8; len as usize];
    f.seek(SeekFrom::Start(s.start + DESCRIPTOR_LEN as u64))?;
    f.read_exact(&mut v)?;
    Ok(v)
}

#[derive(Clone, Copy)]
struct Chunk {
    segment: usize,
    offset: u64,
    len: u32,
    compressed: bool,
}

struct Inner {
    files: Vec<File>,
    cache: Option<(usize, Vec<u8>)>,
}

pub struct E01Image {
    inner: Mutex<Inner>,
    chunks: Vec<Chunk>,
    chunk_size: u64,
    size: u64,
    meta: Vec<(String, String)>,
}

/// Next segment file name: `.E01`..`.E99`, then `.EAA`..`.EZZ`, then `.FAA`...
pub fn next_segment_path(p: &Path) -> Option<PathBuf> {
    let ext = p.extension()?.to_str()?;
    let mut c: Vec<u8> = ext.bytes().collect();
    if c.len() != 3 || !c[0].is_ascii_alphabetic() {
        return None;
    }
    let upper = c[0].is_ascii_uppercase();
    let (a, z) = if upper { (b'A', b'Z') } else { (b'a', b'z') };
    if c[1].is_ascii_digit() && c[2].is_ascii_digit() {
        let n = (c[1] - b'0') * 10 + (c[2] - b'0');
        if n < 99 {
            c[1] = b'0' + (n + 1) / 10;
            c[2] = b'0' + (n + 1) % 10;
        } else {
            c[1] = a;
            c[2] = a;
        }
    } else if c[1].is_ascii_alphabetic() && c[2].is_ascii_alphabetic() {
        if c[2] < z {
            c[2] += 1;
        } else {
            c[2] = a;
            if c[1] < z {
                c[1] += 1;
            } else {
                c[1] = a;
                if c[0] >= z {
                    return None;
                }
                c[0] += 1;
            }
        }
    } else {
        return None;
    }
    Some(p.with_extension(String::from_utf8(c).ok()?))
}

fn parse_header_text(raw: &[u8], meta: &mut Vec<(String, String)>) -> io::Result<()> {
    let mut z = Vec::new();
    ZlibDecoder::new(raw).take(MAX_HEADER_BYTES).read_to_end(&mut z)?;
    let text = if z.starts_with(&[0xFF, 0xFE]) {
        let u: Vec<u16> = z[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(&z).into_owned()
    };
    let lines: Vec<&str> = text.lines().collect();
    // Line 0 is the number of categories. Each category is its name, optionally a line of counts, a line of field
    // names and a line of values: "main" (the case details), "srce" (the source device), "sub" (sub-sources).
    let mut i = 1;
    while i < lines.len() {
        let cat = lines[i].trim();
        i += 1;
        if cat.is_empty() {
            continue;
        }
        if cat != "main" && i < lines.len() && lines[i].split('\t').all(|t| t.trim().parse::<i64>().is_ok()) {
            i += 1;
        }
        if i + 1 >= lines.len() {
            break;
        }
        let (keys, vals) = (lines[i], lines[i + 1]);
        i += 2;
        let prefix = match cat {
            "srce" => "Source: ",
            "sub" => "Sub-source: ",
            _ => "",
        };
        for (k, v) in keys.split('\t').zip(vals.split('\t')) {
            let v = v.trim();
            if v.is_empty() || v == "-1" {
                continue;
            }
            let (name, value) = match (cat, k) {
                ("main", "a") => ("Description".to_string(), v.to_string()),
                ("main", "c") => ("Case number".to_string(), v.to_string()),
                ("main", "n") => ("Evidence number".to_string(), v.to_string()),
                ("main", "e") => ("Examiner".to_string(), v.to_string()),
                ("main", "t") => ("Notes".to_string(), v.to_string()),
                ("main", "av") => ("Acquisition software".to_string(), v.to_string()),
                ("main", "ov") => ("Acquisition OS".to_string(), v.to_string()),
                ("main", "m") => ("Acquired".to_string(), acq_date(v)),
                ("main", "u") => ("System date".to_string(), acq_date(v)),
                ("main", "p") if v != "0" => ("Password hash".to_string(), v.to_string()),
                ("main", "p") => continue,
                ("main", "r") => ("Compression (header)".to_string(), v.to_string()),
                (_, "n") => (format!("{prefix}Name"), v.to_string()),
                (_, "id") => (format!("{prefix}Identifier"), v.to_string()),
                (_, "ev") => (format!("{prefix}Model"), v.to_string()),
                (_, "tb") => (format!("{prefix}Total bytes"), v.to_string()),
                (_, "lo") => (format!("{prefix}Logical offset"), v.to_string()),
                (_, "po") => (format!("{prefix}Physical offset"), v.to_string()),
                (_, "ah") => (format!("{prefix}MD5"), v.to_string()),
                (_, "sh") => (format!("{prefix}SHA1"), v.to_string()),
                (_, "gu") => (format!("{prefix}GUID"), v.to_string()),
                (_, "pgu") => (format!("{prefix}Parent GUID"), v.to_string()),
                (_, "aq") => (format!("{prefix}Acquired"), acq_date(v)),
                (_, "nu") => (format!("{prefix}Number"), v.to_string()),
                (_, "co") => (format!("{prefix}Content"), v.to_string()),
                (_, "p") => continue,
                _ => (format!("{prefix}Header field \"{k}\""), v.to_string()),
            };
            meta.push((name, value));
        }
    }
    Ok(())
}

/// An acquisition date as stored: "2026 10 17 1 2 3" (the acquiring computer's clock) or Unix seconds (UTC).
fn acq_date(v: &str) -> String {
    let p: Vec<&str> = v.split_whitespace().collect();
    if p.len() == 6 && p.iter().all(|x| x.bytes().all(|c| c.is_ascii_digit())) {
        return format!("{}-{:0>2}-{:0>2} {:0>2}:{:0>2}:{:0>2} (clock of the acquiring computer)", p[0], p[1], p[2], p[3], p[4], p[5]);
    }
    if let [one] = p.as_slice() {
        if let Ok(t) = one.parse::<i64>() {
            if t > 100_000_000 {
                let (days, rem) = (t.div_euclid(86_400), t.rem_euclid(86_400));
                // Days since 1970-01-01 to a calendar date (civil_from_days).
                let z = days + 719_468;
                let era = z.div_euclid(146_097);
                let doe = z.rem_euclid(146_097);
                let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
                let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
                let mp = (5 * doy + 2) / 153;
                let d = doy - (153 * mp + 2) / 5 + 1;
                let m = if mp < 10 { mp + 3 } else { mp - 9 };
                let y = yoe + era * 400 + i64::from(m <= 2);
                return format!("{y}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", rem / 3600, rem % 3600 / 60, rem % 60);
            }
        }
    }
    v.to_string()
}

fn guid_text(b: &[u8]) -> String {
    format!("{:08x}-{:04x}-{:04x}-{}-{}", u32le(b, 0), u16::from_le_bytes([b[4], b[5]]), u16::from_le_bytes([b[6], b[7]]), hex(&b[8..10]), hex(&b[10..16]))
}

/// What the volume (media information) section says about the original media and how it was imaged.
fn volume_meta(b: &[u8], meta: &mut Vec<(String, String)>) {
    let kind = match b[0] {
        0x00 => "Removable disk".to_string(),
        0x01 => "Fixed disk".to_string(),
        0x03 => "Optical disc".to_string(),
        0x0e => "Logical files".to_string(),
        0x10 => "RAM".to_string(),
        n => format!("Unknown (0x{n:02x})"),
    };
    meta.push(("Media type".into(), kind));
    if b.len() >= 37 {
        let f = b[36];
        let mut parts = vec![if f & 2 != 0 { "physical device" } else { "logical volume or file" }];
        if f & 4 != 0 {
            parts.push("acquired with Fastbloc");
        }
        if f & 8 != 0 {
            parts.push("acquired with Tableau");
        }
        meta.push(("Media flags".into(), parts.join(", ")));
    }
    meta.push(("Sector count".into(), u64le(b, 16).to_string()));
    meta.push(("Bytes per sector".into(), u32le(b, 12).to_string()));
    meta.push(("Sectors per chunk".into(), u32le(b, 8).to_string()));
    if b.len() >= 36 && (u32le(b, 24) | u32le(b, 28) | u32le(b, 32)) != 0 {
        meta.push(("Disk geometry (C/H/S)".into(), format!("{} / {} / {}", u32le(b, 24), u32le(b, 28), u32le(b, 32))));
    }
    if b.len() >= 53 {
        let c = match b[52] {
            0 => "none".to_string(),
            1 => "fast (good)".to_string(),
            2 => "best".to_string(),
            n => format!("level {n}"),
        };
        meta.push(("Compression level".into(), c));
    }
    if b.len() >= 60 {
        meta.push(("Error granularity (sectors)".into(), u32le(b, 56).to_string()));
    }
    if b.len() >= 80 && b[64..80].iter().any(|&x| x != 0) {
        meta.push(("Set identifier (GUID)".into(), guid_text(&b[64..80])));
    }
}

/// The error2 section: sector ranges the imaging software could not read.
fn error_meta(b: &[u8], meta: &mut Vec<(String, String)>) {
    if b.len() < 4 {
        return;
    }
    let n = u32le(b, 0) as usize;
    if n == 0 {
        meta.push(("Acquisition read errors".into(), "none recorded".into()));
        return;
    }
    let ranges: Vec<String> = (0..n.min(10))
        .filter_map(|k| {
            let o = 520 + k * 8;
            (o + 8 <= b.len()).then(|| format!("sector {} (+{})", u32le(b, o), u32le(b, o + 4)))
        })
        .collect();
    let more = if n > 10 { format!(", and {} more", n - 10) } else { String::new() };
    meta.push(("Acquisition read errors".into(), format!("{n}: {}{more}", ranges.join(", "))));
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl E01Image {
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut paths = vec![path.to_path_buf()];
        while let Some(n) = next_segment_path(paths.last().unwrap()) {
            if !n.exists() {
                break;
            }
            paths.push(n);
        }

        let mut files = Vec::new();
        let mut chunks: Vec<Chunk> = Vec::new();
        let mut meta: Vec<(String, String)> = Vec::new();
        let mut have_header = false;
        let mut geometry: Option<(u64, u64)> = None; // (chunk_size, total bytes)

        for (idx, p) in paths.iter().enumerate() {
            let mut f = File::open(p)?;
            let mut h = [0u8; FILE_HEADER_LEN as usize];
            f.read_exact(&mut h)?;
            if h[..8] != SIGNATURE {
                return Err(bad(format!("{}: not an EWF segment", p.display())));
            }
            let seg_no = u16::from_le_bytes([h[9], h[10]]) as usize;
            if seg_no != idx + 1 {
                return Err(bad(format!("{}: segment number {seg_no}, expected {}", p.display(), idx + 1)));
            }
            let flen = f.metadata()?.len();
            let mut pos = FILE_HEADER_LEN;
            let mut sectors_end = 0u64;
            loop {
                let s = read_section(&mut f, pos)?;
                match s.kind.as_str() {
                    "header" | "header2" if !have_header => {
                        let body = read_body(&mut f, &s, MAX_HEADER_BYTES)?;
                        parse_header_text(&body, &mut meta)?;
                        have_header = true;
                    }
                    "volume" | "disk" if geometry.is_none() => {
                        let b = read_body(&mut f, &s, 4096)?;
                        if b.len() < 24 {
                            return Err(bad("volume section too short"));
                        }
                        let spc = u32le(&b, 8) as u64;
                        let bps = u32le(&b, 12) as u64;
                        let sectors = u64le(&b, 16);
                        if spc == 0 || bps == 0 {
                            return Err(bad("volume section has zero chunk geometry"));
                        }
                        geometry = Some((spc * bps, sectors * bps));
                        volume_meta(&b, &mut meta);
                    }
                    "sectors" => sectors_end = s.start + s.size,
                    "table" => {
                        let (chunk_size, _) = geometry.ok_or_else(|| bad("table before volume section"))?;
                        let body = read_body(&mut f, &s, 1 << 28)?;
                        parse_table(&body, idx, sectors_end, chunk_size, &mut chunks)?;
                    }
                    "hash" => {
                        let b = read_body(&mut f, &s, 4096)?;
                        if b.len() >= 16 {
                            meta.push(("Stored MD5".into(), hex(&b[..16])));
                        }
                    }
                    "error2" => {
                        let b = read_body(&mut f, &s, 1 << 24)?;
                        error_meta(&b, &mut meta);
                    }
                    "session" => {
                        let b = read_body(&mut f, &s, 1 << 24)?;
                        if b.len() >= 4 {
                            meta.push(("Sessions / tracks".into(), u32le(&b, 0).to_string()));
                        }
                    }
                    "digest" => {
                        let b = read_body(&mut f, &s, 4096)?;
                        if b.len() >= 36 {
                            meta.push(("Stored MD5".into(), hex(&b[..16])));
                            meta.push(("Stored SHA1".into(), hex(&b[16..36])));
                        }
                    }
                    _ => {}
                }
                if s.kind == "done" || s.kind == "next" || s.next <= pos || s.next >= flen {
                    break;
                }
                pos = s.next;
            }
            files.push(f);
        }

        let (chunk_size, size) = geometry.ok_or_else(|| bad("no volume section found"))?;
        let needed = size.div_ceil(chunk_size) as usize;
        if chunks.len() < needed {
            return Err(bad(format!(
                "image is incomplete: {} of {needed} chunks found (missing segment?)",
                chunks.len()
            )));
        }
        chunks.truncate(needed);
        meta.insert(0, ("Segments".into(), files.len().to_string()));
        meta.insert(1, ("Chunk size".into(), chunk_size.to_string()));
        let name = |p: &PathBuf| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let names = if paths.len() <= 3 { paths.iter().map(name).collect::<Vec<_>>().join(", ") } else { format!("{} ... {}", name(&paths[0]), name(&paths[paths.len() - 1])) };
        meta.insert(2, ("Segment files".into(), names));
        Ok(Self { inner: Mutex::new(Inner { files, cache: None }), chunks, chunk_size, size, meta })
    }

    fn load(&self, inner: &mut Inner, ci: usize) -> io::Result<()> {
        if matches!(&inner.cache, Some((i, _)) if *i == ci) {
            return Ok(());
        }
        let c = self.chunks[ci];
        let expected = self.chunk_size.min(self.size - ci as u64 * self.chunk_size) as usize;
        let f = &mut inner.files[c.segment];
        let mut raw = vec![0u8; c.len as usize];
        f.seek(SeekFrom::Start(c.offset))?;
        f.read_exact(&mut raw)?;
        let data = if c.compressed {
            let mut out = Vec::with_capacity(expected);
            ZlibDecoder::new(&raw[..])
                .take(self.chunk_size + 1)
                .read_to_end(&mut out)
                .map_err(|e| bad(format!("chunk {ci}: {e}")))?;
            if out.len() != expected {
                return Err(bad(format!("chunk {ci}: decompressed to {} bytes, expected {expected}", out.len())));
            }
            out
        } else {
            if raw.len() < expected + 4 {
                return Err(bad(format!("chunk {ci}: stored chunk is too short")));
            }
            if adler32(&raw[..expected]) != u32le(&raw, expected) {
                return Err(bad(format!("chunk {ci}: checksum mismatch")));
            }
            raw.truncate(expected);
            raw
        };
        inner.cache = Some((ci, data));
        Ok(())
    }
}

fn parse_table(
    body: &[u8],
    segment: usize,
    sectors_end: u64,
    chunk_size: u64,
    out: &mut Vec<Chunk>,
) -> io::Result<()> {
    if body.len() < 24 {
        return Err(bad("table section too short"));
    }
    if adler32(&body[..20]) != u32le(body, 20) {
        return Err(bad("table header checksum mismatch"));
    }
    let n = u32le(body, 0) as usize;
    let base = u64le(body, 8);
    if body.len() < 24 + n * 4 {
        return Err(bad("table section truncated"));
    }
    if sectors_end == 0 {
        return Err(bad("table without a preceding sectors section"));
    }
    let offs: Vec<(u64, bool)> = (0..n)
        .map(|i| {
            let v = u32le(body, 24 + i * 4);
            (base + (v & 0x7FFF_FFFF) as u64, v & 0x8000_0000 != 0)
        })
        .collect();
    for i in 0..n {
        let end = if i + 1 < n { offs[i + 1].0 } else { sectors_end };
        let len = end.checked_sub(offs[i].0).filter(|&l| l > 0 && l <= chunk_size * 2 + 64);
        let len = len.ok_or_else(|| bad(format!("invalid chunk length in table at entry {i}")))?;
        out.push(Chunk { segment, offset: offs[i].0, len: len as u32, compressed: offs[i].1 });
    }
    Ok(())
}

impl ImageSource for E01Image {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let ci = (offset / self.chunk_size) as usize;
        let within = (offset % self.chunk_size) as usize;
        let mut inner = self.inner.lock().map_err(|_| io::Error::other("image lock poisoned"))?;
        self.load(&mut inner, ci)?;
        let data = &inner.cache.as_ref().unwrap().1;
        let n = buf.len().min(data.len() - within);
        buf[..n].copy_from_slice(&data[within..within + n]);
        Ok(n)
    }

    fn metadata(&self) -> Vec<(String, String)> {
        self.meta.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    const CS: usize = 512;

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn push_section(buf: &mut Vec<u8>, kind: &str, body: &[u8], self_next: bool) -> u64 {
        let start = buf.len() as u64;
        let size = (DESCRIPTOR_LEN + body.len()) as u64;
        let next = if self_next { start } else { start + size };
        let mut d = vec![0u8; 72];
        d[..kind.len()].copy_from_slice(kind.as_bytes());
        d[16..24].copy_from_slice(&next.to_le_bytes());
        d[24..32].copy_from_slice(&size.to_le_bytes());
        let ad = adler32(&d);
        buf.extend_from_slice(&d);
        buf.extend_from_slice(&ad.to_le_bytes());
        buf.extend_from_slice(body);
        start
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 % 251) as u8).collect()
    }

    /// Build one segment holding `blobs` (bytes, compressed?) as chunks.
    fn segment(seg_no: u16, blobs: &[(Vec<u8>, bool)], volume: Option<(u32, u64)>, last: bool) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&SIGNATURE);
        b.push(1);
        b.extend_from_slice(&seg_no.to_le_bytes());
        b.extend_from_slice(&[0, 0]);
        if seg_no == 1 {
            let hdr = "1\nmain\nc\tn\ta\te\tm\nCASE-7\tEV-1\ttest disk\tjdoe\t2026 10 17 1 2 3\n";
            push_section(&mut b, "header", &zlib(hdr.as_bytes()), false);
        }
        if let Some((chunks, sectors)) = volume {
            let mut v = vec![0u8; 94];
            v[4..8].copy_from_slice(&chunks.to_le_bytes());
            v[8..12].copy_from_slice(&1u32.to_le_bytes());
            v[12..16].copy_from_slice(&(CS as u32).to_le_bytes());
            v[16..24].copy_from_slice(&sectors.to_le_bytes());
            push_section(&mut b, "volume", &v, false);
        }
        let data: Vec<u8> = blobs.iter().flat_map(|(d, _)| d.clone()).collect();
        let sec_start = push_section(&mut b, "sectors", &data, false);
        let mut off = sec_start + DESCRIPTOR_LEN as u64;
        let mut t = vec![0u8; 24];
        t[..4].copy_from_slice(&(blobs.len() as u32).to_le_bytes());
        let ad = adler32(&t[..20]);
        t[20..24].copy_from_slice(&ad.to_le_bytes());
        for (d, comp) in blobs {
            let v = off as u32 | if *comp { 0x8000_0000 } else { 0 };
            t.extend_from_slice(&v.to_le_bytes());
            off += d.len() as u64;
        }
        t.extend_from_slice(&[0; 4]);
        push_section(&mut b, "table", &t, false);
        if last {
            push_section(&mut b, "done", &[], true);
        } else {
            push_section(&mut b, "next", &[], true);
        }
        b
    }

    fn stored(chunk: &[u8]) -> Vec<u8> {
        let mut v = chunk.to_vec();
        v.extend_from_slice(&adler32(chunk).to_le_bytes());
        v
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("hfs-e01-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn single_segment_roundtrip() {
        let data = pattern(CS * 3);
        let blobs = vec![
            (zlib(&data[..CS]), true),
            (stored(&data[CS..2 * CS]), false),
            (zlib(&data[2 * CS..]), true),
        ];
        let dir = tmpdir("single");
        std::fs::write(dir.join("a.E01"), segment(1, &blobs, Some((3, 3)), true)).unwrap();
        let img = E01Image::open(&dir.join("a.E01")).unwrap();
        assert_eq!(img.size(), (CS * 3) as u64);
        let mut all = vec![0u8; CS * 3];
        img.read_exact_at(0, &mut all).unwrap();
        assert_eq!(all, data);
        let mut part = [0u8; 100];
        img.read_exact_at(CS as u64 - 50, &mut part).unwrap();
        assert_eq!(&part[..], &data[CS - 50..CS + 50]);
        let m = img.metadata();
        assert!(m.contains(&("Case number".into(), "CASE-7".into())));
        assert!(m.contains(&("Examiner".into(), "jdoe".into())));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn multi_segment_and_missing_segment() {
        let data = pattern(CS * 3);
        let s1 = segment(
            1,
            &[(zlib(&data[..CS]), true), (stored(&data[CS..2 * CS]), false)],
            Some((3, 3)),
            false,
        );
        let s2 = segment(2, &[(zlib(&data[2 * CS..]), true)], None, true);
        let dir = tmpdir("multi");
        std::fs::write(dir.join("m.E01"), &s1).unwrap();
        std::fs::write(dir.join("m.E02"), &s2).unwrap();
        let img = E01Image::open(&dir.join("m.E01")).unwrap();
        let mut all = vec![0u8; CS * 3];
        img.read_exact_at(0, &mut all).unwrap();
        assert_eq!(all, data);

        std::fs::remove_file(dir.join("m.E02")).unwrap();
        let err = E01Image::open(&dir.join("m.E01")).err().expect("must fail");
        assert!(err.to_string().contains("incomplete"), "{err}");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn corrupted_stored_chunk_is_detected() {
        let data = pattern(CS);
        let mut s = segment(1, &[(stored(&data), false)], Some((1, 1)), true);
        // Flip a byte inside the sector data.
        let pos = s.windows(8).position(|w| w == &data[..8]).unwrap();
        s[pos] ^= 0xFF;
        let dir = tmpdir("corrupt");
        std::fs::write(dir.join("c.E01"), s).unwrap();
        let img = E01Image::open(&dir.join("c.E01")).unwrap();
        let mut b = [0u8; 16];
        let err = img.read_exact_at(0, &mut b).unwrap_err();
        assert!(err.to_string().contains("checksum"), "{err}");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn segment_names() {
        let n = |s: &str| next_segment_path(Path::new(s)).unwrap().to_string_lossy().into_owned();
        assert_eq!(n("x.E01"), "x.E02");
        assert_eq!(n("x.E09"), "x.E10");
        assert_eq!(n("x.E99"), "x.EAA");
        assert_eq!(n("x.EAZ"), "x.EBA");
        assert_eq!(n("x.EZZ"), "x.FAA");
        assert_eq!(n("x.e01"), "x.e02");
    }
}

#[cfg(test)]
mod header_tests {
    use super::*;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn a_full_header_gives_every_field_with_readable_dates_and_the_source_device() {
        let text = "3\nmain\na\tc\tn\te\tt\tav\tov\tm\tu\tp\tdc\nDesc\tC-1\tE-2\tJane\tsome notes\t7.0.5\tWin 11\t1700000000\t2026 10 17 1 2 3\t0\tx9\nsrce\n0\t1\np\tn\tid\tev\ttb\tlo\tpo\tah\tsh\tgu\tpgu\taq\n0\t0\tSN1\tModelX\t1000\t-1\t-1\t\t\t\t\t\n";
        let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
        e.write_all(text.as_bytes()).unwrap();
        let raw = e.finish().unwrap();
        let mut m = Vec::new();
        parse_header_text(&raw, &mut m).unwrap();
        let get = |k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("Description"), Some("Desc"));
        assert_eq!(get("Notes"), Some("some notes"));
        assert_eq!(get("Acquisition software"), Some("7.0.5"));
        assert_eq!(get("Acquired"), Some("2023-11-14 22:13:20 UTC"));
        assert!(get("System date").unwrap().starts_with("2026-10-17 01:02:03"));
        assert_eq!(get("Password hash"), None, "0 means no password");
        assert_eq!(get("Header field \"dc\""), Some("x9"), "unknown fields are kept");
        assert_eq!(get("Source: Identifier"), Some("SN1"));
        assert_eq!(get("Source: Model"), Some("ModelX"));
        assert_eq!(get("Source: Total bytes"), Some("1000"));
        assert_eq!(get("Source: Logical offset"), None, "-1 is left out");
    }

    #[test]
    fn media_and_error_sections_are_described() {
        let mut v = vec![0u8; 94];
        v[0] = 1;
        v[8..12].copy_from_slice(&64u32.to_le_bytes());
        v[12..16].copy_from_slice(&512u32.to_le_bytes());
        v[16..24].copy_from_slice(&1000u64.to_le_bytes());
        v[36] = 2;
        v[52] = 2;
        v[64] = 0xAB;
        let mut m = Vec::new();
        volume_meta(&v, &mut m);
        let get = |k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(get("Media type").as_deref(), Some("Fixed disk"));
        assert_eq!(get("Media flags").as_deref(), Some("physical device"));
        assert_eq!(get("Compression level").as_deref(), Some("best"));
        assert_eq!(get("Sector count").as_deref(), Some("1000"));
        assert!(get("Set identifier (GUID)").unwrap().starts_with("000000ab"));
        let mut e = vec![0u8; 528];
        e[0] = 1;
        e[520..524].copy_from_slice(&77u32.to_le_bytes());
        e[524..528].copy_from_slice(&3u32.to_le_bytes());
        let mut m = Vec::new();
        error_meta(&e, &mut m);
        assert_eq!(m[0].1, "1: sector 77 (+3)");
    }
}
