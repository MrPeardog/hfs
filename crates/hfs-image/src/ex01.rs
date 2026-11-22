//! EnCase EWF2-Ex01 reader (`.Ex01`, `.Ex02`, ...), after the public libewf format description.
//!
//! A segment is a 32-byte file header followed by sections laid out `[data][padding][64-byte
//! descriptor]`; the descriptor is at the *end* of its section, so sections are found by walking back
//! from the end of the file (each section starts `data size` bytes before its descriptor), which does not
//! depend on how the "previous offset" field is read. Geometry comes from the device information (`bp`
//! bytes per sector, `ts` sectors) and case data (`sb` sectors per chunk) text; the sector table lists each
//! chunk's file offset, size and flags (compressed, checksummed, pattern fill). Deflate is supported;
//! bzip2 and encrypted images are refused with a message.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use flate2::read::ZlibDecoder;

use crate::e01::adler32;
use crate::pfile::PFile;
use crate::ImageSource;

pub const SIGNATURE: [u8; 8] = [b'E', b'V', b'F', b'2', 0x0d, 0x0a, 0x81, 0x00];
const HEADER_LEN: u64 = 32;
const DESC_LEN: u64 = 64;
const MAX_TEXT: u64 = 1 << 20;

const FLAG_COMPRESSED: u32 = 1;
const FLAG_CHECKSUMMED: u32 = 2;
const FLAG_PATTERN: u32 = 4;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Next segment: `.Ex01`..`.Ex99`, `.ExAA`..`.ExZZ`, then `.EyAA`..`.EzZZ` (`.Lx01` sets the same way).
pub fn next_segment_path(p: &Path) -> Option<PathBuf> {
    let ext = p.extension()?.to_str()?;
    let mut c: Vec<u8> = ext.bytes().collect();
    if c.len() != 4 || !c[0].is_ascii_alphabetic() || !c[1].is_ascii_alphabetic() {
        return None;
    }
    let upper = c[0].is_ascii_uppercase();
    let (a, z) = if upper { (b'A', b'Z') } else { (b'a', b'z') };
    if c[2].is_ascii_digit() && c[3].is_ascii_digit() {
        let n = (c[2] - b'0') * 10 + (c[3] - b'0');
        if n < 99 {
            c[2] = b'0' + (n + 1) / 10;
            c[3] = b'0' + (n + 1) % 10;
        } else {
            c[2] = a;
            c[3] = a;
        }
    } else if c[2].is_ascii_alphabetic() && c[3].is_ascii_alphabetic() {
        if c[3] < z {
            c[3] += 1;
        } else {
            c[3] = a;
            if c[2] < z {
                c[2] += 1;
            } else {
                c[2] = a;
                // ExZZ -> EyAA, EyZZ -> EzAA
                if c[1] >= b'z' {
                    return None;
                }
                c[1] = if c[1] == b'x' { b'y' } else if c[1] == b'y' { b'z' } else { return None };
            }
        }
    } else {
        return None;
    }
    Some(p.with_extension(String::from_utf8(c).ok()?))
}

struct Section {
    kind: u32,
    flags: u32,
    start: u64,
    /// Data without padding.
    len: u64,
    hash: [u8; 16],
}

#[derive(Clone, Copy)]
struct Chunk {
    segment: u32,
    /// File offset, or the 8-byte fill pattern when `flags` has the pattern bit.
    offset: u64,
    len: u32,
    flags: u32,
}

pub struct Ex01Image {
    files: Vec<PFile>,
    chunks: Vec<Chunk>,
    chunk_size: u64,
    size: u64,
    method: u16,
    cache: Mutex<Option<(usize, Arc<Vec<u8>>)>>,
    meta: Vec<(String, String)>,
}

fn sections_of(f: &PFile, name: &str) -> io::Result<Vec<Section>> {
    let mut out = Vec::new();
    let mut end = f.len();
    loop {
        if end < HEADER_LEN + DESC_LEN {
            return Err(bad(format!("{name}: no section descriptor found (file truncated?)")));
        }
        let dpos = end - DESC_LEN;
        let d = f.read_vec(dpos, DESC_LEN as usize)?;
        if adler32(&d[..60]) != le32(&d, 60) {
            return Err(bad(format!("{name}: section descriptor checksum mismatch at offset {dpos} (file truncated or damaged)")));
        }
        let data_size = le64(&d, 16);
        let padding = le32(&d, 28) as u64;
        let start = dpos.checked_sub(data_size).filter(|s| *s >= HEADER_LEN).ok_or_else(|| bad(format!("{name}: section at {dpos} claims more data than the file holds")))?;
        let mut hash = [0u8; 16];
        hash.copy_from_slice(&d[32..48]);
        out.push(Section { kind: le32(&d, 0), flags: le32(&d, 4), start, len: data_size.saturating_sub(padding), hash });
        if start == HEADER_LEN {
            break;
        }
        end = start;
    }
    out.reverse();
    Ok(out)
}

/// Text of device information / case data: UTF-16 (BOM), usually deflated.
fn text_of(raw: &[u8], method: u16) -> io::Result<String> {
    let bytes = if raw.starts_with(&[0xFF, 0xFE]) || raw.starts_with(&[0xFE, 0xFF]) {
        raw.to_vec()
    } else if method == 2 {
        return Err(bad("bzip2-compressed metadata is not supported"));
    } else {
        let mut z = Vec::new();
        ZlibDecoder::new(raw).take(MAX_TEXT).read_to_end(&mut z)?;
        z
    };
    let (be, body) = if bytes.starts_with(&[0xFE, 0xFF]) { (true, &bytes[2..]) } else if bytes.starts_with(&[0xFF, 0xFE]) { (false, &bytes[2..]) } else { (false, &bytes[..]) };
    let u: Vec<u16> = body.chunks_exact(2).map(|c| if be { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) }).collect();
    Ok(String::from_utf16_lossy(&u))
}

/// `key -> value` pairs of the (single) object in a serialized text: line 3 holds the keys, line 4 the values.
fn pairs(text: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = text.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    if lines.len() < 4 {
        return Vec::new();
    }
    let unesc = |s: &str| s.replace('\u{1}', "\n").replace('\u{2}', "\r").replace('\u{3}', "\t");
    lines[2].split('\t').zip(lines[3].split('\t')).map(|(k, v)| (k.to_string(), unesc(v))).collect()
}

impl Ex01Image {
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut paths = vec![path.to_path_buf()];
        while let Some(n) = next_segment_path(paths.last().unwrap()) {
            if !n.exists() {
                break;
            }
            paths.push(n);
        }
        let mut files = Vec::new();
        let mut chunks: Vec<Option<Chunk>> = Vec::new();
        let mut meta: Vec<(String, String)> = Vec::new();
        let (mut bp, mut ts, mut sb, mut tb) = (0u64, 0u64, 0u64, 0u64);
        let mut method = 0u16;
        let mut set_id = [0u8; 16];
        let mut last_done = false;

        for (idx, p) in paths.iter().enumerate() {
            let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            let f = PFile::open(p)?;
            let h = f.read_vec(0, HEADER_LEN as usize).map_err(|_| bad(format!("{name}: too small for an Ex01 segment")))?;
            if h[..8] != SIGNATURE {
                return Err(bad(format!("{name}: not an Ex01 segment")));
            }
            let seg_method = u16::from_le_bytes([h[10], h[11]]);
            let seg_no = le32(&h, 12) as usize;
            if seg_no != idx + 1 {
                return Err(bad(format!("{name}: segment number {seg_no}, expected {}", idx + 1)));
            }
            if idx == 0 {
                method = seg_method;
                set_id.copy_from_slice(&h[16..32]);
            } else if h[16..32] != set_id {
                return Err(bad(format!("{name}: belongs to a different segment set")));
            }
            let secs = sections_of(&f, &name)?;
            let mut sector_data_seen = false;
            for s in &secs {
                if s.flags & 2 != 0 && matches!(s.kind, 0x03 | 0x04) {
                    return Err(bad("this Ex01 image is encrypted; encrypted EWF2 images are not supported"));
                }
                let body = |max: u64| -> io::Result<Vec<u8>> {
                    if s.len > max {
                        return Err(bad(format!("{name}: section {:#x} is unreasonably large", s.kind)));
                    }
                    f.read_vec(s.start, s.len as usize)
                };
                match s.kind {
                    0x01 if idx == 0 => {
                        let kv = pairs(&text_of(&body(MAX_TEXT)?, method)?);
                        for (k, v) in &kv {
                            match k.as_str() {
                                "bp" => bp = v.parse().unwrap_or(0),
                                "ts" => ts = v.parse().unwrap_or(0),
                                "md" if !v.is_empty() => meta.push(("Model".into(), v.clone())),
                                "sn" if !v.is_empty() => meta.push(("Serial number".into(), v.clone())),
                                _ => {}
                            }
                        }
                    }
                    0x02 if idx == 0 => {
                        let kv = pairs(&text_of(&body(MAX_TEXT)?, method)?);
                        for (k, v) in &kv {
                            let label = match k.as_str() {
                                "sb" => {
                                    sb = v.parse().unwrap_or(0);
                                    continue;
                                }
                                "tb" => {
                                    tb = v.parse().unwrap_or(0);
                                    continue;
                                }
                                "nm" => "Description",
                                "cn" => "Case number",
                                "en" => "Evidence number",
                                "ex" => "Examiner",
                                "nt" => "Notes",
                                "av" => "Acquisition software",
                                "os" => "Acquisition OS",
                                "at" => "Acquired",
                                _ => continue,
                            };
                            if !v.is_empty() {
                                meta.push((label.into(), v.clone()));
                            }
                        }
                    }
                    0x03 => sector_data_seen = true,
                    0x04 => {
                        if !sector_data_seen {
                            return Err(bad(format!("{name}: sector table without sector data")));
                        }
                        let b = body(1 << 28)?;
                        if b.len() < 32 || adler32(&b[..16]) != le32(&b, 16) {
                            return Err(bad(format!("{name}: sector table header is damaged")));
                        }
                        let first = le64(&b, 0) as usize;
                        let n = le32(&b, 8) as usize;
                        if b.len() < 32 + n * 16 + 4 {
                            return Err(bad(format!("{name}: sector table is truncated")));
                        }
                        if adler32(&b[32..32 + n * 16]) != le32(&b, 32 + n * 16) {
                            return Err(bad(format!("{name}: sector table entries fail their checksum")));
                        }
                        if chunks.len() < first + n {
                            chunks.resize(first + n, None);
                        }
                        for i in 0..n {
                            let o = 32 + i * 16;
                            chunks[first + i] = Some(Chunk { segment: idx as u32, offset: le64(&b, o), len: le32(&b, o + 8), flags: le32(&b, o + 12) });
                        }
                    }
                    0x08 => {
                        let b = body(4096)?;
                        if b.len() >= 16 {
                            meta.push(("Stored MD5".into(), hex(&b[..16])));
                        }
                    }
                    0x09 => {
                        let b = body(4096)?;
                        if b.len() >= 20 {
                            meta.push(("Stored SHA1".into(), hex(&b[..20])));
                        }
                    }
                    0x0F => last_done = true,
                    _ => {}
                }
                let _ = s.hash;
            }
            files.push(f);
        }

        if bp == 0 || sb == 0 {
            return Err(bad("Ex01 image has no usable geometry (device information or case data missing)"));
        }
        let chunk_size = bp * sb;
        let size = ts * bp;
        let needed = size.div_ceil(chunk_size) as usize;
        if tb != 0 && tb as usize != needed {
            meta.push(("Warning".into(), format!("case data says {tb} chunks, device information implies {needed}")));
        }
        if !last_done {
            return Err(bad("Ex01 image is incomplete: the last segment has no 'done' section (missing segment?)"));
        }
        if chunks.len() < needed || chunks[..needed].iter().any(|c| c.is_none()) {
            return Err(bad(format!("image is incomplete: {} of {needed} chunks found", chunks.iter().flatten().count())));
        }
        let chunks: Vec<Chunk> = chunks.into_iter().take(needed).flatten().collect();
        meta.insert(0, ("Container".into(), "EnCase Ex01 (EWF2)".into()));
        meta.insert(1, ("Segments".into(), files.len().to_string()));
        meta.insert(2, ("Chunk size".into(), chunk_size.to_string()));
        meta.insert(3, ("Compression".into(), match method { 0 => "none", 1 => "deflate", 2 => "bzip2", _ => "unknown" }.into()));
        Ok(Self { files, chunks, chunk_size, size, method, cache: Mutex::new(None), meta })
    }

    fn chunk(&self, ci: usize) -> io::Result<Arc<Vec<u8>>> {
        if let Some((i, d)) = self.cache.lock().map_err(|_| io::Error::other("lock"))?.as_ref() {
            if *i == ci {
                return Ok(d.clone());
            }
        }
        let c = self.chunks[ci];
        let expected = self.chunk_size.min(self.size - ci as u64 * self.chunk_size) as usize;
        let data = if c.flags & FLAG_PATTERN != 0 && c.flags & FLAG_COMPRESSED != 0 {
            let pat = c.offset.to_le_bytes();
            (0..expected).map(|i| pat[i % 8]).collect()
        } else {
            let raw = self.files[c.segment as usize].read_vec(c.offset, c.len as usize)?;
            if c.flags & FLAG_COMPRESSED != 0 {
                if self.method == 2 {
                    return Err(bad("bzip2-compressed chunks are not supported"));
                }
                let mut out = Vec::with_capacity(expected);
                ZlibDecoder::new(&raw[..]).take(self.chunk_size + 1).read_to_end(&mut out).map_err(|e| bad(format!("chunk {ci}: {e}")))?;
                if out.len() != expected {
                    return Err(bad(format!("chunk {ci}: decompressed to {} bytes, expected {expected}", out.len())));
                }
                out
            } else {
                if raw.len() < expected {
                    return Err(bad(format!("chunk {ci}: stored chunk is too short")));
                }
                if c.flags & FLAG_CHECKSUMMED != 0 || raw.len() >= expected + 4 {
                    if raw.len() < expected + 4 || adler32(&raw[..expected]) != le32(&raw, expected) {
                        return Err(bad(format!("chunk {ci}: checksum mismatch")));
                    }
                }
                raw[..expected].to_vec()
            }
        };
        let data = Arc::new(data);
        *self.cache.lock().map_err(|_| io::Error::other("lock"))? = Some((ci, data.clone()));
        Ok(data)
    }
}

impl ImageSource for Ex01Image {
    fn size(&self) -> u64 {
        self.size
    }

    fn metadata(&self) -> Vec<(String, String)> {
        self.meta.clone()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let ci = (offset / self.chunk_size) as usize;
        let within = (offset % self.chunk_size) as usize;
        let data = self.chunk(ci)?;
        let n = buf.len().min(data.len() - within);
        buf[..n].copy_from_slice(&data[within..within + n]);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_names() {
        let n = |s: &str| next_segment_path(Path::new(s)).unwrap().to_string_lossy().into_owned();
        assert_eq!(n("x.Ex01"), "x.Ex02");
        assert_eq!(n("x.Ex99"), "x.ExAA");
        assert_eq!(n("x.ExAZ"), "x.ExBA");
        assert_eq!(n("x.ExZZ"), "x.EyAA");
        assert_eq!(n("x.EyZZ"), "x.EzAA");
        assert_eq!(n("x.Lx01"), "x.Lx02");
        assert!(next_segment_path(Path::new("x.EzZZ")).is_none());
        assert!(next_segment_path(Path::new("x.E01")).is_none());
    }

    #[test]
    fn pairs_unescape() {
        let t = "1\nmain\nbp\tts\tnt\n512\t100\ta\u{1}b\n\n";
        let p = pairs(t);
        assert_eq!(p[0], ("bp".into(), "512".into()));
        assert_eq!(p[2].1, "a\nb");
    }
}
