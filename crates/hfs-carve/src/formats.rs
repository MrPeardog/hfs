//! The file formats the carver knows. Each has a header to look for and a sizer that walks the file's own
//! structure from that header and returns its exact length, or `None` when the structure does not hold.

use crate::{Measured, Window};

/// A file format: its header and how to measure a file that starts with it.
pub struct Format {
    pub name: &'static str,
    /// Extensions this format produces (also what `--types` matches).
    pub exts: &'static [&'static str],
    pub magic: &'static [u8],
    /// Offset of `magic` from the start of the file (0 for most; 4 for MP4's `ftyp`).
    pub magic_at: usize,
    pub size: fn(&mut Window<'_>, u64) -> Option<Measured>,
}

impl Format {
    /// Does a 16-byte head start with this format's header?
    pub fn magic_matches(&self, head: &[u8; 16]) -> bool {
        let end = self.magic_at + self.magic.len();
        end <= head.len() && &head[self.magic_at..end] == self.magic
    }
}

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

macro_rules! fmt {
    ($name:expr, [$($ext:expr),+], $magic:expr, $at:expr, $size:expr) => {
        Format { name: $name, exts: &[$($ext),+], magic: $magic, magic_at: $at, size: $size }
    };
}

static FORMATS: &[Format] = &[
    fmt!("JPEG image", ["jpg", "jpeg"], &[0xFF, 0xD8, 0xFF], 0, jpeg),
    fmt!("PNG image", ["png"], &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A], 0, png),
    fmt!("GIF image", ["gif"], b"GIF87a", 0, gif),
    fmt!("GIF image", ["gif"], b"GIF89a", 0, gif),
    fmt!("Bitmap image", ["bmp"], b"BM", 0, bmp),
    fmt!("PDF document", ["pdf"], b"%PDF-", 0, pdf),
    fmt!("ZIP archive", ["zip", "docx", "xlsx", "pptx", "jar", "apk", "odt", "epub"], &[b'P', b'K', 3, 4], 0, zip),
    fmt!("7-Zip archive", ["7z"], &[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C], 0, sevenzip),
    fmt!("MP3 audio (ID3)", ["mp3"], b"ID3", 0, mp3_id3),
    fmt!("MP3 audio", ["mp3"], &[0xFF, 0xFB], 0, mp3_raw),
    fmt!("MP3 audio", ["mp3"], &[0xFF, 0xFA], 0, mp3_raw),
    fmt!("MP3 audio", ["mp3"], &[0xFF, 0xF3], 0, mp3_raw),
    fmt!("MP3 audio", ["mp3"], &[0xFF, 0xF2], 0, mp3_raw),
    fmt!("MP4 / QuickTime video", ["mp4", "m4a", "mov", "m4v", "heic"], b"ftyp", 4, mp4),
    fmt!("RIFF media", ["wav", "avi", "webp"], b"RIFF", 0, riff),
    fmt!("Windows executable", ["exe", "dll", "sys"], b"MZ", 0, pe),
    fmt!("SQLite database", ["sqlite", "db"], b"SQLite format 3\0", 0, sqlite),
    fmt!("XML document", ["xml"], b"<?xml", 0, xml),
    fmt!("XML document (UTF-8 BOM)", ["xml"], &[0xEF, 0xBB, 0xBF, b'<', b'?', b'x', b'm', b'l'], 0, xml),
    fmt!("HTML document", ["html", "htm"], b"<!DOCTYPE html", 0, html),
    fmt!("HTML document", ["html", "htm"], b"<!doctype html", 0, html),
    fmt!("HTML document", ["html", "htm"], b"<html", 0, html),
    fmt!("HTML document", ["html", "htm"], b"<HTML", 0, html),
];

/// Every format, in the order they are tried.
pub fn formats() -> &'static [Format] {
    FORMATS
}

/// One thing a user can choose to carve for. `key` is what `Options::types` and `--types` take; choosing it turns on
/// every format that produces that extension (the ZIP format also yields docx, xlsx, pptx, jar, apk and epub).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeInfo {
    pub key: &'static str,
    pub label: &'static str,
    pub group: &'static str,
}

const fn ty(key: &'static str, label: &'static str, group: &'static str) -> TypeInfo {
    TypeInfo { key, label, group }
}

static CATALOG: &[TypeInfo] = &[
    ty("jpg", "JPEG images (.jpg)", "Pictures"),
    ty("png", "PNG images (.png)", "Pictures"),
    ty("gif", "GIF images (.gif)", "Pictures"),
    ty("bmp", "Bitmap images (.bmp)", "Pictures"),
    ty("pdf", "PDF documents (.pdf)", "Documents"),
    ty("zip", "ZIP archives and Office files (.zip, .docx, .xlsx, .pptx, .jar, .apk, .epub)", "Documents"),
    ty("xml", "XML files with a declaration (.xml)", "Documents"),
    ty("html", "HTML pages (.html)", "Documents"),
    ty("7z", "7-Zip archives (.7z)", "Archives"),
    ty("mp3", "MP3 audio (.mp3)", "Audio and video"),
    ty("mp4", "MP4 / QuickTime / HEIC (.mp4, .m4a, .mov, .heic)", "Audio and video"),
    ty("wav", "WAV, AVI and WebP (.wav, .avi, .webp)", "Audio and video"),
    ty("exe", "Windows programs and libraries (.exe, .dll, .sys)", "Programs and data"),
    ty("sqlite", "SQLite databases (.sqlite, .db)", "Programs and data"),
];

/// The file types that can be chosen, grouped for display.
pub fn catalog() -> &'static [TypeInfo] {
    CATALOG
}

fn done(len: u64, ext: &'static str) -> Option<Measured> {
    Some(Measured { len, ext })
}

// ------------------------------------------------------------------------------------------------ JPEG

/// Marker segments up to SOS, then the entropy-coded data (where `FF 00` and `FF D0..D7` are not markers) up to the
/// next real marker, repeated for progressive files, until EOI. An `FFD8..FFD9` thumbnail inside an APP1 segment is
/// skipped with the segment, which is why the first `FFD9` is not taken as the end.
fn jpeg(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    let limit = w.len().min(pos + 256 * MIB);
    let (mut p, mut sof, mut sos) = (pos + 2, false, false);
    loop {
        if p + 2 > limit {
            return None;
        }
        if w.u8(p)? != 0xFF {
            return None;
        }
        let mut q = p + 1;
        let mut m = w.u8(q)?;
        q += 1;
        while m == 0xFF {
            m = w.u8(q)?; // fill bytes before a marker
            q += 1;
        }
        match m {
            0xD9 => return if sof && sos { done(q - pos, "jpg") } else { None },
            0x00 => return None,
            0x01 | 0xD0..=0xD8 => p = q,
            _ => {
                let len = w.u16be(q)? as u64;
                if len < 2 {
                    return None;
                }
                if matches!(m, 0xC0..=0xCF) && !matches!(m, 0xC4 | 0xC8 | 0xCC) {
                    sof = true;
                }
                p = q + len;
                if m == 0xDA {
                    if !sof {
                        return None;
                    }
                    sos = true;
                    // Entropy-coded data: skip to the next marker that is not a stuffed byte or a restart.
                    loop {
                        let chunk = w.peek(p, 1 << 16);
                        if chunk.is_empty() {
                            return None;
                        }
                        let Some(i) = memchr::memchr(0xFF, chunk) else {
                            p += chunk.len() as u64;
                            continue;
                        };
                        let at = p + i as u64;
                        match w.u8(at + 1)? {
                            0x00 | 0xD0..=0xD7 => p = at + 2,
                            0xFF => p = at + 1,
                            _ => {
                                p = at;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ PNG

fn crc32_table() -> &'static [u32; 256] {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 == 1 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            *e = c;
        }
        t
    })
}

/// CRC-32 of `len` bytes at `off`.
fn crc32(w: &mut Window<'_>, off: u64, len: u64) -> Option<u32> {
    let table = crc32_table();
    let (mut crc, mut p, end) = (!0u32, off, off + len);
    while p < end {
        let chunk = w.peek(p, 1 << 16);
        if chunk.is_empty() {
            return None;
        }
        let n = chunk.len().min((end - p) as usize);
        for &b in &chunk[..n] {
            crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
        }
        p += n as u64;
    }
    Some(!crc)
}

/// Chunks (length, type, data, CRC) from IHDR to IEND; every CRC must match.
fn png(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    let limit = w.len().min(pos + 512 * MIB);
    let mut p = pos + 8;
    let mut first = true;
    loop {
        let len = w.u32be(p)? as u64;
        let ty: [u8; 4] = w.bytes(p + 4, 4)?.try_into().ok()?;
        if !ty.iter().all(u8::is_ascii_alphabetic) || len > 0x7FFF_FFFF || p + 12 + len > limit {
            return None;
        }
        if first && !(&ty == b"IHDR" && len == 13) {
            return None;
        }
        first = false;
        if crc32(w, p + 4, 4 + len)? != w.u32be(p + 8 + len)? {
            return None;
        }
        p += 12 + len;
        if &ty == b"IEND" {
            return if len == 0 { done(p - pos, "png") } else { None };
        }
    }
}

// ------------------------------------------------------------------------------------------------ GIF

/// Skip a run of data sub-blocks (length byte, data) up to the zero terminator.
fn sub_blocks(w: &mut Window<'_>, mut p: u64) -> Option<u64> {
    loop {
        let n = w.u8(p)? as u64;
        p += 1;
        if n == 0 {
            return Some(p);
        }
        p += n;
    }
}

fn gif(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    let limit = w.len().min(pos + 256 * MIB);
    let flags = w.u8(pos + 10)?;
    let mut p = pos + 13;
    if flags & 0x80 != 0 {
        p += 3 * (1u64 << ((flags & 7) + 1));
    }
    let mut images = 0;
    loop {
        if p >= limit {
            return None;
        }
        match w.u8(p)? {
            0x3B => return if images > 0 { done(p + 1 - pos, "gif") } else { None },
            0x21 => p = sub_blocks(w, p + 2)?,
            0x2C => {
                let packed = w.u8(p + 9)?;
                p += 10;
                if packed & 0x80 != 0 {
                    p += 3 * (1u64 << ((packed & 7) + 1));
                }
                p = sub_blocks(w, p + 1)?; // LZW minimum code size, then the image data
                images += 1;
            }
            _ => return None,
        }
    }
}

// ------------------------------------------------------------------------------------------------ BMP

/// The file size is in the header; the reserved fields, the pixel-data offset and the DIB header size must agree.
fn bmp(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    let size = w.u32le(pos + 2)? as u64;
    let reserved = w.u32le(pos + 6)?;
    let data_off = w.u32le(pos + 10)? as u64;
    let dib = w.u32le(pos + 14)?;
    if reserved != 0 || !matches!(dib, 12 | 40 | 52 | 56 | 64 | 108 | 124) {
        return None;
    }
    if data_off < 14 + dib as u64 || data_off >= size || size > 256 * MIB || pos + size > w.len() {
        return None;
    }
    let (width, height) = if dib == 12 {
        (w.u16le(pos + 18)? as i64, w.u16le(pos + 20)? as i64)
    } else {
        (w.u32le(pos + 18)? as i32 as i64, w.u32le(pos + 22)? as i32 as i64)
    };
    if width <= 0 || width > 100_000 || height == 0 || height.abs() > 100_000 {
        return None;
    }
    done(size, "bmp")
}

// ------------------------------------------------------------------------------------------------ PDF

fn is_pdf_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C | 0)
}

/// Up to the `%%EOF` that ends the file. A `%%EOF` followed by more objects (a linearized file's first-page section,
/// an incremental update) is not the end; a `%PDF-` header before the first `%%EOF` means this one is cut short.
fn pdf(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    let limit = w.len().min(pos + 512 * MIB);
    let v = w.bytes(pos + 5, 3)?;
    if !(v[0].is_ascii_digit() && v[1] == b'.' && v[2].is_ascii_digit()) {
        return None;
    }
    let mut search = pos + 8;
    let mut end = None;
    for _ in 0..16 {
        let eof = w.find(search, limit, b"%%EOF")?;
        if end.is_none() && w.find(pos + 8, eof, b"%PDF-").is_some() {
            return None;
        }
        let mut e = eof + 5;
        match w.peek(e, 2) {
            [b'\r', b'\n'] => e += 2,
            [b'\n', ..] | [b'\r', ..] => e += 1,
            _ => {}
        }
        end = Some(e);
        // A linearized file's first-page section ends `startxref 0 %%EOF`, then pads with white space.
        let first_page = {
            let from = eof.saturating_sub(40).max(pos);
            let tail = w.bytes(from, (eof - from) as usize).map(<[u8]>::to_vec).unwrap_or_default();
            tail.windows(9).rposition(|x| x == b"startxref").is_some_and(|i| {
                let value = tail[i + 9..].iter().skip_while(|b| is_pdf_space(**b)).take_while(|b| b.is_ascii_digit()).copied().collect::<Vec<u8>>();
                value == b"0"
            })
        };
        // More objects after the marker also mean the file goes on: skip white space and look for "<n> <n> obj".
        let mut p = e;
        while p < e + 8192 && w.u8(p).is_some_and(is_pdf_space) {
            p += 1;
        }
        let rest = w.peek(p, 24);
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        let more_objects = digits > 0 && rest[digits..].starts_with(b" ") && {
            let after = &rest[digits + 1..];
            let d2 = after.iter().take_while(|b| b.is_ascii_digit()).count();
            d2 > 0 && after[d2..].starts_with(b" obj")
        };
        if !(first_page || more_objects) {
            break;
        }
        search = e;
    }
    let end = end?;
    w.find(pos, end, b"startxref")?;
    done(end - pos, "pdf")
}

// ------------------------------------------------------------------------------------------------ ZIP

/// Find the end-of-central-directory record that fits this archive: the central directory must end exactly where the
/// record starts and begin with a central-directory header. Names in the directory tell Office files from plain ZIPs.
fn zip(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    let limit = w.len().min(pos + 4 * GIB);
    if w.u16le(pos + 4)? > 100 {
        return None; // "version needed to extract"
    }
    let mut search = pos + 4;
    loop {
        let e = w.find(search, limit, b"PK\x05\x06")?;
        search = e + 1;
        let Some(rec) = w.bytes(e, 22).map(<[u8]>::to_vec) else { continue };
        let entries = u16::from_le_bytes([rec[10], rec[11]]) as u64;
        let (mut cd_size, mut cd_off) = (u32::from_le_bytes(rec[12..16].try_into().unwrap()) as u64, u32::from_le_bytes(rec[16..20].try_into().unwrap()) as u64);
        let comment = u16::from_le_bytes([rec[20], rec[21]]) as u64;
        let mut cd_end = e;
        if (cd_off == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF || entries == 0xFFFF) && e >= pos + 20 && w.bytes(e - 20, 4) == Some(b"PK\x06\x07") {
            // ZIP64: the real directory position is in the ZIP64 end record the locator points at.
            let at = pos + w.u64le(e - 12)?;
            if w.bytes(at, 4) != Some(b"PK\x06\x06") {
                continue;
            }
            cd_size = w.u64le(at + 40)?;
            cd_off = w.u64le(at + 48)?;
            cd_end = at;
        }
        if cd_off.checked_add(cd_size)? + pos != cd_end || e + 22 + comment > limit || w.bytes(pos + cd_off, 4) != Some(b"PK\x01\x02") {
            continue;
        }
        let len = e + 22 + comment - pos;
        return done(len, zip_kind(w, pos + cd_off, cd_size));
    }
}

/// Look at the central directory's file names: `word/` = docx, `xl/` = xlsx, `ppt/` = pptx, and so on.
fn zip_kind(w: &mut Window<'_>, cd: u64, cd_size: u64) -> &'static str {
    let Some(dir) = (cd_size <= 8 * MIB).then(|| w.bytes(cd, cd_size as usize).map(<[u8]>::to_vec)).flatten() else { return "zip" };
    let (mut p, mut office, mut kind) = (0usize, false, "zip");
    while p + 46 <= dir.len() && &dir[p..p + 4] == b"PK\x01\x02" {
        let n = u16::from_le_bytes([dir[p + 28], dir[p + 29]]) as usize;
        let m = u16::from_le_bytes([dir[p + 30], dir[p + 31]]) as usize;
        let k = u16::from_le_bytes([dir[p + 32], dir[p + 33]]) as usize;
        let Some(name) = dir.get(p + 46..p + 46 + n) else { break };
        let name = String::from_utf8_lossy(name);
        if name == "[Content_Types].xml" {
            office = true;
        } else if name.starts_with("word/") {
            kind = "docx";
        } else if name.starts_with("xl/") {
            kind = "xlsx";
        } else if name.starts_with("ppt/") {
            kind = "pptx";
        } else if name == "AndroidManifest.xml" {
            kind = "apk";
        } else if name == "META-INF/MANIFEST.MF" && kind == "zip" {
            kind = "jar";
        } else if name == "mimetype" && kind == "zip" {
            kind = "epub";
        }
        p += 46 + n + m + k;
    }
    if kind == "zip" && office {
        "zip"
    } else {
        kind
    }
}

// ------------------------------------------------------------------------------------------------ 7-Zip

/// The start header gives the offset and size of the next header, which is the last thing in the archive.
fn sevenzip(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    if w.u8(pos + 6)? != 0 || w.u8(pos + 7)? > 10 {
        return None;
    }
    let off = w.u64le(pos + 12)?;
    let size = w.u64le(pos + 20)?;
    let len = 32u64.checked_add(off)?.checked_add(size)?;
    (size > 0 && len <= w.len().saturating_sub(pos) && len <= 4 * GIB).then_some(Measured { len, ext: "7z" })
}

// ------------------------------------------------------------------------------------------------ MP3

/// Length of the MPEG audio frame whose header is `h`, with (version, layer, sample rate) to compare frames.
fn mpeg_frame(h: [u8; 4]) -> Option<(u64, (u8, u8, u32))> {
    if h[0] != 0xFF || h[1] & 0xE0 != 0xE0 {
        return None;
    }
    let version = (h[1] >> 3) & 3; // 0 = 2.5, 1 = reserved, 2 = MPEG-2, 3 = MPEG-1
    let layer = (h[1] >> 1) & 3; // 1 = III, 2 = II, 3 = I, 0 = reserved
    let (br_idx, sr_idx, pad) = ((h[2] >> 4) as usize, ((h[2] >> 2) & 3) as usize, ((h[2] >> 1) & 1) as u64);
    if version == 1 || layer == 0 || br_idx == 0 || br_idx == 15 || sr_idx == 3 {
        return None;
    }
    // Bitrates in kbit/s by table: MPEG-1 layers I, II, III; MPEG-2 and 2.5 layer I, then layers II and III.
    const V1: [[u32; 15]; 3] = [
        [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
        [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
        [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
    ];
    const V2: [[u32; 15]; 2] = [[0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256], [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160]];
    let kbit = if version == 3 { V1[match layer { 3 => 0, 2 => 1, _ => 2 }][br_idx] } else { V2[usize::from(layer != 3)][br_idx] };
    let bitrate = kbit as u64 * 1000;
    let rate = match version {
        3 => [44100u32, 48000, 32000][sr_idx],
        2 => [22050u32, 24000, 16000][sr_idx],
        _ => [11025u32, 12000, 8000][sr_idx],
    } as u64;
    let len = match layer {
        3 => (12 * bitrate / rate + pad) * 4,
        2 => 144 * bitrate / rate + pad,
        _ => (if version == 3 { 144 } else { 72 }) * bitrate / rate + pad,
    };
    (len >= 4).then_some((len, (version, layer, rate as u32)))
}

/// The length in bytes of the MPEG audio frame whose 4-byte header is `h` (for tests).
#[cfg(test)]
pub(crate) fn mpeg_frame_len(h: [u8; 4]) -> Option<u64> {
    mpeg_frame(h).map(|(len, _)| len)
}

/// Walk consecutive frames from `start`; returns where the last whole frame ends and how many there were.
fn mpeg_frames(w: &mut Window<'_>, start: u64, limit: u64) -> (u64, u32) {
    let (mut p, mut n, mut kind) = (start, 0u32, None);
    while let Some(h) = w.bytes(p, 4).map(|b| [b[0], b[1], b[2], b[3]]) {
        let Some((len, k)) = mpeg_frame(h) else { break };
        if kind.is_some_and(|x| x != k) || p + len > limit {
            break;
        }
        kind = Some(k);
        p += len;
        n += 1;
    }
    (p, n)
}

fn mp3_end(w: &mut Window<'_>, pos: u64, audio: u64, min_frames: u32) -> Option<Measured> {
    let limit = w.len().min(pos + 512 * MIB);
    let (mut end, frames) = mpeg_frames(w, audio, limit);
    if frames < min_frames {
        return None;
    }
    // An ID3v1 tag, when present, closes the file.
    if w.bytes(end, 3) == Some(b"TAG") && end + 128 <= w.len() {
        end += 128;
    }
    done(end - pos, "mp3")
}

fn mp3_id3(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    let h = w.bytes(pos + 3, 7)?.to_vec();
    if !(2..=4).contains(&h[0]) || h[1] == 0xFF || h[3..7].iter().any(|b| b & 0x80 != 0) {
        return None;
    }
    let size = ((h[3] as u64) << 21) | ((h[4] as u64) << 14) | ((h[5] as u64) << 7) | h[6] as u64;
    let footer = if h[2] & 0x10 != 0 { 10 } else { 0 };
    mp3_end(w, pos, pos + 10 + size + footer, 8)
}

fn mp3_raw(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    mp3_end(w, pos, pos, 64)
}

// ------------------------------------------------------------------------------------------------ MP4

/// Top-level boxes (32-bit size, or 64-bit when the size is 1) from `ftyp` while their types are known ones; the file
/// ends with the last good box. It must hold `ftyp` and a `moov` (or `moof`).
fn mp4(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    const KNOWN: [&[u8; 4]; 19] = [
        b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"uuid", b"moof", b"mfra", b"sidx", b"styp", b"pnot", b"meta", b"pdin", b"ssix", b"prft", b"junk", b"emsg", b"edts",
    ];
    let limit = w.len().min(pos + 16 * GIB);
    let brand: [u8; 4] = w.bytes(pos + 8, 4)?.try_into().ok()?;
    let (mut p, mut movie, mut boxes) = (pos, false, 0);
    while let (Some(size32), Some(ty)) = (w.u32be(p), w.bytes(p + 4, 4).map(|b| [b[0], b[1], b[2], b[3]])) {
        if !KNOWN.contains(&&ty) || (boxes == 0 && &ty != b"ftyp") {
            break;
        }
        let size = match size32 {
            1 => match w.u64be(p + 8) {
                Some(s) => s,
                None => break,
            },
            0 => break, // "extends to the end of the file": its end cannot be told
            n => n as u64,
        };
        if size < 8 || p + size > limit {
            break;
        }
        movie |= &ty == b"moov" || &ty == b"moof";
        boxes += 1;
        p += size;
    }
    if !movie || boxes < 2 {
        return None;
    }
    let ext = match &brand {
        b"M4A " | b"M4B " => "m4a",
        b"qt  " => "mov",
        b"M4V " | b"M4VH" | b"M4VP" => "m4v",
        b"heic" | b"heix" | b"mif1" => "heic",
        _ => "mp4",
    };
    done(p - pos, ext)
}

// ------------------------------------------------------------------------------------------------ RIFF

/// `RIFF`, a 32-bit size, a form type (`WAVE`, `AVI `, `WEBP`): the file is the size plus the 8 header bytes.
fn riff(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    let size = w.u32le(pos + 4)? as u64;
    let form: [u8; 4] = w.bytes(pos + 8, 4)?.try_into().ok()?;
    let ext = match &form {
        b"WAVE" => "wav",
        b"AVI " => "avi",
        b"WEBP" => "webp",
        _ => return None,
    };
    let len = 8 + size + (size & 1);
    if size < 4 + 8 || len > w.len().saturating_sub(pos) || len > 4 * GIB {
        return None;
    }
    // The first chunk after the form type must have a plausible id and fit.
    let id = w.bytes(pos + 12, 4)?;
    if !id.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        return None;
    }
    if ext == "wav" && w.bytes(pos + 12, 4) != Some(b"fmt ") && w.bytes(pos + 12, 4) != Some(b"LIST") && w.bytes(pos + 12, 4) != Some(b"JUNK") {
        return None;
    }
    done(len.min(w.len() - pos), ext)
}

// ------------------------------------------------------------------------------------------------ PE

/// The file ends at the furthest section data, or at the end of the certificate table when the file is signed.
fn pe(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    let lfanew = w.u32le(pos + 0x3C)? as u64;
    if !(0x40..=0x1000).contains(&lfanew) || w.bytes(pos + lfanew, 4)? != b"PE\0\0" {
        return None;
    }
    let pe = pos + lfanew;
    let sections = w.u16le(pe + 6)? as u64;
    let opt_size = w.u16le(pe + 20)? as u64;
    let characteristics = w.u16le(pe + 22)?;
    let opt = pe + 24;
    let dd_at = match w.u16le(opt)? {
        0x10B => 96,
        0x20B => 112,
        _ => return None,
    };
    if !(1..=96).contains(&sections) || opt_size < dd_at + 8 {
        return None;
    }
    let mut end = w.u32le(opt + 60)? as u64; // SizeOfHeaders
    for i in 0..sections {
        let s = opt + opt_size + i * 40;
        let (raw_size, raw_ptr) = (w.u32le(s + 16)? as u64, w.u32le(s + 20)? as u64);
        if raw_ptr != 0 {
            end = end.max(raw_ptr + raw_size);
        }
    }
    // Certificate table (data directory 4): its "address" is a file offset.
    if w.u32le(opt + dd_at - 4)? > 4 {
        let (cert_off, cert_size) = (w.u32le(opt + dd_at + 32)? as u64, w.u32le(opt + dd_at + 36)? as u64);
        if cert_off != 0 {
            end = end.max(cert_off + cert_size);
        }
    }
    if !(0x200..=1024 * MIB).contains(&end) || pos + end > w.len() {
        return None;
    }
    let subsystem = w.u16le(opt + 68)?;
    let ext = if characteristics & 0x2000 != 0 {
        "dll"
    } else if subsystem == 1 {
        "sys"
    } else {
        "exe"
    };
    done(end, ext)
}

// ------------------------------------------------------------------------------------------------ SQLite

/// Page size times the page count in the header, when the header's change counters agree that the count is valid.
fn sqlite(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    let raw = w.u16be(pos + 16)? as u64;
    let page = if raw == 1 { 65536 } else { raw };
    if !(512..=65536).contains(&page) || !page.is_power_of_two() {
        return None;
    }
    let pages = w.u32be(pos + 28)? as u64;
    let (counter, valid_for) = (w.u32be(pos + 24)?, w.u32be(pos + 92)?);
    let encoding = w.u32be(pos + 56)?;
    if pages == 0 || counter != valid_for || !(1..=3).contains(&encoding) {
        return None;
    }
    let len = page * pages;
    (len <= w.len().saturating_sub(pos) && len <= 4 * GIB).then_some(Measured { len, ext: "sqlite" })
}

// ------------------------------------------------------------------------------------------------ XML and HTML

/// Is this text? (No NUL and no control bytes other than tab, line feed, form feed and carriage return.)
fn is_text(chunk: &[u8]) -> bool {
    chunk.iter().all(|&b| b >= 0x20 || matches!(b, b'\t' | b'\n' | b'\r' | 0x0C))
}

/// The first tag after the declaration, comments, processing instructions and DOCTYPE is the root; the file ends at the
/// `</root>` that closes it (counting nested elements of the same name).
fn xml(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    let limit = w.len().min(pos + 64 * MIB);
    // The start must be text (a short file is followed by whatever fills the rest of its cluster, so look only up to the
    // first NUL here; the file as a whole is checked once its end is known).
    let head = w.peek(pos, 4096);
    let head = &head[..memchr::memchr(0, head).unwrap_or(head.len())];
    if head.len() < 16 || !is_text(head) {
        return None;
    }
    // Find the root element's name (a UTF-8 byte-order mark in front of the declaration is part of the file).
    let mut p = pos;
    let name: Vec<u8> = loop {
        let lt = w.find_byte(p, limit, b'<')?;
        let next = w.u8(lt + 1)?;
        match next {
            b'?' => p = w.find(lt, limit, b"?>")? + 2,
            b'!' => {
                if w.bytes(lt, 4) == Some(b"<!--") {
                    p = w.find(lt, limit, b"-->")? + 3;
                } else {
                    // <!DOCTYPE ...> possibly with an internal subset in [...]
                    let close = w.find_byte(lt, limit, b'>')?;
                    let bracket = w.find_byte(lt, close, b'[');
                    p = match bracket {
                        Some(b) => w.find(b, limit, b"]>").map(|e| e + 2).or_else(|| w.find_byte(b, limit, b'>').map(|e| e + 1))?,
                        None => close + 1,
                    };
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let head = w.peek(lt + 1, 256);
                let n = head.iter().take_while(|b| !b.is_ascii_whitespace() && **b != b'>' && **b != b'/').count();
                if n == 0 || n >= 256 {
                    return None;
                }
                break head[..n].to_vec();
            }
            _ => return None,
        }
    };
    let (mut depth, mut p) = (0i32, pos);
    let mut close = vec![b'<', b'/'];
    close.extend_from_slice(&name);
    let mut open = vec![b'<'];
    open.extend_from_slice(&name);
    loop {
        let lt = w.find_byte(p, limit, b'<')?;
        let chunk = w.peek(lt, 2 + name.len() + 1).to_vec();
        let delim = |i: usize| chunk.get(i).is_none_or(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/');
        if chunk.starts_with(&close) && delim(close.len()) {
            depth -= 1;
            if depth == 0 {
                let gt = w.find_byte(lt, limit, b'>')?;
                let mut end = gt + 1;
                match w.peek(end, 2) {
                    [b'\r', b'\n'] => end += 2,
                    [b'\n', ..] | [b'\r', ..] => end += 1,
                    _ => {}
                }
                // Everything up to the end must be text.
                let mut q = pos;
                while q < end {
                    let c = w.peek(q, 1 << 16);
                    let c = &c[..c.len().min((end - q) as usize)];
                    if c.is_empty() || !is_text(c) {
                        return None;
                    }
                    q += c.len() as u64;
                }
                return done(end - pos, "xml");
            }
        } else if chunk.starts_with(&open) && delim(open.len()) {
            depth += 1;
        }
        p = lt + 1;
    }
}

/// From the opening tag to the first `</html>` (any case), plus a trailing line break. The bytes must be text.
fn html(w: &mut Window<'_>, pos: u64) -> Option<Measured> {
    let limit = w.len().min(pos + 32 * MIB);
    let mut p = pos;
    loop {
        let lt = w.find_byte(p, limit, b'<')?;
        if w.bytes(lt, 7).is_some_and(|b| b.eq_ignore_ascii_case(b"</html>")) {
            let mut end = lt + 7;
            match w.peek(end, 2) {
                [b'\r', b'\n'] => end += 2,
                [b'\n', ..] | [b'\r', ..] => end += 1,
                _ => {}
            }
            let mut q = pos;
            while q < end {
                let c = w.peek(q, 1 << 16);
                let c = &c[..c.len().min((end - q) as usize)];
                if c.is_empty() || !is_text(c) {
                    return None;
                }
                q += c.len() as u64;
            }
            return done(end - pos, "html");
        }
        p = lt + 1;
    }
}
