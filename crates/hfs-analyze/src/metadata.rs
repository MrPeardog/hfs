//! Metadata inside files, read from the bytes: photo EXIF (camera, dates and their zone offsets, GPS position, the
//! embedded thumbnail) in JPEG, TIFF, PNG and WebP; image sizes; Office document properties (zip-based and old OLE2);
//! PDF information; programs (PE headers, compile time, version resource); MP4/MOV, MP3 (ID3), WAV and SQLite headers.
//! Everything is read defensively: damaged or unusual files give fewer items, never a failure.

use crate::archive;
use crate::cfb::Cfb;

#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub group: &'static str,
    pub key: String,
    pub value: String,
}

fn item(out: &mut Vec<Item>, group: &'static str, key: &str, value: impl Into<String>) {
    let v: String = value.into();
    if !v.trim().is_empty() {
        out.push(Item { group, key: key.to_string(), value: v.trim().to_string() });
    }
}

fn u16_at(d: &[u8], o: usize, le: bool) -> Option<u16> {
    d.get(o..o + 2).map(|b| if le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) })
}

fn u32_at(d: &[u8], o: usize, le: bool) -> Option<u32> {
    d.get(o..o + 4).map(|b| if le { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) } else { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) })
}

fn u64_at(d: &[u8], o: usize, le: bool) -> Option<u64> {
    d.get(o..o + 8).map(|b| {
        let a: [u8; 8] = b.try_into().unwrap();
        if le { u64::from_le_bytes(a) } else { u64::from_be_bytes(a) }
    })
}

/// Read the metadata of a file given its name (for the extension) and bytes (a prefix is enough for pictures).
pub fn read(name: &str, data: &[u8]) -> Vec<Item> {
    let mut out = Vec::new();
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    if data.starts_with(&[0xFF, 0xD8]) {
        jpeg(data, &mut out);
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        png(data, &mut out);
    } else if data.starts_with(b"II*\0") || data.starts_with(b"MM\0*") {
        image_kind(&mut out, "TIFF (or a camera raw file)");
        tiff(data, &mut out);
    } else if data.starts_with(b"GIF8") {
        gif(data, &mut out);
    } else if data.starts_with(b"BM") && ext == "bmp" {
        bmp(data, &mut out);
    } else if data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP") {
        webp(data, &mut out);
    } else if data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WAVE") {
        wav(data, &mut out);
    } else if data.starts_with(b"%PDF") {
        pdf_info(data, &mut out);
    } else if data.starts_with(b"PK\x03\x04") {
        zip_properties(data, &mut out);
    } else if Cfb::is_cfb(data) {
        ole_properties(data, &mut out);
    } else if data.starts_with(b"MZ") {
        pe(data, &mut out);
    } else if data.get(4..8) == Some(b"ftyp") || data.get(4..8) == Some(b"moov") {
        mp4(data, &mut out);
    } else if data.starts_with(b"ID3") || (ext == "mp3" && data.len() > 128) {
        mp3(data, &mut out);
    } else if data.starts_with(b"SQLite format 3\0") {
        sqlite(data, &mut out);
    }
    out
}

fn image_kind(out: &mut Vec<Item>, kind: &str) {
    item(out, "Image", "Format", kind);
}

// ---------------------------------------------------------------- TIFF / EXIF

const TYPE_SIZE: [usize; 13] = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8];

struct Tiff<'a> {
    d: &'a [u8],
    le: bool,
}

#[derive(Clone, Copy)]
struct Entry {
    tag: u16,
    typ: u16,
    count: u32,
    /// Where the value's bytes are.
    at: usize,
}

impl<'a> Tiff<'a> {
    fn new(d: &'a [u8]) -> Option<Self> {
        let le = match d.get(..2)? {
            b"II" => true,
            b"MM" => false,
            _ => return None,
        };
        (u16_at(d, 2, le)? == 42).then_some(Tiff { d, le })
    }

    fn ifd(&self, off: usize) -> Vec<Entry> {
        let Some(n) = u16_at(self.d, off, self.le) else { return Vec::new() };
        (0..n as usize)
            .filter_map(|i| {
                let e = off + 2 + 12 * i;
                let (tag, typ, count) = (u16_at(self.d, e, self.le)?, u16_at(self.d, e + 2, self.le)?, u32_at(self.d, e + 4, self.le)?);
                let size = *TYPE_SIZE.get(typ as usize)? * count as usize;
                let at = if size <= 4 { e + 8 } else { u32_at(self.d, e + 8, self.le)? as usize };
                (size > 0 && at.checked_add(size)? <= self.d.len()).then_some(Entry { tag, typ, count, at })
            })
            .collect()
    }

    fn next_ifd(&self, off: usize) -> Option<usize> {
        let n = u16_at(self.d, off, self.le)? as usize;
        u32_at(self.d, off + 2 + 12 * n, self.le).map(|v| v as usize).filter(|&v| v != 0)
    }

    fn text(&self, e: Entry) -> String {
        let len = (e.count as usize).min(512);
        let b = &self.d[e.at..e.at + len.min(self.d.len() - e.at)];
        String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or(b)).trim().to_string()
    }

    fn num(&self, e: Entry, i: usize) -> Option<f64> {
        let sz = TYPE_SIZE[e.typ as usize];
        let o = e.at + i * sz;
        Some(match e.typ {
            1 | 7 => *self.d.get(o)? as f64,
            6 => *self.d.get(o)? as i8 as f64,
            3 => u16_at(self.d, o, self.le)? as f64,
            8 => u16_at(self.d, o, self.le)? as i16 as f64,
            4 => u32_at(self.d, o, self.le)? as f64,
            9 => u32_at(self.d, o, self.le)? as i32 as f64,
            5 => {
                let (n, d) = (u32_at(self.d, o, self.le)? as f64, u32_at(self.d, o + 4, self.le)? as f64);
                if d == 0.0 { return None } else { n / d }
            }
            10 => {
                let (n, d) = (u32_at(self.d, o, self.le)? as i32 as f64, u32_at(self.d, o + 4, self.le)? as i32 as f64);
                if d == 0.0 { return None } else { n / d }
            }
            11 => f32::from_bits(u32_at(self.d, o, self.le)?) as f64,
            12 => f64::from_bits(u64_at(self.d, o, self.le)?),
            _ => return None,
        })
    }

    fn rational_text(&self, e: Entry) -> Option<(u32, u32)> {
        (e.typ == 5).then(|| (u32_at(self.d, e.at, self.le).unwrap_or(0), u32_at(self.d, e.at + 4, self.le).unwrap_or(1)))
    }
}

fn exif_date(s: &str) -> String {
    // "2019:10:23 09:28:58" -> "2019-10-23 09:28:58"
    let t = s.trim();
    if t.len() >= 19 && t.as_bytes()[4] == b':' && t.as_bytes()[7] == b':' {
        format!("{}-{}-{}{}", &t[..4], &t[5..7], &t[8..10], &t[10..])
    } else {
        t.to_string()
    }
}

fn gps_degrees(t: &Tiff, e: Entry) -> Option<f64> {
    (e.count >= 3).then_some(())?;
    let (d, m, s) = (t.num(e, 0)?, t.num(e, 1)?, t.num(e, 2)?);
    Some(d + m / 60.0 + s / 3600.0)
}

/// EXIF from a TIFF structure (also the payload of JPEG APP1, PNG eXIf and WebP EXIF).
fn tiff(d: &[u8], out: &mut Vec<Item>) {
    let Some(t) = Tiff::new(d) else { return };
    let Some(ifd0) = u32_at(d, 4, t.le).map(|v| v as usize) else { return };
    let entries = t.ifd(ifd0);
    let mut exif_ptr = None;
    let mut gps_ptr = None;
    for e in &entries {
        match e.tag {
            0x010E => item(out, "Camera", "Image description", t.text(*e)),
            0x010F => item(out, "Camera", "Make", t.text(*e)),
            0x0110 => item(out, "Camera", "Model", t.text(*e)),
            0x0112 => item(out, "Camera", "Orientation", t.num(*e, 0).map(|v| (v as u32).to_string()).unwrap_or_default()),
            0x0131 => item(out, "Camera", "Software", t.text(*e)),
            0x0132 => item(out, "Date", "File changed (EXIF DateTime)", exif_date(&t.text(*e))),
            0x013B => item(out, "Camera", "Artist", t.text(*e)),
            0x8298 => item(out, "Camera", "Copyright", t.text(*e)),
            0x0100 | 0x0101 => {}
            0x8769 => exif_ptr = t.num(*e, 0).map(|v| v as usize),
            0x8825 => gps_ptr = t.num(*e, 0).map(|v| v as usize),
            _ => {}
        }
    }
    let width = entries.iter().find(|e| e.tag == 0x0100).and_then(|e| t.num(*e, 0));
    let height = entries.iter().find(|e| e.tag == 0x0101).and_then(|e| t.num(*e, 0));
    if let (Some(w), Some(h)) = (width, height) {
        if !out.iter().any(|i| i.key == "Width") {
            item(out, "Image", "Width", format!("{}", w as u64));
            item(out, "Image", "Height", format!("{}", h as u64));
        }
    }
    if let Some(off) = exif_ptr {
        for e in t.ifd(off) {
            match e.tag {
                0x829A => {
                    if let Some((n, dn)) = t.rational_text(e).filter(|(_, d)| *d != 0) {
                        item(out, "Exposure", "Exposure time", if n < dn { format!("1/{} s", (dn as f64 / n.max(1) as f64).round()) } else { format!("{} s", n as f64 / dn as f64) });
                    }
                }
                0x829D => item(out, "Exposure", "F-number", t.num(e, 0).map(|v| format!("f/{v:.1}")).unwrap_or_default()),
                0x8827 => item(out, "Exposure", "ISO", t.num(e, 0).map(|v| format!("{}", v as u32)).unwrap_or_default()),
                0x9003 => item(out, "Date", "Taken (EXIF DateTimeOriginal)", exif_date(&t.text(e))),
                0x9004 => item(out, "Date", "Digitized (EXIF DateTimeDigitized)", exif_date(&t.text(e))),
                0x9010 => item(out, "Date", "Offset from UTC (file changed)", t.text(e)),
                0x9011 => item(out, "Date", "Offset from UTC (taken)", t.text(e)),
                0x9012 => item(out, "Date", "Offset from UTC (digitized)", t.text(e)),
                0x9204 => item(out, "Exposure", "Exposure bias (EV)", t.num(e, 0).map(|v| format!("{v:.2}")).unwrap_or_default()),
                0x9209 => item(out, "Exposure", "Flash", t.num(e, 0).map(|v| if (v as u32) & 1 == 1 { "fired".to_string() } else { "did not fire".to_string() }).unwrap_or_default()),
                0x920A => item(out, "Exposure", "Focal length", t.num(e, 0).map(|v| format!("{v:.1} mm")).unwrap_or_default()),
                0xA002 => item(out, "Image", "Width", t.num(e, 0).map(|v| format!("{}", v as u64)).unwrap_or_default()),
                0xA003 => item(out, "Image", "Height", t.num(e, 0).map(|v| format!("{}", v as u64)).unwrap_or_default()),
                0xA405 => item(out, "Exposure", "Focal length (35 mm)", t.num(e, 0).map(|v| format!("{} mm", v as u32)).unwrap_or_default()),
                0xA420 => item(out, "Camera", "Image unique ID", t.text(e)),
                0xA430 => item(out, "Camera", "Owner name", t.text(e)),
                0xA431 => item(out, "Camera", "Body serial number", t.text(e)),
                0xA433 => item(out, "Camera", "Lens make", t.text(e)),
                0xA434 => item(out, "Camera", "Lens model", t.text(e)),
                0xA435 => item(out, "Camera", "Lens serial number", t.text(e)),
                _ => {}
            }
        }
    }
    if let Some(off) = gps_ptr {
        let g = t.ifd(off);
        let find = |tag: u16| g.iter().find(|e| e.tag == tag).copied();
        let (mut lat, mut lon) = (None, None);
        if let (Some(r), Some(v)) = (find(1), find(2)) {
            lat = gps_degrees(&t, v).map(|d| if t.text(r).starts_with('S') { -d } else { d });
        }
        if let (Some(r), Some(v)) = (find(3), find(4)) {
            lon = gps_degrees(&t, v).map(|d| if t.text(r).starts_with('W') { -d } else { d });
        }
        if let (Some(la), Some(lo)) = (lat, lon) {
            item(out, "GPS", "Latitude", format!("{la:.6}"));
            item(out, "GPS", "Longitude", format!("{lo:.6}"));
            item(out, "GPS", "Position", format!("{la:.6}, {lo:.6}"));
        }
        if let Some(a) = find(6).and_then(|e| t.num(e, 0)) {
            let below = find(5).and_then(|e| t.num(e, 0)).is_some_and(|v| v as u32 == 1);
            item(out, "GPS", "Altitude", format!("{:.1} m{}", if below { -a } else { a }, if below { " (below sea level)" } else { "" }));
        }
        if let Some(e) = find(7).filter(|e| e.count >= 3) {
            if let (Some(h), Some(m), Some(s)) = (t.num(e, 0), t.num(e, 1), t.num(e, 2)) {
                let date = find(29).map(|e| exif_date(&t.text(e)).replace(' ', "")).unwrap_or_default();
                item(out, "GPS", "Time (UTC)", format!("{}{:02}:{:02}:{:02}", if date.is_empty() { String::new() } else { format!("{} ", date.replace(':', "-")) }, h as u32, m as u32, s as u32));
            }
        }
        if let Some(v) = find(13).and_then(|e| t.num(e, 0)) {
            let unit = find(12).map(|e| t.text(e)).unwrap_or_default();
            item(out, "GPS", "Speed", format!("{v:.1} {}", match unit.as_str() { "K" => "km/h", "M" => "mph", "N" => "knots", _ => "" }));
        }
        if let Some(v) = find(17).and_then(|e| t.num(e, 0)) {
            item(out, "GPS", "Direction", format!("{v:.1}\u{b0}"));
        }
    }
    if let Some(range) = exif_thumbnail_in_tiff(&t, ifd0) {
        item(out, "Image", "Embedded thumbnail", format!("{} bytes (a JPEG inside the EXIF data)", range.1 - range.0));
    }
}

fn exif_thumbnail_in_tiff(t: &Tiff, ifd0: usize) -> Option<(usize, usize)> {
    let ifd1 = t.next_ifd(ifd0)?;
    let e = t.ifd(ifd1);
    let off = e.iter().find(|x| x.tag == 0x0201).and_then(|x| t.num(*x, 0))? as usize;
    let len = e.iter().find(|x| x.tag == 0x0202).and_then(|x| t.num(*x, 0))? as usize;
    (len > 0 && off + len <= t.d.len()).then_some((off, off + len))
}

/// The byte range of the JPEG thumbnail stored in a JPEG's EXIF data, if there is one.
pub fn exif_thumbnail(data: &[u8]) -> Option<(usize, usize)> {
    let (tiff_start, tiff_end) = jpeg_exif_range(data)?;
    let t = Tiff::new(&data[tiff_start..tiff_end])?;
    let ifd0 = u32_at(t.d, 4, t.le)? as usize;
    exif_thumbnail_in_tiff(&t, ifd0).map(|(a, b)| (a + tiff_start, b + tiff_start))
}

/// Where the TIFF data of the Exif segment of a JPEG lies.
fn jpeg_exif_range(d: &[u8]) -> Option<(usize, usize)> {
    let mut p = 2;
    while p + 4 <= d.len() && d[p] == 0xFF {
        let marker = d[p + 1];
        if marker == 0xD8 || (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            p += 2;
            continue;
        }
        if marker == 0xDA || marker == 0xD9 {
            break;
        }
        let len = u16_at(d, p + 2, false)? as usize;
        if marker == 0xE1 && d.get(p + 4..p + 10) == Some(b"Exif\0\0") {
            return Some((p + 10, (p + 2 + len).min(d.len())));
        }
        p += 2 + len;
    }
    None
}

// ---------------------------------------------------------------- images

fn jpeg(d: &[u8], out: &mut Vec<Item>) {
    image_kind(out, "JPEG");
    let mut p = 2;
    while p + 4 <= d.len() && d[p] == 0xFF {
        let marker = d[p + 1];
        if marker == 0xD8 || (0xD0..=0xD7).contains(&marker) || marker == 0x01 || marker == 0xFF {
            p += if marker == 0xFF { 1 } else { 2 };
            continue;
        }
        if marker == 0xDA || marker == 0xD9 {
            break;
        }
        let Some(len) = u16_at(d, p + 2, false).map(|l| l as usize) else { break };
        let seg = d.get(p + 4..(p + 2 + len).min(d.len())).unwrap_or(&[]);
        match marker {
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
                if seg.len() >= 6 {
                    item(out, "Image", "Height", u16_at(seg, 1, false).unwrap_or(0).to_string());
                    item(out, "Image", "Width", u16_at(seg, 3, false).unwrap_or(0).to_string());
                    item(out, "Image", "Bits per component", seg[0].to_string());
                    item(out, "Image", "Components", seg[5].to_string());
                    item(out, "Image", "Encoding", if marker == 0xC2 { "progressive" } else { "baseline" });
                }
            }
            0xE0 if seg.starts_with(b"JFIF\0") && seg.len() >= 14 => {
                let unit = seg[7];
                let (x, y) = (u16_at(seg, 8, false).unwrap_or(0), u16_at(seg, 10, false).unwrap_or(0));
                if unit == 1 {
                    item(out, "Image", "Resolution", format!("{x} x {y} dpi"));
                } else if unit == 2 {
                    item(out, "Image", "Resolution", format!("{x} x {y} dots per cm"));
                }
            }
            0xE1 if seg.starts_with(b"Exif\0\0") => tiff(&seg[6..], out),
            0xE1 if seg.starts_with(b"http://ns.adobe.com/xap/1.0/\0") => xmp(&seg[29..], out),
            0xFE => item(out, "Image", "Comment", String::from_utf8_lossy(seg)),
            _ => {}
        }
        p += 2 + len;
    }
}

/// The few XMP fields that matter: creating tool and dates.
fn xmp(d: &[u8], out: &mut Vec<Item>) {
    let s = String::from_utf8_lossy(&d[..d.len().min(65_536)]);
    for (tag, key) in [("xmp:CreatorTool", "Creator tool (XMP)"), ("xmp:CreateDate", "Created (XMP)"), ("xmp:ModifyDate", "Modified (XMP)"), ("photoshop:DateCreated", "Date created (XMP)"), ("dc:creator", "Creator (XMP)")] {
        for pat in [format!("{tag}=\""), format!("<{tag}>")] {
            if let Some(a) = s.find(&pat) {
                let rest = &s[a + pat.len()..];
                let end = rest.find(['"', '<']).unwrap_or(rest.len());
                let v = rest[..end].trim();
                if !v.is_empty() {
                    item(out, "XMP", key, v);
                    break;
                }
            }
        }
    }
}

fn png(d: &[u8], out: &mut Vec<Item>) {
    image_kind(out, "PNG");
    let mut p = 8;
    while p + 12 <= d.len() {
        let len = u32_at(d, p, false).unwrap_or(0) as usize;
        let ty = &d[p + 4..p + 8];
        let body = d.get(p + 8..p + 8 + len).unwrap_or(&[]);
        match ty {
            b"IHDR" if body.len() >= 13 => {
                item(out, "Image", "Width", u32_at(body, 0, false).unwrap_or(0).to_string());
                item(out, "Image", "Height", u32_at(body, 4, false).unwrap_or(0).to_string());
                item(out, "Image", "Bit depth", body[8].to_string());
                item(out, "Image", "Colour type", match body[9] { 0 => "greyscale", 2 => "RGB", 3 => "palette", 4 => "greyscale + alpha", 6 => "RGBA", _ => "?" });
                item(out, "Image", "Interlaced", if body[12] == 1 { "yes" } else { "no" });
            }
            b"pHYs" if body.len() >= 9 && body[8] == 1 => {
                let (x, y) = (u32_at(body, 0, false).unwrap_or(0) as f64 * 0.0254, u32_at(body, 4, false).unwrap_or(0) as f64 * 0.0254);
                item(out, "Image", "Resolution", format!("{x:.0} x {y:.0} dpi"));
            }
            b"tIME" if body.len() >= 7 => item(out, "Date", "Last modified (PNG tIME)", format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", u16_at(body, 0, false).unwrap_or(0), body[2], body[3], body[4], body[5], body[6])),
            b"tEXt" => {
                if let Some(z) = body.iter().position(|&c| c == 0) {
                    item(out, "Text", &String::from_utf8_lossy(&body[..z]), cp1252_lossy(&body[z + 1..]));
                }
            }
            b"iTXt" => {
                if let Some(z) = body.iter().position(|&c| c == 0) {
                    // keyword, compression flag, method, language, translated keyword, text
                    let rest = &body[z + 1..];
                    if rest.len() > 2 && rest[0] == 0 {
                        let mut parts = rest[2..].splitn(3, |&c| c == 0);
                        let _ = (parts.next(), parts.next());
                        if let Some(t) = parts.next() {
                            item(out, "Text", &String::from_utf8_lossy(&body[..z]), String::from_utf8_lossy(t));
                        }
                    }
                }
            }
            b"eXIf" => tiff(body, out),
            b"IDAT" | b"IEND" => break,
            _ => {}
        }
        p += 12 + len;
    }
}

fn cp1252_lossy(b: &[u8]) -> String {
    crate::text::cp1252(b)
}

fn gif(d: &[u8], out: &mut Vec<Item>) {
    image_kind(out, &format!("GIF ({})", String::from_utf8_lossy(&d[..d.len().min(6)])));
    if d.len() >= 10 {
        item(out, "Image", "Width", u16_at(d, 6, true).unwrap_or(0).to_string());
        item(out, "Image", "Height", u16_at(d, 8, true).unwrap_or(0).to_string());
    }
    // Frames: image descriptors (0x2C) outside extension blocks are counted by walking the blocks.
    let mut p = 13 + if d.get(10).is_some_and(|f| f & 0x80 != 0) { 3 * (1usize << ((d[10] & 7) + 1)) } else { 0 };
    let mut frames = 0;
    while p < d.len() {
        match d[p] {
            0x21 => {
                if d.get(p + 1) == Some(&0xFE) {
                    // comment extension
                    let mut q = p + 2;
                    let mut text = Vec::new();
                    while let Some(&n) = d.get(q) {
                        if n == 0 {
                            break;
                        }
                        text.extend_from_slice(d.get(q + 1..q + 1 + n as usize).unwrap_or(&[]));
                        q += 1 + n as usize;
                    }
                    item(out, "Image", "Comment", String::from_utf8_lossy(&text));
                }
                p += 2;
                while let Some(&n) = d.get(p) {
                    p += 1 + n as usize;
                    if n == 0 {
                        break;
                    }
                }
            }
            0x2C => {
                frames += 1;
                let packed = d.get(p + 9).copied().unwrap_or(0);
                p += 10 + if packed & 0x80 != 0 { 3 * (1usize << ((packed & 7) + 1)) } else { 0 } + 1;
                while let Some(&n) = d.get(p) {
                    p += 1 + n as usize;
                    if n == 0 {
                        break;
                    }
                }
            }
            0x3B => break,
            _ => break,
        }
    }
    if frames > 0 {
        item(out, "Image", "Frames", frames.to_string());
    }
}

fn bmp(d: &[u8], out: &mut Vec<Item>) {
    image_kind(out, "BMP");
    if d.len() >= 30 {
        item(out, "Image", "Width", (u32_at(d, 18, true).unwrap_or(0) as i32).to_string());
        item(out, "Image", "Height", (u32_at(d, 22, true).unwrap_or(0) as i32).abs().to_string());
        item(out, "Image", "Bits per pixel", u16_at(d, 28, true).unwrap_or(0).to_string());
    }
}

fn webp(d: &[u8], out: &mut Vec<Item>) {
    image_kind(out, "WebP");
    let mut p = 12;
    while p + 8 <= d.len() {
        let ty = &d[p..p + 4];
        let len = u32_at(d, p + 4, true).unwrap_or(0) as usize;
        let body = d.get(p + 8..p + 8 + len).unwrap_or(&[]);
        match ty {
            b"VP8X" if body.len() >= 10 => {
                item(out, "Image", "Width", (1 + (body[4] as u32 | (body[5] as u32) << 8 | (body[6] as u32) << 16)).to_string());
                item(out, "Image", "Height", (1 + (body[7] as u32 | (body[8] as u32) << 8 | (body[9] as u32) << 16)).to_string());
            }
            b"VP8 " if body.len() >= 10 && body[3..6] == [0x9D, 0x01, 0x2A] && !out.iter().any(|i| i.key == "Width") => {
                item(out, "Image", "Width", (u16_at(body, 6, true).unwrap_or(0) & 0x3FFF).to_string());
                item(out, "Image", "Height", (u16_at(body, 8, true).unwrap_or(0) & 0x3FFF).to_string());
            }
            b"VP8L" if body.len() >= 5 && body[0] == 0x2F && !out.iter().any(|i| i.key == "Width") => {
                let bits = u32_at(body, 1, true).unwrap_or(0);
                item(out, "Image", "Width", ((bits & 0x3FFF) + 1).to_string());
                item(out, "Image", "Height", (((bits >> 14) & 0x3FFF) + 1).to_string());
            }
            b"EXIF" => tiff(body.strip_prefix(b"Exif\0\0").unwrap_or(body), out),
            _ => {}
        }
        p += 8 + len + (len & 1);
    }
}

// ---------------------------------------------------------------- audio

fn wav(d: &[u8], out: &mut Vec<Item>) {
    item(out, "Audio", "Format", "WAV");
    let (mut p, mut byte_rate, mut data_len) = (12, 0u32, None);
    while p + 8 <= d.len() {
        let ty = &d[p..p + 4];
        let len = u32_at(d, p + 4, true).unwrap_or(0) as usize;
        if ty == b"fmt " && len >= 16 {
            let b = &d[p + 8..];
            item(out, "Audio", "Encoding", match u16_at(b, 0, true) { Some(1) => "PCM".to_string(), Some(3) => "IEEE float".to_string(), Some(0xFFFE) => "extensible".to_string(), Some(n) => format!("format {n}"), None => String::new() });
            item(out, "Audio", "Channels", u16_at(b, 2, true).unwrap_or(0).to_string());
            item(out, "Audio", "Sample rate", format!("{} Hz", u32_at(b, 4, true).unwrap_or(0)));
            byte_rate = u32_at(b, 8, true).unwrap_or(0);
            item(out, "Audio", "Bits per sample", u16_at(b, 14, true).unwrap_or(0).to_string());
        } else if ty == b"data" {
            data_len = Some(len.min(d.len().saturating_sub(p + 8)).max(len));
        } else if ty == b"LIST" && d.get(p + 8..p + 12) == Some(b"INFO") {
            let mut q = p + 12;
            while q + 8 <= (p + 8 + len).min(d.len()) {
                let (k, l) = (&d[q..q + 4], u32_at(d, q + 4, true).unwrap_or(0) as usize);
                let key = match k { b"INAM" => "Title", b"IART" => "Artist", b"IPRD" => "Album", b"ICMT" => "Comment", b"ICRD" => "Date", b"ISFT" => "Software", _ => "" };
                if !key.is_empty() {
                    item(out, "Audio", key, cp1252_lossy(d.get(q + 8..q + 8 + l).unwrap_or(&[])).trim_end_matches('\0'));
                }
                q += 8 + l + (l & 1);
            }
        }
        p += 8 + len + (len & 1);
    }
    if let (Some(n), true) = (data_len, byte_rate > 0) {
        item(out, "Audio", "Duration", format!("{:.2} s", n as f64 / byte_rate as f64));
    }
}

fn syncsafe(b: &[u8]) -> usize {
    b.iter().take(4).fold(0usize, |a, &x| (a << 7) | (x & 0x7F) as usize)
}

fn id3_text(b: &[u8]) -> String {
    let (enc, body) = (b.first().copied().unwrap_or(0), b.get(1..).unwrap_or(&[]));
    let s = match enc {
        1 | 2 => {
            let (bytes, le) = match body {
                [0xFF, 0xFE, rest @ ..] => (rest, true),
                [0xFE, 0xFF, rest @ ..] => (rest, false),
                _ => (body, enc == 1),
            };
            crate::text::utf16(bytes, le)
        }
        3 => String::from_utf8_lossy(body).into_owned(),
        _ => cp1252_lossy(body),
    };
    s.trim_end_matches('\0').replace('\0', " / ")
}

fn mp3(d: &[u8], out: &mut Vec<Item>) {
    item(out, "Audio", "Format", "MP3");
    let mut audio_start = 0;
    if d.starts_with(b"ID3") && d.len() >= 10 {
        let (ver, size) = (d[3], syncsafe(&d[6..10]));
        audio_start = 10 + size;
        let end = audio_start.min(d.len());
        let mut p = 10;
        while p + 10 <= end {
            let id = &d[p..p + 4];
            if id[0] == 0 {
                break;
            }
            let fsize = if ver == 4 { syncsafe(&d[p + 4..p + 8]) } else { u32_at(d, p + 4, false).unwrap_or(0) as usize };
            let body = d.get(p + 10..(p + 10 + fsize).min(end)).unwrap_or(&[]);
            let key = match id {
                b"TIT2" => "Title", b"TPE1" => "Artist", b"TALB" => "Album", b"TYER" | b"TDRC" => "Year", b"TRCK" => "Track", b"TCON" => "Genre", b"TPE2" => "Album artist", b"TCOM" => "Composer", b"TENC" => "Encoded by", b"TSSE" => "Encoder",
                b"COMM" => "Comment", b"TXXX" => "Custom text", _ => "",
            };
            if !key.is_empty() {
                let v = if id == b"COMM" && body.len() > 4 { id3_text(&[&body[..1], &body[4..]].concat()) } else { id3_text(body) };
                item(out, "Audio", key, v);
            }
            p += 10 + fsize;
        }
        item(out, "Audio", "ID3 version", format!("2.{ver}"));
    }
    if d.len() >= 128 && &d[d.len() - 128..d.len() - 125] == b"TAG" {
        let t = &d[d.len() - 125..];
        let field = |a: usize, b: usize| cp1252_lossy(&t[a..b]).trim_end_matches(['\0', ' ']).to_string();
        for (k, v) in [("Title (ID3v1)", field(0, 30)), ("Artist (ID3v1)", field(30, 60)), ("Album (ID3v1)", field(60, 90)), ("Year (ID3v1)", field(90, 94))] {
            item(out, "Audio", k, v);
        }
    }
    // The first frame header gives bitrate and sample rate; for constant bit rate files the duration follows.
    let mut p = audio_start;
    while p + 4 <= d.len().min(audio_start + 65_536) {
        if d[p] == 0xFF && d[p + 1] & 0xE0 == 0xE0 {
            let (v, l, br_i, sr_i) = ((d[p + 1] >> 3) & 3, (d[p + 1] >> 1) & 3, (d[p + 2] >> 4) as usize, ((d[p + 2] >> 2) & 3) as usize);
            if v != 1 && l != 0 && br_i != 0 && br_i != 15 && sr_i != 3 {
                const BR_V1_L3: [u32; 16] = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0];
                const BR_V2_L3: [u32; 16] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0];
                const SR_V1: [u32; 3] = [44100, 48000, 32000];
                let kbps = if v == 3 && l == 1 { BR_V1_L3[br_i] } else if v != 3 && l == 1 { BR_V2_L3[br_i] } else { 0 };
                if kbps > 0 {
                    let sr = SR_V1[sr_i] / if v == 3 { 1 } else if v == 2 { 2 } else { 4 };
                    item(out, "Audio", "Bit rate (first frame)", format!("{kbps} kbps"));
                    item(out, "Audio", "Sample rate", format!("{sr} Hz"));
                    let bytes = d.len().saturating_sub(audio_start) as f64;
                    item(out, "Audio", "Duration (estimate, constant bit rate)", format!("{:.1} s", bytes * 8.0 / (kbps as f64 * 1000.0)));
                }
                break;
            }
        }
        p += 1;
    }
}

// ---------------------------------------------------------------- video

const MAC_EPOCH_DIFF: i64 = 2_082_844_800; // 1904-01-01 to 1970-01-01

fn mac_time(t: u64) -> String {
    if t == 0 {
        return String::new();
    }
    let unix = t as i64 - MAC_EPOCH_DIFF;
    format_time(unix)
}

pub(crate) fn format_time(unix: i64) -> String {
    // Civil date from days since 1970-01-01 (Hinnant).
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", secs / 3600, (secs / 60) % 60, secs % 60)
}

fn mp4(d: &[u8], out: &mut Vec<Item>) {
    let mut found_ftyp = false;
    fn walk(d: &[u8], start: usize, end: usize, depth: usize, out: &mut Vec<Item>, found_ftyp: &mut bool, track: &mut usize) {
        let mut p = start;
        while p + 8 <= end {
            let mut size = u32_at(d, p, false).unwrap_or(0) as u64;
            let ty = &d[p + 4..p + 8];
            let mut hdr = 8;
            if size == 1 {
                size = u64_at(d, p + 8, false).unwrap_or(0);
                hdr = 16;
            } else if size == 0 {
                size = (end - p) as u64;
            }
            if size < hdr as u64 {
                break;
            }
            let body_start = p + hdr;
            let body_end = (p as u64 + size).min(end as u64) as usize;
            match ty {
                b"ftyp" if body_start + 4 <= body_end => {
                    *found_ftyp = true;
                    item(out, "Media", "Brand", String::from_utf8_lossy(&d[body_start..body_start + 4]));
                }
                b"moov" | b"trak" | b"mdia" | b"udta" | b"minf" if depth < 6 => {
                    if ty == b"trak" {
                        *track += 1;
                    }
                    walk(d, body_start, body_end, depth + 1, out, found_ftyp, track);
                }
                b"mvhd" if body_end > body_start => {
                    let v = d[body_start];
                    let (c, m, ts, dur) = if v == 1 {
                        (u64_at(d, body_start + 4, false), u64_at(d, body_start + 12, false), u32_at(d, body_start + 20, false), u64_at(d, body_start + 24, false))
                    } else {
                        (u32_at(d, body_start + 4, false).map(u64::from), u32_at(d, body_start + 8, false).map(u64::from), u32_at(d, body_start + 12, false), u32_at(d, body_start + 16, false).map(u64::from))
                    };
                    if let Some(c) = c {
                        item(out, "Date", "Created (movie header, UTC)", mac_time(c));
                    }
                    if let Some(m) = m {
                        item(out, "Date", "Modified (movie header, UTC)", mac_time(m));
                    }
                    if let (Some(ts), Some(dur)) = (ts, dur) {
                        if ts > 0 {
                            item(out, "Media", "Duration", format!("{:.2} s", dur as f64 / ts as f64));
                        }
                    }
                }
                b"tkhd" if body_end > body_start + 80 => {
                    let v = d[body_start];
                    let o = body_start + if v == 1 { 88 } else { 76 };
                    if let (Some(w), Some(h)) = (u32_at(d, o, false), u32_at(d, o + 4, false)) {
                        if w >> 16 > 0 && h >> 16 > 0 {
                            item(out, "Media", &format!("Video track {track} size"), format!("{} x {}", w >> 16, h >> 16));
                        }
                    }
                }
                b"mdhd" if body_end >= body_start + 22 => {
                    let v = d[body_start];
                    let lang = u16_at(d, body_start + if v == 1 { 32 } else { 20 }, false).unwrap_or(0);
                    if lang != 0 && lang != 0x7FFF {
                        let l: String = [(lang >> 10) & 31, (lang >> 5) & 31, lang & 31].iter().map(|&c| char::from_u32(c as u32 + 0x60).unwrap_or('?')).collect();
                        item(out, "Media", &format!("Track {track} language"), l);
                    }
                }
                b"\xA9xyz" if body_end > body_start + 4 => {
                    // ISO 6709 location, e.g. +34.0522-118.2437/
                    let n = u16_at(d, body_start, false).unwrap_or(0) as usize;
                    item(out, "GPS", "Location (movie)", String::from_utf8_lossy(d.get(body_start + 4..(body_start + 4 + n).min(body_end)).unwrap_or(&[])));
                }
                b"meta" if depth < 6 => walk(d, body_start + 4, body_end, depth + 1, out, found_ftyp, track),
                b"ilst" if depth < 8 => walk(d, body_start, body_end, depth + 1, out, found_ftyp, track),
                b"\xA9nam" | b"\xA9ART" | b"\xA9alb" | b"\xA9day" | b"\xA9too" | b"\xA9cmt" | b"\xA9gen" | b"\xA9wrt" => {
                    // a 'data' box inside: size, 'data', 8 bytes of flags
                    if body_end > body_start + 16 && d.get(body_start + 4..body_start + 8) == Some(b"data") {
                        let key = match ty { b"\xA9nam" => "Title", b"\xA9ART" => "Artist", b"\xA9alb" => "Album", b"\xA9day" => "Year", b"\xA9too" => "Encoder", b"\xA9cmt" => "Comment", b"\xA9gen" => "Genre", _ => "Composer" };
                        item(out, "Media", key, String::from_utf8_lossy(&d[body_start + 16..body_end]));
                    }
                }
                _ => {}
            }
            p = body_end.max(p + 8);
        }
    }
    let mut track = 0;
    walk(d, 0, d.len(), 0, out, &mut found_ftyp, &mut track);
}

// ---------------------------------------------------------------- documents

fn xml_field(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let a = xml.find(&open)?;
    let rest = &xml[a + open.len()..];
    let gt = rest.find('>')?;
    if rest[..gt].ends_with('/') {
        return None;
    }
    let body = &rest[gt + 1..];
    let end = body.find("</")?;
    let v = &body[..end];
    Some(archive::xml_text(v.as_bytes()).trim().to_string()).filter(|v| !v.is_empty())
}

fn zip_properties(d: &[u8], out: &mut Vec<Item>) {
    let Some(entries) = archive::zip_entries(d) else { return };
    let read = |name: &str| -> Option<String> {
        let e = entries.iter().find(|e| e.name.eq_ignore_ascii_case(name))?;
        archive::zip_read(d, e, 4 << 20).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
    };
    let mut office = false;
    if let Some(core) = read("docProps/core.xml") {
        office = true;
        for (tag, key) in [
            ("dc:title", "Title"), ("dc:subject", "Subject"), ("dc:creator", "Author"), ("cp:keywords", "Keywords"), ("dc:description", "Comments"), ("cp:lastModifiedBy", "Last saved by"), ("cp:revision", "Revision"),
            ("dcterms:created", "Created"), ("dcterms:modified", "Modified"), ("cp:lastPrinted", "Last printed"), ("cp:category", "Category"), ("cp:contentStatus", "Status"),
        ] {
            if let Some(v) = xml_field(&core, tag) {
                item(out, if key.starts_with("Cre") || key.starts_with("Mod") || key.starts_with("Last p") { "Date" } else { "Document" }, key, v);
            }
        }
    }
    if let Some(app) = read("docProps/app.xml") {
        office = true;
        for (tag, key) in [("Application", "Application"), ("AppVersion", "Application version"), ("Company", "Company"), ("Manager", "Manager"), ("Template", "Template"), ("TotalTime", "Total editing time (min)"), ("Pages", "Pages"), ("Words", "Words"), ("Characters", "Characters"), ("Slides", "Slides"), ("Notes", "Notes"), ("HiddenSlides", "Hidden slides"), ("DocSecurity", "Document security")] {
            if let Some(v) = xml_field(&app, tag) {
                item(out, "Document", key, v);
            }
        }
    }
    if let Some(meta) = read("meta.xml") {
        office = true;
        for (tag, key, group) in [("dc:title", "Title", "Document"), ("dc:subject", "Subject", "Document"), ("dc:creator", "Last saved by", "Document"), ("meta:initial-creator", "Author", "Document"), ("meta:creation-date", "Created", "Date"), ("dc:date", "Modified", "Date"), ("meta:generator", "Application", "Document"), ("meta:keyword", "Keywords", "Document"), ("meta:editing-duration", "Editing duration", "Document")] {
            if let Some(v) = xml_field(&meta, tag) {
                item(out, group, key, v);
            }
        }
    }
    let kind = if entries.iter().any(|e| e.name == "word/document.xml") {
        "Word document (docx)"
    } else if entries.iter().any(|e| e.name == "xl/workbook.xml") {
        "Excel workbook (xlsx)"
    } else if entries.iter().any(|e| e.name.starts_with("ppt/slides/")) {
        "PowerPoint presentation (pptx)"
    } else if entries.iter().any(|e| e.name == "mimetype") {
        "OpenDocument file"
    } else if entries.iter().any(|e| e.name == "AndroidManifest.xml") || entries.iter().any(|e| e.name == "META-INF/MANIFEST.MF") {
        "Java or Android package"
    } else {
        "ZIP archive"
    };
    item(out, "Document", "Type", kind);
    item(out, "Document", if office { "Parts" } else { "Entries" }, entries.iter().filter(|e| !e.is_dir()).count().to_string());
}

fn filetime_text(ft: u64) -> String {
    if ft == 0 {
        return String::new();
    }
    format_time((ft / 10_000_000) as i64 - 11_644_473_600)
}

fn ole_properties(d: &[u8], out: &mut Vec<Item>) {
    let Some(cfb) = Cfb::parse(d) else { return };
    let streams = cfb.streams();
    let kind = if streams.iter().any(|(p, _)| p == "WordDocument") {
        "Word 97-2003 document"
    } else if streams.iter().any(|(p, _)| p == "Workbook" || p == "Book") {
        "Excel 97-2003 workbook"
    } else if streams.iter().any(|(p, _)| p == "PowerPoint Document") {
        "PowerPoint 97-2003 presentation"
    } else if streams.iter().any(|(p, _)| p.starts_with("__substg1.0_")) {
        "Outlook message"
    } else if streams.iter().any(|(p, _)| p == "EncryptedPackage") {
        "Encrypted Office document (password protected)"
    } else {
        "OLE2 compound file"
    };
    item(out, "Document", "Type", kind);
    for (name, group) in [("\u{5}SummaryInformation", 0), ("\u{5}DocumentSummaryInformation", 1)] {
        if let Some(b) = cfb.read_path(name) {
            property_set(&b, group, out);
        }
    }
}

/// An OLE property set stream (the first section).
fn property_set(b: &[u8], which: u8, out: &mut Vec<Item>) {
    let Some(off) = u32_at(b, 44, true).map(|v| v as usize) else { return };
    let (Some(n), Some(sec_size)) = (u32_at(b, off + 4, true), u32_at(b, off, true)) else { return };
    let _ = sec_size;
    let mut codepage = 1252u32;
    let value_at = |o: usize| -> Option<(u32, usize)> { Some((u32_at(b, off + o, true)?, off + o + 4)) };
    let mut props = Vec::new();
    for i in 0..n.min(200) as usize {
        let (Some(id), Some(vo)) = (u32_at(b, off + 8 + 8 * i, true), u32_at(b, off + 12 + 8 * i, true)) else { break };
        props.push((id, vo as usize));
    }
    if let Some(&(_, vo)) = props.iter().find(|p| p.0 == 1) {
        if let Some((_, at)) = value_at(vo) {
            codepage = u16_at(b, at, true).unwrap_or(1252) as u32;
        }
    }
    for (id, vo) in props {
        let Some((vt, at)) = value_at(vo) else { continue };
        let text = match vt & 0xFFF {
            30 => {
                let len = u32_at(b, at, true).unwrap_or(0) as usize;
                let raw = b.get(at + 4..at + 4 + len.min(4096)).unwrap_or(&[]);
                let raw = raw.split(|&c| c == 0).next().unwrap_or(raw);
                if codepage == 65001 { String::from_utf8_lossy(raw).into_owned() } else { cp1252_lossy(raw) }
            }
            31 => {
                let len = u32_at(b, at, true).unwrap_or(0) as usize;
                crate::text::utf16(b.get(at + 4..at + 4 + (len * 2).min(8192)).unwrap_or(&[]), true).trim_end_matches('\0').to_string()
            }
            64 => filetime_text(u64_at(b, at, true).unwrap_or(0)),
            3 => u32_at(b, at, true).map(|v| (v as i32).to_string()).unwrap_or_default(),
            2 => u16_at(b, at, true).map(|v| (v as i16).to_string()).unwrap_or_default(),
            _ => continue,
        };
        let (group, key): (&'static str, &str) = match (which, id) {
            (0, 2) => ("Document", "Title"),
            (0, 3) => ("Document", "Subject"),
            (0, 4) => ("Document", "Author"),
            (0, 5) => ("Document", "Keywords"),
            (0, 6) => ("Document", "Comments"),
            (0, 7) => ("Document", "Template"),
            (0, 8) => ("Document", "Last saved by"),
            (0, 9) => ("Document", "Revision"),
            (0, 10) => ("Document", "Total editing time (100 ns units)"),
            (0, 11) => ("Date", "Last printed"),
            (0, 12) => ("Date", "Created"),
            (0, 13) => ("Date", "Last saved"),
            (0, 14) => ("Document", "Pages"),
            (0, 15) => ("Document", "Words"),
            (0, 16) => ("Document", "Characters"),
            (0, 18) => ("Document", "Application"),
            (0, 19) => ("Document", "Security"),
            (1, 14) => ("Document", "Manager"),
            (1, 15) => ("Document", "Company"),
            _ => continue,
        };
        item(out, group, key, text);
    }
}

fn pdf_info(d: &[u8], out: &mut Vec<Item>) {
    item(out, "Document", "Type", format!("PDF {}", String::from_utf8_lossy(&d[5.min(d.len())..8.min(d.len())]).trim()));
    for (k, v) in crate::pdf::info(d) {
        let (group, key) = match k.as_str() {
            "CreationDate" => ("Date", "Created"),
            "ModDate" => ("Date", "Modified"),
            "Title" | "Author" | "Subject" | "Keywords" | "Creator" | "Producer" | "Trapped" => ("Document", k.as_str()),
            "Pages" => ("Document", "Pages"),
            "Encrypted" => ("Document", "Encrypted"),
            _ => continue,
        };
        item(out, group, key, v);
    }
}

// ---------------------------------------------------------------- programs

fn pe(d: &[u8], out: &mut Vec<Item>) {
    let Some(pe) = u32_at(d, 0x3C, true).map(|v| v as usize) else { return };
    if d.get(pe..pe + 4) != Some(b"PE\0\0") {
        return;
    }
    let machine = u16_at(d, pe + 4, true).unwrap_or(0);
    let nsec = u16_at(d, pe + 6, true).unwrap_or(0) as usize;
    let stamp = u32_at(d, pe + 8, true).unwrap_or(0);
    let chars = u16_at(d, pe + 22, true).unwrap_or(0);
    let opt_size = u16_at(d, pe + 20, true).unwrap_or(0) as usize;
    item(out, "Program", "Machine", match machine { 0x14C => "x86", 0x8664 => "x64", 0x1C0 | 0x1C4 => "ARM", 0xAA64 => "ARM64", 0x200 => "Itanium", _ => "other" });
    item(out, "Program", "Kind", if chars & 0x2000 != 0 { "DLL" } else if chars & 0x0002 != 0 { "executable" } else { "object" });
    if stamp != 0 {
        // A time stamp that is not a real date (reproducible builds hash the file instead) is still shown, marked.
        item(out, "Date", "Compiled (PE time stamp, UTC)", format!("{}{}", format_time(stamp as i64), if (1_000_000_000..2_300_000_000).contains(&stamp) { "" } else { "  (not a believable date: reproducible build?)" }));
    }
    item(out, "Program", "Sections", nsec.to_string());
    let opt = pe + 24;
    let magic = u16_at(d, opt, true).unwrap_or(0);
    let plus = magic == 0x20B;
    item(out, "Program", "Format", if plus { "PE32+ (64-bit)" } else { "PE32 (32-bit)" });
    item(out, "Program", "Linker version", format!("{}.{}", d.get(opt + 2).copied().unwrap_or(0), d.get(opt + 3).copied().unwrap_or(0)));
    item(out, "Program", "Entry point", format!("{:#X}", u32_at(d, opt + 16, true).unwrap_or(0)));
    let (img_base, ver_at) = if plus { (u64_at(d, opt + 24, true).unwrap_or(0), opt + 40) } else { (u32_at(d, opt + 28, true).unwrap_or(0) as u64, opt + 40) };
    item(out, "Program", "Image base", format!("{img_base:#X}"));
    item(out, "Program", "Required OS version", format!("{}.{}", u16_at(d, ver_at, true).unwrap_or(0), u16_at(d, ver_at + 2, true).unwrap_or(0)));
    let sub = u16_at(d, opt + 68, true).unwrap_or(0);
    item(out, "Program", "Subsystem", match sub { 1 => "native", 2 => "Windows GUI", 3 => "Windows console", 9 => "Windows CE", 10 => "EFI application", 14 => "Xbox", _ => "other" });
    item(out, "Program", "Checksum", format!("{:#X}", u32_at(d, opt + 64, true).unwrap_or(0)));
    let dd = opt + if plus { 112 } else { 96 };
    let dir = |i: usize| -> (u32, u32) { (u32_at(d, dd + 8 * i, true).unwrap_or(0), u32_at(d, dd + 8 * i + 4, true).unwrap_or(0)) };
    let (cert_off, cert_len) = dir(4);
    if cert_len > 0 {
        item(out, "Program", "Digital signature", format!("present ({cert_len} bytes at file offset {cert_off:#X}; not verified)"));
    } else {
        item(out, "Program", "Digital signature", "none");
    }
    if dir(14).0 != 0 {
        item(out, "Program", ".NET (CLR) header", "present");
    }
    // Sections, for turning a resource's address into a file offset.
    let sec_at = opt + opt_size;
    let secs: Vec<(u32, u32, u32, u32)> = (0..nsec.min(96))
        .filter_map(|i| {
            let o = sec_at + 40 * i;
            Some((u32_at(d, o + 12, true)?, u32_at(d, o + 8, true)?.max(u32_at(d, o + 16, true)?), u32_at(d, o + 20, true)?, u32_at(d, o + 16, true)?))
        })
        .collect();
    let rva_to_off = |rva: u32| -> Option<usize> { secs.iter().find(|s| rva >= s.0 && rva < s.0 + s.1).map(|s| (rva - s.0 + s.2) as usize) };
    let (res_rva, _res_size) = dir(2);
    if let Some(res) = rva_to_off(res_rva).filter(|_| res_rva != 0) {
        if let Some(vi) = find_version_resource(d, res, &rva_to_off) {
            version_info(&vi, out);
        }
    }
}

/// Walk the resource tree to the VS_VERSION_INFO data (type 16).
fn find_version_resource(d: &[u8], root: usize, rva_to_off: &dyn Fn(u32) -> Option<usize>) -> Option<Vec<u8>> {
    let entries = |o: usize| -> Vec<(u32, u32)> {
        let n = u16_at(d, o + 12, true).unwrap_or(0) as usize + u16_at(d, o + 14, true).unwrap_or(0) as usize;
        (0..n.min(256)).filter_map(|i| Some((u32_at(d, o + 16 + 8 * i, true)?, u32_at(d, o + 20 + 8 * i, true)?))).collect()
    };
    let (_, t) = entries(root).into_iter().find(|(id, _)| *id == 16)?;
    let l1 = root + (t & 0x7FFF_FFFF) as usize;
    let (_, n) = *entries(l1).first()?;
    let l2 = root + (n & 0x7FFF_FFFF) as usize;
    let (_, leaf) = *entries(l2).first()?;
    let data_entry = root + (leaf & 0x7FFF_FFFF) as usize;
    let (rva, size) = (u32_at(d, data_entry, true)?, u32_at(d, data_entry + 4, true)? as usize);
    let off = rva_to_off(rva)?;
    d.get(off..off + size.min(1 << 20)).map(|b| b.to_vec())
}

fn version_info(vi: &[u8], out: &mut Vec<Item>) {
    // VS_FIXEDFILEINFO: signature 0xFEEF04BD after the key "VS_VERSION_INFO".
    if let Some(p) = vi.windows(4).position(|w| w == [0xBD, 0x04, 0xEF, 0xFE]) {
        let (ms, ls) = (u32_at(vi, p + 8, true).unwrap_or(0), u32_at(vi, p + 12, true).unwrap_or(0));
        item(out, "Version info", "File version", format!("{}.{}.{}.{}", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF));
        let (ms, ls) = (u32_at(vi, p + 16, true).unwrap_or(0), u32_at(vi, p + 20, true).unwrap_or(0));
        item(out, "Version info", "Product version", format!("{}.{}.{}.{}", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF));
    }
    // The strings: "Key" "Value" pairs of UTF-16 inside StringTable blocks; find them by their well-known names.
    let text = crate::text::utf16(vi, true);
    for key in ["CompanyName", "FileDescription", "FileVersion", "InternalName", "LegalCopyright", "OriginalFilename", "ProductName", "ProductVersion", "Comments", "LegalTrademarks", "PrivateBuild", "SpecialBuild"] {
        if let Some(a) = text.find(&format!("{key}\0")) {
            let rest = &text[a + key.len() + 1..];
            let rest = rest.trim_start_matches('\0');
            let v: String = rest.chars().take_while(|&c| c != '\0').collect();
            if !v.is_empty() && !v.starts_with("VS_") {
                item(out, "Version info", key, v);
            }
        }
    }
}

fn sqlite(d: &[u8], out: &mut Vec<Item>) {
    item(out, "Database", "Format", "SQLite 3");
    let ps = u16_at(d, 16, false).unwrap_or(0);
    let page_size = if ps == 1 { 65_536 } else { ps as u32 };
    item(out, "Database", "Page size", page_size.to_string());
    let pages = u32_at(d, 28, false).unwrap_or(0);
    item(out, "Database", "Pages", pages.to_string());
    item(out, "Database", "Text encoding", match u32_at(d, 56, false) { Some(1) => "UTF-8", Some(2) => "UTF-16 LE", Some(3) => "UTF-16 BE", _ => "?" });
    item(out, "Database", "User version", u32_at(d, 60, false).map(|v| (v as i32).to_string()).unwrap_or_default());
    item(out, "Database", "Application ID", u32_at(d, 68, false).map(|v| format!("{v:#X}")).unwrap_or_default());
    item(out, "Database", "Last written by SQLite", u32_at(d, 96, false).map(|v| format!("{}.{}.{}", v / 1_000_000, (v / 1000) % 1000, v % 1000)).unwrap_or_default());
    item(out, "Database", "Write-ahead log", if d.get(18).copied() == Some(2) { "yes (journal mode WAL)" } else { "no" });
}

#[cfg(test)]
mod tests;
