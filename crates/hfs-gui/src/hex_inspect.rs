//! What a few selected bytes could mean: integers and floats in both byte orders, the time formats found in Windows,
//! browsers, databases and file formats, GUIDs, SIDs, addresses and text. Pure functions so they can be tested.

use hfs_fs::time::format_utc;

/// One interpretation of the selection.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub group: &'static str,
    pub label: String,
    pub value: String,
    /// For times: whether the value falls in a believable range (1995 to 2040).
    pub plausible: Option<bool>,
}

const PLAUSIBLE: std::ops::RangeInclusive<i64> = 788_918_400..=2_208_988_800; // 1995-01-01 .. 2040-01-01
const FILETIME_EPOCH_DIFF: i64 = 11_644_473_600;

fn push(rows: &mut Vec<Row>, group: &'static str, label: impl Into<String>, value: impl Into<String>) {
    rows.push(Row { group, label: label.into(), value: value.into(), plausible: None });
}

fn push_time(rows: &mut Vec<Row>, label: &str, unix: Option<i64>, millis: u32) {
    let Some(u) = unix else { return };
    if !(-62_135_596_800..=253_402_300_799).contains(&u) {
        rows.push(Row { group: "Time", label: label.into(), value: "(out of range)".into(), plausible: Some(false) });
        return;
    }
    let value = format!("{}.{millis:03} UTC", format_utc(u));
    rows.push(Row { group: "Time", label: label.into(), value, plausible: Some(PLAUSIBLE.contains(&u)) });
}

fn le<const N: usize>(b: &[u8]) -> Option<[u8; N]> {
    b.get(..N).and_then(|s| s.try_into().ok())
}

fn printable(b: &[u8], max: usize) -> String {
    b.iter().take(max).map(|&c| if (0x20..0x7F).contains(&c) { c as char } else { '.' }).collect()
}

/// The bytes as hex, space separated, at most `max` of them.
pub fn hex_string(b: &[u8], max: usize) -> String {
    let mut s = b.iter().take(max).map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(" ");
    if b.len() > max {
        s.push_str(" ...");
    }
    s
}

/// Everything sensible that the first bytes of `b` (up to 16 are looked at) could be.
pub fn inspect(b: &[u8]) -> Vec<Row> {
    let mut r = Vec::new();
    let full = &b[..b.len().min(64)];
    let b = &b[..b.len().min(16)];
    if b.is_empty() {
        return r;
    }
    // ---- integers
    push(&mut r, "Integer", "uint8 / int8", format!("{} / {}", b[0], b[0] as i8));
    push(&mut r, "Integer", "binary", format!("{:08b}", b[0]));
    if let Some(x) = le::<2>(b) {
        push(&mut r, "Integer", "uint16 LE / BE", format!("{} / {}", u16::from_le_bytes(x), u16::from_be_bytes(x)));
        push(&mut r, "Integer", "int16 LE / BE", format!("{} / {}", i16::from_le_bytes(x), i16::from_be_bytes(x)));
    }
    if let Some(x) = le::<4>(b) {
        push(&mut r, "Integer", "uint32 LE / BE", format!("{} / {}", u32::from_le_bytes(x), u32::from_be_bytes(x)));
        push(&mut r, "Integer", "int32 LE / BE", format!("{} / {}", i32::from_le_bytes(x), i32::from_be_bytes(x)));
        push(&mut r, "Float", "float32 LE / BE", format!("{} / {}", fnum32(f32::from_le_bytes(x)), fnum32(f32::from_be_bytes(x))));
    }
    if let Some(x) = le::<8>(b) {
        push(&mut r, "Integer", "uint64 LE / BE", format!("{} / {}", u64::from_le_bytes(x), u64::from_be_bytes(x)));
        push(&mut r, "Integer", "int64 LE / BE", format!("{} / {}", i64::from_le_bytes(x), i64::from_be_bytes(x)));
        push(&mut r, "Float", "float64 LE / BE", format!("{} / {}", fnum64(f64::from_le_bytes(x)), fnum64(f64::from_be_bytes(x))));
    }
    // ---- times
    if let Some(x) = le::<8>(b) {
        let v = u64::from_le_bytes(x);
        // Windows FILETIME: 100 ns steps since 1601.
        push_time(&mut r, "Windows FILETIME (LE)", Some((v / 10_000_000) as i64 - FILETIME_EPOCH_DIFF), ((v / 10_000) % 1000) as u32);
        // Chrome / WebKit: microseconds since 1601.
        push_time(&mut r, "Chrome / WebKit (LE)", Some((v / 1_000_000) as i64 - FILETIME_EPOCH_DIFF), ((v / 1000) % 1000) as u32);
        push_time(&mut r, "Unix milliseconds (LE)", Some((v / 1000) as i64), (v % 1000) as u32);
        let d = f64::from_le_bytes(x);
        if d.is_finite() && (1.0..2_958_466.0).contains(&d) {
            // OLE automation / Excel serial date: days since 1899-12-30.
            let secs = ((d - 25_569.0) * 86_400.0).round() as i64;
            push_time(&mut r, "OLE / Excel date (float64 LE)", Some(secs), 0);
        }
        let vb = u64::from_be_bytes(x);
        push_time(&mut r, "Windows FILETIME (BE)", Some((vb / 10_000_000) as i64 - FILETIME_EPOCH_DIFF), ((vb / 10_000) % 1000) as u32);
    }
    if let Some(x) = le::<4>(b) {
        push_time(&mut r, "Unix seconds (uint32 LE)", Some(u32::from_le_bytes(x) as i64), 0);
        push_time(&mut r, "Unix seconds (uint32 BE)", Some(u32::from_be_bytes(x) as i64), 0);
        // MS-DOS: time word then date word.
        let (t, d) = (u16::from_le_bytes([x[0], x[1]]), u16::from_le_bytes([x[2], x[3]]));
        let (year, month, day) = (1980 + (d >> 9) as i64, ((d >> 5) & 15) as i64, (d & 31) as i64);
        let (h, mi, s) = ((t >> 11) as i64, ((t >> 5) & 63) as i64, ((t & 31) * 2) as i64);
        if (1..=12).contains(&month) && (1..=31).contains(&day) && h < 24 && mi < 60 && s < 60 {
            let unix = days_from_civil(year, month, day) * 86_400 + h * 3600 + mi * 60 + s;
            rows_dos(&mut r, unix);
        }
    }
    // ---- identifiers
    if let Some(x) = le::<16>(b) {
        let d1 = u32::from_le_bytes([x[0], x[1], x[2], x[3]]);
        let (d2, d3) = (u16::from_le_bytes([x[4], x[5]]), u16::from_le_bytes([x[6], x[7]]));
        push(&mut r, "Identifier", "GUID", format!("{{{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{}}}", x[8], x[9], x[10..].iter().map(|c| format!("{c:02X}")).collect::<String>()));
    }
    if let Some(sid) = sid_text(full) {
        push(&mut r, "Identifier", "Windows SID", sid);
    }
    if b.len() == 4 {
        push(&mut r, "Identifier", "IPv4", format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]));
    }
    if b.len() == 6 {
        push(&mut r, "Identifier", "MAC address", b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":"));
    }
    // ---- text
    push(&mut r, "Text", "ASCII", printable(b, 48));
    push(&mut r, "Text", "UTF-8", String::from_utf8_lossy(&b[..b.len().min(48)]).chars().map(|c| if c.is_control() { '.' } else { c }).collect::<String>());
    if b.len() >= 2 {
        let units = |le_order: bool| char::decode_utf16(b.chunks_exact(2).take(24).map(|p| if le_order { u16::from_le_bytes([p[0], p[1]]) } else { u16::from_be_bytes([p[0], p[1]]) })).map(|c| c.map(|c| if c.is_control() { '.' } else { c }).unwrap_or('\u{fffd}')).collect::<String>();
        push(&mut r, "Text", "UTF-16 LE", units(true));
        push(&mut r, "Text", "UTF-16 BE", units(false));
    }
    r
}

fn rows_dos(rows: &mut Vec<Row>, unix: i64) {
    rows.push(Row { group: "Time", label: "MS-DOS date and time (local)".into(), value: format!("{} (no zone)", format_utc(unix)), plausible: Some(PLAUSIBLE.contains(&unix)) });
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse what a person types as bytes: hex digits (spaces, `0x`, `\x` and commas ignored), or text in quotes.
pub fn parse_pattern(s: &str) -> Option<Vec<u8>> {
    let t = s.trim();
    if let Some(q) = t.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        return (!q.is_empty()).then(|| q.as_bytes().to_vec());
    }
    let cleaned: String = t.replace("0x", " ").replace("\\x", " ").chars().filter(|c| !c.is_whitespace() && *c != ',').collect();
    if cleaned.is_empty() || cleaned.len() % 2 != 0 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some((0..cleaned.len() / 2).map(|i| u8::from_str_radix(&cleaned[2 * i..2 * i + 2], 16).unwrap_or(0)).collect())
}

/// First position at or after `from` where `needle` occurs in `hay`; `utf16` also finds it as UTF-16LE text.
pub fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= hay.len() {
        return None;
    }
    hay[from..].windows(needle.len()).position(|w| w == needle).map(|p| p + from)
}

pub fn find_back(hay: &[u8], needle: &[u8], before: usize) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    let end = before.min(hay.len());
    if end < needle.len() {
        return None;
    }
    hay[..end].windows(needle.len()).rposition(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(rows: &[Row], label: &str) -> String {
        rows.iter().find(|r| r.label == label).unwrap_or_else(|| panic!("no row {label}: {rows:?}")).value.clone()
    }

    #[test]
    fn integers_floats_and_binary() {
        let r = inspect(&[0x78, 0x56, 0x34, 0x12, 0xEF, 0xCD, 0xAB, 0x90]);
        assert_eq!(value(&r, "uint8 / int8"), "120 / 120");
        assert_eq!(value(&r, "uint16 LE / BE"), "22136 / 30806");
        assert_eq!(value(&r, "uint32 LE / BE"), "305419896 / 2018915346");
        assert_eq!(value(&r, "int32 LE / BE"), "305419896 / 2018915346");
        assert_eq!(value(&r, "uint64 LE / BE"), "10424652189165442680 / 8671175388485757840");
        assert_eq!(value(&r, "binary"), "01111000");
        assert_eq!(value(&inspect(&[0x00, 0x00, 0x80, 0x3F]), "float32 LE / BE"), "1 / 4.6006e-41");
        assert_eq!(value(&inspect(&[0xFF]), "uint8 / int8"), "255 / -1");
        assert!(inspect(&[]).is_empty());
    }

    #[test]
    fn times_in_every_format() {
        let unix = 1_700_000_000i64; // 2023-11-14 22:13:20 UTC
        let ft = ((unix + FILETIME_EPOCH_DIFF) as u64) * 10_000_000 + 1_234_567; // + 123.4567 ms
        let r = inspect(&ft.to_le_bytes());
        assert_eq!(value(&r, "Windows FILETIME (LE)"), "2023-11-14 22:13:20.123 UTC");
        assert_eq!(r.iter().find(|x| x.label == "Windows FILETIME (LE)").unwrap().plausible, Some(true));
        let webkit = ((unix + FILETIME_EPOCH_DIFF) as u64) * 1_000_000 + 456_000;
        assert_eq!(value(&inspect(&webkit.to_le_bytes()), "Chrome / WebKit (LE)"), "2023-11-14 22:13:20.456 UTC");
        assert_eq!(value(&inspect(&((unix as u64) * 1000 + 789).to_le_bytes()), "Unix milliseconds (LE)"), "2023-11-14 22:13:20.789 UTC");
        assert_eq!(value(&inspect(&(unix as u32).to_le_bytes()), "Unix seconds (uint32 LE)"), "2023-11-14 22:13:20.000 UTC");
        assert_eq!(value(&inspect(&(unix as u32).to_be_bytes()), "Unix seconds (uint32 BE)"), "2023-11-14 22:13:20.000 UTC");
        // MS-DOS: 2026-10-22 22:13:20
        let d: u16 = ((2026 - 1980) << 9) | (10 << 5) | 22;
        let t: u16 = (22 << 11) | (13 << 5) | 10;
        let mut dos = t.to_le_bytes().to_vec();
        dos.extend_from_slice(&d.to_le_bytes());
        assert_eq!(value(&inspect(&dos), "MS-DOS date and time (local)"), "2026-10-22 22:13:20 (no zone)");
        // Excel serial 45000.5 = 2023-03-15 12:00
        assert_eq!(value(&inspect(&45000.5f64.to_le_bytes()), "OLE / Excel date (float64 LE)"), "2023-03-15 12:00:00.000 UTC");
        // Zero is not a date anyone wrote.
        let z = inspect(&[0u8; 8]);
        assert_eq!(z.iter().find(|x| x.label == "Windows FILETIME (LE)").unwrap().plausible, Some(false));
    }

    #[test]
    fn guid_sid_and_addresses() {
        let guid = [0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        assert_eq!(value(&inspect(&guid), "GUID"), "{00112233-4455-6677-8899-AABBCCDDEEFF}");
        let mut sid = vec![1u8, 4, 0, 0, 0, 0, 0, 5];
        for v in [21u32, 1, 2, 3] {
            sid.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(value(&inspect(&sid), "Windows SID"), "S-1-5-21-1-2-3");
        assert!(!inspect(&[1, 15, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0]).iter().any(|r| r.label == "Windows SID"), "not enough bytes for 15 sub-authorities");
        assert_eq!(value(&inspect(&[192, 168, 1, 77]), "IPv4"), "192.168.1.77");
        assert_eq!(value(&inspect(&[0, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]), "MAC address"), "00:1A:2B:3C:4D:5E");
    }

    #[test]
    fn text_views() {
        let r = inspect(b"Hello\x00\xFF");
        assert_eq!(value(&r, "ASCII"), "Hello..");
        let u16 = "Wörld".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        assert_eq!(value(&inspect(&u16), "UTF-16 LE"), "Wörld");
        assert_eq!(value(&inspect("é".as_bytes()), "UTF-8"), "é");
    }

    #[test]
    fn patterns_and_searching() {
        assert_eq!(parse_pattern("de AD be ef"), Some(vec![0xDE, 0xAD, 0xBE, 0xEF]));
        assert_eq!(parse_pattern("0xDE,0xAD \\xBE"), Some(vec![0xDE, 0xAD, 0xBE]));
        assert_eq!(parse_pattern("\"abc\""), Some(b"abc".to_vec()));
        assert_eq!(parse_pattern("abc"), None);
        assert_eq!(parse_pattern(""), None);
        assert_eq!(parse_pattern("zz"), None);
        let hay = b"xxabcxxabcxx";
        assert_eq!(find(hay, b"abc", 0), Some(2));
        assert_eq!(find(hay, b"abc", 3), Some(7));
        assert_eq!(find(hay, b"abc", 8), None);
        assert_eq!(find_back(hay, b"abc", 12), Some(7));
        assert_eq!(find_back(hay, b"abc", 7), Some(2));
        assert_eq!(find_back(hay, b"abc", 2), None);
        assert_eq!(hex_string(&[1, 2, 3], 2), "01 02 ...");
    }
}

/// `S-1-5-21-...` for a binary SID at the start of `b`, if it is one.
fn sid_text(b: &[u8]) -> Option<String> {
    if b.len() < 8 || b[0] != 1 || b[1] as usize > 15 || b.len() < 8 + 4 * b[1] as usize {
        return None;
    }
    let auth = b[2..8].iter().fold(0u64, |a, &c| (a << 8) | c as u64);
    let mut s = format!("S-1-{auth}");
    for i in 0..b[1] as usize {
        s.push_str(&format!("-{}", u32::from_le_bytes([b[8 + 4 * i], b[9 + 4 * i], b[10 + 4 * i], b[11 + 4 * i]])));
    }
    Some(s)
}

fn fnum64(v: f64) -> String {
    if v == 0.0 || !v.is_finite() || (1e-4..1e12).contains(&v.abs()) {
        format!("{v}")
    } else {
        format!("{v:e}")
    }
}

fn fnum32(v: f32) -> String {
    if v == 0.0 || !v.is_finite() || (1e-4..1e12).contains(&v.abs()) {
        format!("{v}")
    } else {
        format!("{v:e}")
    }
}
