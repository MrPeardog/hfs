//! Text formatting for the views.


/// Unix seconds as `YYYY-MM-DD HH:MM:SS` (UTC); empty when there is no time.
pub fn time(t: Option<i64>) -> String {
    let Some(s) = t else { return String::new() };
    let (y, m, d) = civil(s.div_euclid(86_400));
    let r = s.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", r / 3600, r % 3600 / 60, r % 60)
}

/// Days since 1970-01-01 to a calendar date.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m as u32, d as u32)
}

/// `YYYY-MM-DD`, optionally followed by ` HH:MM` or ` HH:MM:SS` (a `T` also separates), read as UTC Unix seconds.
pub fn parse_time(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, clock) = match s.split_once([' ', 'T']) {
        Some((d, c)) => (d, c.trim()),
        None => (s, ""),
    };
    let mut d = date.split('-');
    let (y, m, day): (i64, i64, i64) = (d.next()?.parse().ok()?, d.next()?.parse().ok()?, d.next()?.parse().ok()?);
    if d.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    let mut secs = 0;
    if !clock.is_empty() {
        let parts: Vec<i64> = clock.split(':').map(|p| p.parse().ok()).collect::<Option<_>>()?;
        if !(2..=3).contains(&parts.len()) || parts[0] > 23 || parts[1] > 59 || parts.get(2).is_some_and(|&s| s > 59) {
            return None;
        }
        secs = parts[0] * 3600 + parts[1] * 60 + parts.get(2).copied().unwrap_or(0);
    }
    Some(days_from_civil(y, m, day) * 86_400 + secs)
}

/// Calendar date to days since 1970-01-01 (the inverse of `civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `1234567` as `1,234,567`.
pub fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `1536` as `1.5 KiB`.
pub fn human(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// One line of a hex dump: offset, 16 bytes, ASCII.

/// Text for the text view: UTF-16 when there is a byte-order mark, otherwise UTF-8 with replacement.
/// `None` when the bytes look like binary data.
pub fn as_text(data: &[u8], max_chars: usize) -> Option<String> {
    let text: String = if data.starts_with(&[0xFF, 0xFE]) || data.starts_with(&[0xFE, 0xFF]) {
        let be = data[0] == 0xFE;
        let units: Vec<u16> = data[2..].as_chunks::<2>().0.iter().map(|c| if be { u16::from_be_bytes(*c) } else { u16::from_le_bytes(*c) }).take(max_chars).collect();
        String::from_utf16_lossy(&units)
    } else {
        let body = data.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(data);
        String::from_utf8_lossy(&body[..body.len().min(max_chars * 2)]).chars().take(max_chars).collect()
    };
    let sample: Vec<char> = text.chars().take(4096).collect();
    let odd = sample.iter().filter(|c| (**c < ' ' && !matches!(**c, '\n' | '\r' | '\t')) || **c == '\u{FFFD}').count();
    (sample.is_empty() || odd * 10 <= sample.len()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(time(Some(0)), "1970-01-01 00:00:00");
        assert_eq!(time(Some(1_573_582_400)), "2019-11-12 18:13:20");
        assert_eq!(time(Some(-1)), "1969-12-31 23:59:59");
        assert_eq!(time(Some(951_782_400)), "2000-02-29 00:00:00");
        assert_eq!(time(None), "");
    }

    #[test]
    fn parsing_times() {
        assert_eq!(parse_time("1970-01-01"), Some(0));
        assert_eq!(parse_time("2019-11-12 18:13:20"), Some(1_573_582_400));
        assert_eq!(parse_time("2019-11-12T18:13"), Some(1_573_582_380));
        assert_eq!(parse_time("2000-02-29"), Some(951_782_400));
        assert_eq!(parse_time("1969-12-31 23:59:59"), Some(-1));
        for bad in ["", "2019", "2019-13-01", "2019-11-12 25:00", "2019-11-12 10", "2019-11-12 10:00:00:00", "x-y-z"] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
        // The two directions agree over a wide span.
        for days in (-40_000..120_000).step_by(37) {
            let t = days * 86_400 + 3_661;
            assert_eq!(parse_time(&time(Some(t))), Some(t));
        }
    }

    #[test]
    fn numbers() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(1234567), "1,234,567");
        assert_eq!(thousands(999), "999");
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(human(10), "10 B");
    }

    #[test]
    fn text_detection() {
        assert_eq!(as_text(b"hello\r\nworld", 100).as_deref(), Some("hello\r\nworld"));
        assert!(as_text(&[0u8, 1, 2, 3, 0xFF, 0xFE, 9, 8, 7, 6, 5, 4], 100).is_none());
        let utf16: Vec<u8> = [0xFF, 0xFE].into_iter().chain("hi".encode_utf16().flat_map(|u| u.to_le_bytes())).collect();
        assert_eq!(as_text(&utf16, 100).as_deref(), Some("hi"));
    }

    #[test]
    fn hex_lines() {
        // 14 missing bytes (3 columns each) + the gap after byte 8 + the separator before the ASCII column.
    }
}
