//! Email: RFC 5322 / MIME messages (`.eml` files and the members of an mbox file).
//!
//! `parse_message` reads one message: headers (unfolded, RFC 2047 encoded words decoded), the address lists, the date
//! as Unix seconds (UTC), the `Received` chain with its times and IP addresses, the text and HTML bodies (transfer
//! encodings and character sets decoded) and the attachments (name, type, size, SHA-256, the decoded bytes).
//! `split_mbox` cuts an mbox file into its messages. Nothing here panics on damaged input; problems are listed in
//! `Message::notes`.

use std::sync::OnceLock;

use encoding_rs::Encoding;
use regex::Regex;
use sha2::{Digest, Sha256};

/// Deepest nesting of multipart / message parts followed.
const MAX_DEPTH: usize = 24;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Address {
    pub name: String,
    pub addr: String,
}

impl Address {
    pub fn display(&self) -> String {
        match (self.name.is_empty(), self.addr.is_empty()) {
            (false, false) => format!("{} <{}>", self.name, self.addr),
            (true, false) => self.addr.clone(),
            _ => self.name.clone(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Attachment {
    pub name: String,
    pub content_type: String,
    /// `attachment`, `inline` or empty.
    pub disposition: String,
    pub content_id: String,
    pub size: usize,
    pub sha256: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct Hop {
    /// The header with its folding removed.
    pub raw: String,
    /// The time after the last `;` (Unix seconds, UTC).
    pub time: Option<i64>,
    pub ips: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Message {
    /// Every header, in order, unfolded, values as written (not decoded).
    pub headers: Vec<(String, String)>,
    pub subject: String,
    pub from: Vec<Address>,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub bcc: Vec<Address>,
    pub reply_to: Vec<Address>,
    pub date: Option<i64>,
    pub date_text: String,
    pub message_id: String,
    pub in_reply_to: String,
    pub references: Vec<String>,
    /// Newest hop first, as in the file.
    pub received: Vec<Hop>,
    /// Gmail labels (`X-Gmail-Labels`).
    pub labels: Vec<String>,
    pub text: String,
    pub html: String,
    pub attachments: Vec<Attachment>,
    pub notes: Vec<String>,
}

impl Message {
    /// First header of that name (case-insensitive), as written.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// The text body, or the text of the HTML body when there is no plain-text part.
    pub fn body_text(&self) -> String {
        if !self.text.trim().is_empty() || self.html.is_empty() {
            self.text.clone()
        } else {
            crate::text::html_text(&self.html)
        }
    }
}

// ---- small decoders ----

pub fn base64_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => continue, // line breaks, spaces, junk
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn hexv(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Quoted-printable. In `header` mode (RFC 2047 "Q") an underscore is a space.
pub fn qp_decode(s: &[u8], header: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'=' => {
                if let (Some(a), Some(b)) = (s.get(i + 1).copied().and_then(hexv), s.get(i + 2).copied().and_then(hexv)) {
                    out.push(a * 16 + b);
                    i += 3;
                } else if s.get(i + 1) == Some(&b'\n') {
                    i += 2; // soft line break
                } else if s.get(i + 1) == Some(&b'\r') && s.get(i + 2) == Some(&b'\n') {
                    i += 3;
                } else {
                    out.push(b'=');
                    i += 1;
                }
            }
            b'_' if header => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Bytes in a named character set to text. Unknown sets and `us-ascii` fall back to UTF-8 when the bytes are valid
/// UTF-8, otherwise Windows-1252.
pub fn decode_charset(bytes: &[u8], label: &str) -> String {
    let label = label.trim().trim_matches('"');
    let enc = Encoding::for_label(label.as_bytes());
    match enc {
        Some(e) if !label.eq_ignore_ascii_case("us-ascii") && !label.eq_ignore_ascii_case("ascii") => e.decode_without_bom_handling(bytes).0.into_owned(),
        _ => match std::str::from_utf8(bytes) {
            Ok(s) => s.to_string(),
            Err(_) => encoding_rs::WINDOWS_1252.decode_without_bom_handling(bytes).0.into_owned(),
        },
    }
}

/// RFC 2047: `=?utf-8?B?...?=` and `=?iso-8859-1?Q?...?=` words anywhere in a header value; white space between two
/// encoded words is dropped.
pub fn decode_words(s: &str) -> String {
    if !s.contains("=?") {
        return s.to_string();
    }
    let mut out = String::new();
    let mut rest = s;
    let mut last_was_word = false;
    while let Some(start) = rest.find("=?") {
        let (before, tail) = rest.split_at(start);
        // =?charset?enc?text?=
        let parsed = (|| {
            let body = &tail[2..];
            let (charset, r) = body.split_once('?')?;
            let (enc, r) = r.split_once('?')?;
            let end = r.find("?=")?;
            let text = &r[..end];
            if enc.len() != 1 || charset.is_empty() || charset.contains(char::is_whitespace) {
                return None;
            }
            let bytes = match enc.as_bytes()[0] {
                b'B' | b'b' => base64_decode(text.as_bytes()),
                b'Q' | b'q' => qp_decode(text.as_bytes(), true),
                _ => return None,
            };
            let charset = charset.split('*').next().unwrap_or(charset); // RFC 2231 language suffix
            Some((decode_charset(&bytes, charset), 2 + charset.len() + 1 + enc.len() + 1 + end + 2))
        })();
        match parsed {
            Some((text, used)) => {
                if !(last_was_word && before.trim().is_empty()) {
                    out.push_str(before);
                }
                out.push_str(&text);
                rest = &tail[used..];
                last_was_word = true;
            }
            None => {
                out.push_str(before);
                out.push_str("=?");
                rest = &tail[2..];
                last_was_word = false;
            }
        }
    }
    out.push_str(rest);
    out
}

// ---- dates ----

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn month_of(s: &str) -> Option<i64> {
    const M: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    let l = s.to_ascii_lowercase();
    M.iter().position(|m| l.starts_with(m)).map(|p| p as i64 + 1)
}

fn zone_seconds(z: &str) -> Option<i64> {
    let z = z.trim();
    if let Some(sign) = z.chars().next().filter(|c| *c == '+' || *c == '-') {
        let digits: String = z[1..].chars().filter(char::is_ascii_digit).collect();
        if digits.len() == 4 || digits.len() == 2 {
            let h: i64 = digits[..2].parse().ok()?;
            let m: i64 = if digits.len() == 4 { digits[2..].parse().ok()? } else { 0 };
            let s = h * 3600 + m * 60;
            return Some(if sign == '-' { -s } else { s });
        }
        return None;
    }
    Some(match z.to_ascii_uppercase().as_str() {
        "UT" | "UTC" | "GMT" | "Z" => 0,
        "EST" => -5 * 3600,
        "EDT" => -4 * 3600,
        "CST" => -6 * 3600,
        "CDT" => -5 * 3600,
        "MST" => -7 * 3600,
        "MDT" => -6 * 3600,
        "PST" => -8 * 3600,
        "PDT" => -7 * 3600,
        _ => return None,
    })
}

/// `Fri, 1 Nov 2019 05:26:25 -0700 (PDT)` and the usual variations -> Unix seconds (UTC).
pub fn parse_date(s: &str) -> Option<i64> {
    // Drop comments in parentheses.
    let mut clean = String::new();
    let mut depth = 0;
    for c in s.chars() {
        match c {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            _ if depth == 0 => clean.push(c),
            _ => {}
        }
    }
    let toks: Vec<&str> = clean.split(|c: char| c.is_whitespace() || c == ',').filter(|t| !t.is_empty()).collect();
    let (mut day, mut month, mut year, mut time, mut zone): (Option<i64>, Option<i64>, Option<i64>, Option<(i64, i64, i64)>, Option<i64>) = (None, None, None, None, None);
    for t in toks {
        if t.contains(':') {
            let p: Vec<&str> = t.split(':').collect();
            if p.len() >= 2 && time.is_none() {
                let h = p[0].parse().ok()?;
                let m = p[1].parse().ok()?;
                let sec = p.get(2).and_then(|x| x.split('.').next()).and_then(|x| x.parse().ok()).unwrap_or(0);
                time = Some((h, m, sec));
            }
        } else if t.chars().all(|c| c.is_ascii_digit()) {
            let n: i64 = t.parse().ok()?;
            if day.is_none() && t.len() <= 2 {
                day = Some(n);
            } else if year.is_none() {
                year = Some(if t.len() <= 2 { if n < 50 { 2000 + n } else { 1900 + n } } else if t.len() == 3 { 1900 + n } else { n });
            }
        } else if month.is_none() && month_of(t).is_some() && t.chars().all(|c| c.is_ascii_alphabetic()) {
            month = month_of(t);
        } else if zone.is_none() && (t.starts_with('+') || t.starts_with('-') || t.chars().all(|c| c.is_ascii_alphabetic())) {
            if let Some(z) = zone_seconds(t) {
                zone = Some(z);
            }
        }
    }
    let (h, m, sec) = time?;
    let (day, month, year) = (day?, month?, year?);
    if !(1..=31).contains(&day) || h > 23 || m > 59 || sec > 60 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + h * 3600 + m * 60 + sec - zone.unwrap_or(0))
}

/// The date of an mbox `From ` line: `From a@b Fri Nov 01 12:26:25 +0000 2019` (with or without a zone).
pub fn parse_envelope_date(line: &str) -> Option<i64> {
    let mut it = line.split_whitespace();
    it.next()?; // From
    it.next()?; // sender
    let rest: Vec<&str> = it.collect();
    // asctime: Day Mon dd hh:mm:ss [zone] yyyy
    let (mon, day, time) = (rest.get(1)?, rest.get(2)?, rest.get(3)?);
    let (zone, year) = match rest.get(4..) {
        Some([z, y]) => (zone_seconds(z).unwrap_or(0), *y),
        Some([y]) => (0, *y),
        _ => return None,
    };
    parse_date(&format!("{day} {mon} {year} {time}")).map(|t| t - zone)
}

// ---- headers and MIME ----

/// Split `raw` at the first empty line: (header bytes, body bytes).
fn split_head(raw: &[u8]) -> (&[u8], &[u8]) {
    let mut i = 0;
    while i < raw.len() {
        let end = raw[i..].iter().position(|&b| b == b'\n').map_or(raw.len(), |p| i + p);
        let line = &raw[i..end];
        if line.is_empty() || line == b"\r" {
            return (&raw[..i], raw.get(end + 1..).unwrap_or(&[]));
        }
        i = end + 1;
    }
    (raw, &[])
}

fn parse_headers(head: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(head);
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.starts_with([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((n, v)) = line.split_once(':') {
            if !n.is_empty() && !n.contains(char::is_whitespace) {
                out.push((n.to_string(), v.trim().to_string()));
            }
        }
    }
    out
}

struct ContentType {
    kind: String,
    params: Vec<(String, String)>,
}

impl ContentType {
    fn param(&self, name: &str) -> Option<&str> {
        self.params.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

fn pct_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if let (Some(x), Some(y)) = (b.get(i + 1).copied().and_then(hexv), b.get(i + 2).copied().and_then(hexv)) {
                out.push(x * 16 + y);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// `type/subtype; name=value; name*0*=...` (RFC 2045 and 2231). Names are lower-cased; continuations are joined.
fn parse_value_with_params(v: &str) -> ContentType {
    let mut parts: Vec<String> = Vec::new();
    let (mut cur, mut quoted, mut esc) = (String::new(), false, false);
    for c in v.chars() {
        if esc {
            cur.push(c);
            esc = false;
        } else if c == '\\' && quoted {
            cur.push(c);
            esc = true;
        } else if c == '"' {
            quoted = !quoted;
            cur.push(c);
        } else if c == ';' && !quoted {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    parts.push(cur);
    let kind = parts.first().map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
    // name -> pieces (index, extended, value)
    let mut pieces: Vec<(String, usize, bool, String)> = Vec::new();
    for p in parts.iter().skip(1) {
        let Some((n, val)) = p.split_once('=') else { continue };
        let n = n.trim().to_ascii_lowercase();
        let mut val = val.trim().to_string();
        if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
            val = val[1..val.len() - 1].replace("\\\"", "\"").replace("\\\\", "\\");
        }
        let (base, idx, ext) = match n.split_once('*') {
            None => (n.clone(), 0, false),
            Some((b, "")) => (b.to_string(), 0, true),
            Some((b, r)) => match r.strip_suffix('*') {
                Some(num) => (b.to_string(), num.parse().unwrap_or(0), true),
                None => (b.to_string(), r.parse().unwrap_or(0), false),
            },
        };
        pieces.push((base, idx, ext, val));
    }
    let mut params: Vec<(String, String)> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for (b, ..) in &pieces {
        if !names.contains(b) {
            names.push(b.clone());
        }
    }
    for name in names {
        let mut mine: Vec<&(String, usize, bool, String)> = pieces.iter().filter(|p| p.0 == name).collect();
        mine.sort_by_key(|p| p.1);
        let mut bytes: Vec<u8> = Vec::new();
        let mut charset = String::new();
        for (k, (_, _, ext, val)) in mine.iter().enumerate() {
            if *ext {
                let mut v = val.as_str();
                if k == 0 {
                    // charset'language'text
                    let mut sp = v.splitn(3, '\'');
                    if let (Some(cs), Some(_lang), Some(text)) = (sp.next(), sp.next(), sp.next()) {
                        charset = cs.to_string();
                        v = text;
                    }
                }
                bytes.extend(pct_decode(v));
            } else {
                bytes.extend(val.as_bytes());
            }
        }
        let value = if mine.iter().any(|p| p.2) { decode_charset(&bytes, if charset.is_empty() { "utf-8" } else { &charset }) } else { String::from_utf8_lossy(&bytes).into_owned() };
        params.push((name, value));
    }
    ContentType { kind, params }
}

fn header_of<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

/// Split an address list at commas outside quotes and angle brackets.
fn split_addresses(v: &str) -> Vec<String> {
    let (mut out, mut cur) = (Vec::new(), String::new());
    let (mut quoted, mut angle, mut paren) = (false, false, 0);
    let mut esc = false;
    for c in v.chars() {
        if esc {
            cur.push(c);
            esc = false;
            continue;
        }
        match c {
            '\\' if quoted => {
                cur.push(c);
                esc = true;
            }
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            '<' if !quoted => {
                angle = true;
                cur.push(c);
            }
            '>' if !quoted => {
                angle = false;
                cur.push(c);
            }
            '(' if !quoted => {
                paren += 1;
                cur.push(c);
            }
            ')' if !quoted && paren > 0 => {
                paren -= 1;
                cur.push(c);
            }
            ',' | ';' if !quoted && !angle && paren == 0 => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

pub fn parse_addresses(v: &str) -> Vec<Address> {
    let mut out = Vec::new();
    for item in split_addresses(v) {
        // A group `Name: a@b, c@d;` leaves `Name: a@b` for its first member.
        let item = match item.split_once(':') {
            Some((g, rest)) if !g.contains(['@', '<', '"']) && rest.contains('@') => rest.trim().to_string(),
            _ => item,
        };
        if let (Some(l), Some(r)) = (item.rfind('<'), item.rfind('>')) {
            if l < r {
                let name = item[..l].trim().trim_matches('"').replace("\\\"", "\"");
                out.push(Address { name: decode_words(name.trim()), addr: item[l + 1..r].trim().to_string() });
                continue;
            }
        }
        // addr (Name) or a bare address
        let (addr_part, comment) = match (item.find('('), item.rfind(')')) {
            (Some(l), Some(r)) if l < r => (format!("{}{}", &item[..l], &item[r + 1..]), item[l + 1..r].to_string()),
            _ => (item.clone(), String::new()),
        };
        let addr = addr_part.trim().trim_matches('"').to_string();
        if addr.contains('@') || !comment.is_empty() {
            out.push(Address { name: decode_words(comment.trim()), addr });
        } else {
            out.push(Address { name: decode_words(&addr), addr: String::new() });
        }
    }
    out
}

fn ip_regex() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)\b(?:\d{1,3}\.){3}\d{1,3}\b|ipv6:[0-9a-f:]+").expect("ip pattern"))
}

fn hop_of(raw: &str) -> Hop {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let time = collapsed.rsplit_once(';').and_then(|(_, d)| parse_date(d));
    let mut ips: Vec<String> = Vec::new();
    for m in ip_regex().find_iter(&collapsed) {
        let s = m.as_str();
        // Not a piece of a longer dotted number (`...2019.11.01.05.26.25` in a message id is not an address).
        let before = collapsed[..m.start()].chars().next_back();
        let mut after = collapsed[m.end()..].chars();
        let (a1, a2) = (after.next(), after.next());
        let embedded = s.contains('.') && (before.is_some_and(|c| c.is_ascii_digit() || c == '.') || a1.is_some_and(|c| c.is_ascii_digit()) || (a1 == Some('.') && a2.is_some_and(|c| c.is_ascii_digit())));
        if embedded {
            continue;
        }
        let ip = s.strip_prefix("IPv6:").or_else(|| s.strip_prefix("ipv6:")).unwrap_or(s).to_string();
        let ok = !ip.contains('.') || ip.split('.').all(|o| o.parse::<u16>().is_ok_and(|n| n <= 255));
        if ok && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    Hop { raw: collapsed, time, ips }
}

fn ids_in(v: &str) -> Vec<String> {
    v.split('<').skip(1).filter_map(|p| p.split_once('>').map(|(id, _)| format!("<{id}>"))).collect()
}

/// Decode a part's body by its Content-Transfer-Encoding.
fn decode_transfer(body: &[u8], cte: &str) -> Vec<u8> {
    match cte.trim().to_ascii_lowercase().as_str() {
        "base64" => base64_decode(body),
        "quoted-printable" => qp_decode(body, false),
        _ => body.to_vec(),
    }
}

pub fn sha256_hex(d: &[u8]) -> String {
    Sha256::digest(d).iter().map(|b| format!("{b:02x}")).collect()
}

/// Cut a multipart body into its parts (raw bytes, headers included).
fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let delim = format!("--{boundary}");
    let delim = delim.as_bytes();
    // (line start, line end incl. newline, is closing)
    let mut marks: Vec<(usize, usize, bool)> = Vec::new();
    let mut i = 0;
    while i < body.len() {
        let eol = body[i..].iter().position(|&b| b == b'\n').map_or(body.len(), |p| i + p);
        let line = &body[i..eol];
        if line.starts_with(delim) {
            let rest = line[delim.len()..].iter().copied().filter(|b| !b.is_ascii_whitespace()).collect::<Vec<u8>>();
            if rest.is_empty() {
                marks.push((i, (eol + 1).min(body.len()), false));
            } else if rest == b"--" {
                marks.push((i, (eol + 1).min(body.len()), true));
                break;
            }
        }
        i = eol + 1;
    }
    let mut parts = Vec::new();
    for w in 0..marks.len() {
        if marks[w].2 {
            break;
        }
        let start = marks[w].1;
        let mut end = marks.get(w + 1).map_or(body.len(), |m| m.0);
        // The line break before the next delimiter belongs to the delimiter.
        if end > start && body[end - 1] == b'\n' {
            end -= 1;
            if end > start && body[end - 1] == b'\r' {
                end -= 1;
            }
        }
        if start <= end {
            parts.push(&body[start..end]);
        }
    }
    parts
}

fn walk(headers: &[(String, String)], body: &[u8], depth: usize, msg: &mut Message) {
    if depth > MAX_DEPTH {
        msg.notes.push("parts nested too deeply; the rest was not read".to_string());
        return;
    }
    let ct = parse_value_with_params(header_of(headers, "content-type").unwrap_or("text/plain"));
    let kind = if ct.kind.is_empty() { "text/plain".to_string() } else { ct.kind.clone() };
    if kind.starts_with("multipart/") {
        match ct.param("boundary") {
            Some(b) if !b.is_empty() => {
                for part in split_multipart(body, b) {
                    let (h, b) = split_head(part);
                    walk(&parse_headers(h), b, depth + 1, msg);
                }
            }
            _ => msg.notes.push("multipart without a boundary".to_string()),
        }
        return;
    }
    let dispo = parse_value_with_params(header_of(headers, "content-disposition").unwrap_or(""));
    let cte = header_of(headers, "content-transfer-encoding").unwrap_or("");
    let data = decode_transfer(body, cte);
    let name = dispo.param("filename").or_else(|| ct.param("name")).map(decode_words).unwrap_or_default();
    let is_attachment = dispo.kind == "attachment" || !name.is_empty() || !(kind.starts_with("text/") || kind == "message/delivery-status");
    if kind == "message/rfc822" || kind == "message/global" {
        let inner = parse_message(&data);
        let name = if name.is_empty() { format!("{}.eml", if inner.subject.is_empty() { "message" } else { &inner.subject }) } else { name };
        push_attachment(msg, name, kind, dispo.kind, headers, data);
        return;
    }
    if !is_attachment && (kind == "text/plain" || kind == "text/html") {
        let text = decode_charset(&data, ct.param("charset").unwrap_or(""));
        let target = if kind == "text/html" { &mut msg.html } else { &mut msg.text };
        if !target.is_empty() {
            target.push_str("\n\n");
        }
        target.push_str(&text);
    } else {
        push_attachment(msg, name, kind, dispo.kind, headers, data);
    }
}

fn push_attachment(msg: &mut Message, name: String, kind: String, dispo: String, headers: &[(String, String)], data: Vec<u8>) {
    let content_id = header_of(headers, "content-id").unwrap_or("").trim().trim_matches(['<', '>']).to_string();
    msg.attachments.push(Attachment { name, content_type: kind, disposition: dispo, content_id, size: data.len(), sha256: sha256_hex(&data), data });
}

/// Read one message.
pub fn parse_message(raw: &[u8]) -> Message {
    let (head, body) = split_head(raw);
    let headers = parse_headers(head);
    let mut m = Message { headers: headers.clone(), ..Default::default() };
    let get = |n: &str| header_of(&headers, n).unwrap_or("").to_string();
    m.subject = decode_words(&get("subject"));
    m.from = parse_addresses(&get("from"));
    m.to = headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("to")).flat_map(|(_, v)| parse_addresses(v)).collect();
    m.cc = headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("cc")).flat_map(|(_, v)| parse_addresses(v)).collect();
    m.bcc = parse_addresses(&get("bcc"));
    m.reply_to = parse_addresses(&get("reply-to"));
    m.date_text = get("date");
    m.date = parse_date(&m.date_text);
    if !m.date_text.is_empty() && m.date.is_none() {
        m.notes.push(format!("date not understood: {}", m.date_text));
    }
    m.message_id = get("message-id");
    m.in_reply_to = get("in-reply-to");
    m.references = ids_in(&get("references"));
    m.received = headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("received")).map(|(_, v)| hop_of(v)).collect();
    m.labels = get("x-gmail-labels").split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    walk(&headers, body, 0, &mut m);
    m
}

// ---- mbox ----

#[derive(Debug, Clone)]
pub struct MboxEntry {
    /// The message's bytes: after its `From ` line, up to the blank line before the next one.
    pub start: usize,
    pub end: usize,
    /// The `From ` line without its line break.
    pub from_line: String,
    pub envelope_time: Option<i64>,
}

/// Is this the start of an mbox file (`From ` and a sender, then a date or more)?
pub fn looks_like_mbox(data: &[u8]) -> bool {
    data.starts_with(b"From ") && data.iter().take(200).filter(|&&b| b == b' ').count() >= 3
}

/// The messages of an mbox file. A message starts at a line beginning `From ` that follows an empty line (or the start
/// of the file).
pub fn split_mbox(data: &[u8]) -> Vec<MboxEntry> {
    let mut out: Vec<MboxEntry> = Vec::new();
    let mut prev_blank = true;
    let mut i = 0;
    while i < data.len() {
        let eol = data[i..].iter().position(|&b| b == b'\n').map_or(data.len(), |p| i + p);
        let line = &data[i..eol];
        let line_trim = line.strip_suffix(b"\r").unwrap_or(line);
        if prev_blank && line.starts_with(b"From ") && line.len() > 6 {
            // The previous message ends before the blank line that preceded this one.
            if let Some(p) = out.last_mut() {
                let mut e = i;
                if e > p.start && data[e - 1] == b'\n' {
                    e -= 1;
                    if e > p.start && data[e - 1] == b'\r' {
                        e -= 1;
                    }
                }
                p.end = e.max(p.start);
            }
            let from_line = String::from_utf8_lossy(line_trim).into_owned();
            let envelope_time = parse_envelope_date(&from_line);
            out.push(MboxEntry { start: (eol + 1).min(data.len()), end: data.len(), from_line, envelope_time });
        }
        prev_blank = line_trim.is_empty();
        i = eol + 1;
    }
    out
}

/// Undo mbox "From " quoting: `>From ` at the start of a line loses one `>` (also `>>From ` and so on).
pub fn unescape_from(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len());
    let mut at_line_start = true;
    let mut i = 0;
    while i < msg.len() {
        if at_line_start && msg[i] == b'>' {
            let mut j = i;
            while msg.get(j) == Some(&b'>') {
                j += 1;
            }
            if msg[j..].starts_with(b"From ") {
                out.extend_from_slice(&msg[i + 1..j]);
                i = j;
                at_line_start = false;
                continue;
            }
        }
        out.push(msg[i]);
        at_line_start = msg[i] == b'\n';
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_words_and_charsets() {
        assert_eq!(decode_words("=?utf-8?B?SGVsbG8gV29ybGQ=?="), "Hello World");
        assert_eq!(decode_words("=?iso-8859-1?Q?Caf=E9_au_lait?="), "Café au lait");
        assert_eq!(decode_words("=?UTF-8?Q?a?= =?UTF-8?Q?b?= c"), "ab c", "white space between encoded words is dropped");
        assert_eq!(decode_words("plain =? not a word"), "plain =? not a word");
        assert_eq!(decode_words("=?windows-1252?B?k3F1b3RlkQ==?="), "\u{201c}quote\u{2018}");
        assert_eq!(decode_charset(b"\xe9", "us-ascii"), "é", "invalid UTF-8 falls back to Windows-1252");
    }

    #[test]
    fn dates() {
        assert_eq!(parse_date("Fri, 1 Nov 2019 05:26:25 -0700 (PDT)"), Some(1572611185));
        assert_eq!(parse_date("1 Nov 2019 12:26:25 GMT"), Some(1572611185));
        assert_eq!(parse_date("Fri, 01 Nov 19 12:26 +0000"), Some(1572611160));
        assert_eq!(parse_date("Thu, 1 Jan 1970 00:00:00 +0000"), Some(0));
        assert_eq!(parse_date("not a date"), None);
        assert_eq!(parse_envelope_date("From 1649002346110201693@xxx Fri Nov 01 12:26:25 +0000 2019"), Some(1572611185));
        assert_eq!(parse_envelope_date("From bob@example.com Fri Nov  1 12:26:25 2019"), Some(1572611185));
    }

    #[test]
    fn addresses() {
        let a = parse_addresses("\"Doe, Jane\" <jane@x.org>, bob@y.net, =?utf-8?B?Sm9zw6k=?= <jose@z.es>, carol@w.com (Carol W), undisclosed-recipients:;");
        let d: Vec<String> = a.iter().map(Address::display).collect();
        assert_eq!(d[0], "Doe, Jane <jane@x.org>");
        assert_eq!(d[1], "bob@y.net");
        assert_eq!(d[2], "José <jose@z.es>");
        assert_eq!(d[3], "Carol W <carol@w.com>");
    }

    #[test]
    fn multipart_with_attachment_and_encodings() {
        let raw = b"From: A <a@x.org>\r\nTo: b@y.org\r\nSubject: =?utf-8?Q?Caf=C3=A9?=\r\nDate: Fri, 1 Nov 2019 05:26:25 -0700\r\nMessage-ID: <1@x>\r\nReceived: from mail.x.org ([10.1.2.3]) by mx.y.org; Fri, 1 Nov 2019 05:26:26 -0700\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"BB\"\r\n\r\npreamble\r\n--BB\r\nContent-Type: multipart/alternative; boundary=AA\r\n\r\n--AA\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCaf=E9 =\r\nau lait\r\n--AA\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Caf\xc3\xa9</p>\r\n--AA--\r\n--BB\r\nContent-Type: application/octet-stream; name*=utf-8''r%C3%A9sum%C3%A9.bin\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\nAAECAwQ=\r\n--BB--\r\nepilogue\r\n";
        let m = parse_message(raw);
        assert_eq!(m.subject, "Café");
        assert_eq!(m.date, Some(1572611185));
        assert_eq!(m.text, "Café au lait");
        assert_eq!(m.html, "<p>Café</p>");
        assert_eq!(m.attachments.len(), 1);
        assert_eq!(m.attachments[0].name, "résumé.bin");
        assert_eq!(m.attachments[0].data, vec![0, 1, 2, 3, 4]);
        assert_eq!(m.received.len(), 1);
        assert_eq!(m.received[0].ips, vec!["10.1.2.3"]);
        assert_eq!(m.received[0].time, Some(1572611186));
        assert!(m.notes.is_empty(), "{:?}", m.notes);
    }

    #[test]
    fn dotted_numbers_inside_ids_are_not_addresses() {
        let h = hop_of("from n3.cnn.com (n3.cnn.com. [198.2.131.231]) by mx.google.com with ESMTPS id 63si6024487ybp.373.2019.11.01.05.26.25 for <a@gmail.com>; Fri, 1 Nov 2019 05:26:25 -0700 (PDT)");
        assert_eq!(h.ips, vec!["198.2.131.231"]);
        let h = hop_of("from x ([10.0.0.1]) by y (HELO host 192.168.1.20.); Fri, 1 Nov 2019 05:26:25 -0700");
        assert_eq!(h.ips, vec!["10.0.0.1", "192.168.1.20"]);
        assert_eq!(h.time, Some(1572611185));
    }

    #[test]
    fn mbox_split_and_unescape() {
        let data = b"From a@x Fri Nov 01 12:26:25 +0000 2019\nSubject: one\n\nbody\n>From quoted\n\nFrom b@x Sat Nov 02 00:00:00 +0000 2019\nSubject: two\n\nbody2\n";
        assert!(looks_like_mbox(data));
        let e = split_mbox(data);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].envelope_time, Some(1572611185));
        let first = unescape_from(&data[e[0].start..e[0].end]);
        assert_eq!(String::from_utf8_lossy(&first), "Subject: one\n\nbody\nFrom quoted\n");
        assert_eq!(String::from_utf8_lossy(&data[e[1].start..e[1].end]), "Subject: two\n\nbody2\n");
        assert_eq!(parse_message(&first).subject, "one");
    }

    #[test]
    fn damaged_input_does_not_panic() {
        for raw in [&b""[..], b"\n\n", b"Content-Type: multipart/mixed\n\nx", b"Subject: =?utf-8?B?", b"Content-Type: multipart/mixed; boundary=\"\"\n\n--\n--"] {
            let _ = parse_message(raw);
        }
        let mut deep = String::new();
        for i in 0..40 {
            deep.push_str(&format!("Content-Type: multipart/mixed; boundary=B{i}\n\n--B{i}\n"));
        }
        let m = parse_message(deep.as_bytes());
        assert!(m.notes.iter().any(|n| n.contains("nested too deeply")));
    }
}
