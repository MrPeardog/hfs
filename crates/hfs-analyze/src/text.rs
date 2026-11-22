//! Getting the searchable text out of a file's bytes, for the index: plain text in the usual encodings (UTF-8,
//! UTF-16 with or without a byte-order mark, Windows-1252), HTML, RTF, and ZIP-based documents (docx, xlsx, pptx,
//! odt, ...) part by part. Anything else is reported as skipped, with the reason, so an examiner knows what the
//! index does not cover (PDF, legacy Office files, binaries).

#![allow(clippy::chunks_exact_to_as_chunks)]

use crate::archive;
use crate::msoffice::{self, OleText};
use crate::pdf::{self, PdfText};

/// Text of one part of a file: `part` is `""` for the file itself, otherwise the ZIP entry it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Doc {
    pub part: String,
    pub text: String,
}

/// Why a file produced no text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Skip {
    /// Not text: images, programs, databases, compressed data.
    Binary,
    /// A PDF with no readable structure.
    Pdf,
    /// An OLE2 file that is not Word, Excel, PowerPoint or an Outlook message.
    LegacyOffice,
    /// Encrypted (password-protected PDF, Word, Excel; an encrypted Office package).
    Encrypted,
    /// No text in it (empty, or blank).
    Empty,
}

impl Skip {
    pub fn label(self) -> &'static str {
        match self {
            Skip::Binary => "binary (not text)",
            Skip::Pdf => "PDF (unreadable)",
            Skip::LegacyOffice => "other OLE2 file",
            Skip::Encrypted => "encrypted",
            Skip::Empty => "no text",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Limits {
    /// Most characters kept per part; the rest is dropped (and `truncated` is set).
    pub max_text: usize,
    /// Largest ZIP entry that is read.
    pub entry_limit: u64,
    /// Most PDF pages read.
    pub max_pages: usize,
    /// For files that are not text: the readable strings in them instead of nothing (`None`: skip such files).
    pub strings: Option<StringsOptions>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_text: 16 << 20, entry_limit: 64 << 20, max_pages: 5000, strings: None }
    }
}

#[derive(Debug, Clone)]
pub struct StringsOptions {
    /// Shortest run of characters kept.
    pub min_len: usize,
    /// Most bytes of strings kept per file.
    pub max_bytes: usize,
}

impl Default for StringsOptions {
    fn default() -> Self {
        StringsOptions { min_len: 6, max_bytes: 1 << 20 }
    }
}

/// The readable strings of binary data, one per line: runs of printable ASCII, and runs of UTF-16 text (little endian,
/// at either alignment) whose characters are Latin. Repeated strings are kept once.
pub fn strings(data: &[u8], o: &StringsOptions) -> String {
    let mut seen = std::collections::HashSet::new();
    let mut out = String::new();
    let mut add = |out: &mut String, s: &str| -> bool {
        if s.chars().count() >= o.min_len && s.chars().any(|c| c.is_alphanumeric()) && seen.insert(s.to_string()) {
            if out.len() + s.len() + 1 > o.max_bytes {
                return false;
            }
            out.push_str(s);
            out.push('\n');
        }
        true
    };
    let printable = |b: u8| (0x20..0x7F).contains(&b) || b == b'\t';
    let mut start = None;
    for (i, &b) in data.iter().enumerate().chain(std::iter::once((data.len(), &0u8))) {
        match (printable(b) && i < data.len(), start) {
            (true, None) => start = Some(i),
            (false, Some(st)) => {
                start = None;
                if i - st >= o.min_len && !add(&mut out, &String::from_utf8_lossy(&data[st..i])) {
                    return out;
                }
            }
            _ => {}
        }
    }
    for align in 0..2usize {
        let mut run = String::new();
        let mut i = align;
        while i + 1 < data.len() + 1 {
            let unit = if i + 1 < data.len() { Some(u16::from_le_bytes([data[i], data[i + 1]])) } else { None };
            match unit {
                Some(u) if (u < 0x7F && printable(u as u8)) || (!run.is_empty() && (0xA0..0x250).contains(&u)) => run.push(char::from_u32(u as u32).unwrap_or(' ')),
                _ => {
                    if run.chars().count() >= o.min_len && !add(&mut out, &run) {
                        return out;
                    }
                    run.clear();
                }
            }
            i += 2;
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Extraction {
    Docs { docs: Vec<Doc>, truncated: bool, notes: Vec<String> },
    Skipped(Skip),
}

const CP1252_HIGH: [u32; 32] = [
    0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x8D, 0x017D, 0x8F, 0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x9D, 0x017E,
    0x0178,
];

pub(crate) fn cp1252(b: &[u8]) -> String {
    b.iter()
        .map(|&c| match c {
            0x80..=0x9F => char::from_u32(CP1252_HIGH[(c - 0x80) as usize]).unwrap_or('\u{fffd}'),
            _ => c as char,
        })
        .collect()
}

pub(crate) fn utf16(b: &[u8], le: bool) -> String {
    char::decode_utf16(b.chunks_exact(2).map(|p| if le { u16::from_le_bytes([p[0], p[1]]) } else { u16::from_be_bytes([p[0], p[1]]) })).map(|r| r.unwrap_or('\u{fffd}')).collect()
}

/// Valid UTF-8, except that the last character may be cut short (a sample taken from the middle of a longer file).
fn utf8_allowing_cut(b: &[u8]) -> bool {
    match std::str::from_utf8(b) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(),
    }
}

/// Is this sample plain text in a single-byte or UTF-8 encoding? (Few control characters, no NULs.)
fn looks_like_text(sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }
    let bad = sample.iter().filter(|&&c| c == 0 || (c < 0x20 && !matches!(c, b'\t' | b'\n' | b'\r' | 0x0c | 0x1b))).count();
    if bad * 100 > sample.len() {
        return false;
    }
    // Mostly ASCII, or valid UTF-8; otherwise treat a high share of 8-bit bytes as not text.
    let high = sample.iter().filter(|&&c| c >= 0x80).count();
    high * 10 <= sample.len() * 3 || utf8_allowing_cut(sample)
}

/// Text of a byte string in whichever encoding fits: BOMs first, then UTF-16 without a mark (NUL every other byte),
/// then UTF-8, then Windows-1252. `None` if it does not look like text at all.
pub fn decode_text(b: &[u8]) -> Option<String> {
    if let Some(r) = b.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Some(String::from_utf8_lossy(r).into_owned());
    }
    if let Some(r) = b.strip_prefix(&[0xFF, 0xFE]) {
        return Some(utf16(r, true));
    }
    if let Some(r) = b.strip_prefix(&[0xFE, 0xFF]) {
        return Some(utf16(r, false));
    }
    let sample = &b[..b.len().min(64 << 10)];
    if sample.len() >= 4 {
        let pairs = sample.len() / 2;
        let (even_nul, odd_nul) = (0..pairs).fold((0usize, 0usize), |(e, o), i| (e + usize::from(sample[2 * i] == 0), o + usize::from(sample[2 * i + 1] == 0)));
        // ASCII-range text in UTF-16: a NUL beside most letters, and few elsewhere.
        if odd_nul * 10 >= pairs * 7 && even_nul * 20 <= pairs {
            return Some(utf16(b, true));
        }
        if even_nul * 10 >= pairs * 7 && odd_nul * 20 <= pairs {
            return Some(utf16(b, false));
        }
    }
    if !looks_like_text(sample) {
        return None;
    }
    Some(match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => {
            // A cut at the end of a long file is not a reason to call it 8-bit text.
            let valid = utf8_allowing_cut(sample);
            if valid {
                String::from_utf8_lossy(b).into_owned()
            } else {
                cp1252(b)
            }
        }
    })
}

fn find_ci(hay: &str, needle: &str, from: usize) -> Option<usize> {
    let h = hay.as_bytes();
    let n = needle.as_bytes();
    (from..h.len().saturating_sub(n.len().saturating_sub(1))).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
}

/// HTML as text: scripts and styles dropped, tags removed, entities decoded, block tags become line breaks.
pub fn html_text(html: &str) -> String {
    let mut s = html.to_string();
    for tag in ["script", "style"] {
        let (open, close) = (format!("<{tag}"), format!("</{tag}"));
        let mut from = 0;
        while let Some(a) = find_ci(&s, &open, from) {
            let Some(c) = find_ci(&s, &close, a) else {
                s.truncate(a);
                break;
            };
            let end = s[c..].find('>').map_or(s.len(), |g| c + g + 1);
            s.replace_range(a..end, "");
            from = a;
        }
    }
    // The XML stripper knows paragraph-like tags; add the HTML ones as breaks first.
    for t in ["</div>", "</h1>", "</h2>", "</h3>", "</h4>", "</h5>", "</h6>", "</title>", "</ul>", "</ol>", "<hr>"] {
        let mut from = 0;
        while let Some(a) = find_ci(&s, t, from) {
            s.replace_range(a..a + t.len(), "<br/>");
            from = a + 5;
        }
    }
    archive::xml_text(s.as_bytes()).replace('\u{a0}', " ")
}

/// RTF as text: control words dropped, `\par` and `\line` become line breaks, `\'hh` and `\uN` are decoded, and the
/// font, colour, style, info and picture groups (and `{\*...}` destinations) are skipped.
pub fn rtf_text(rtf: &str) -> String {
    let b = rtf.as_bytes();
    let (mut out, mut i, mut depth, mut skip_depth) = (String::new(), 0usize, 0usize, None::<usize>);
    let mut raw: Vec<u8> = Vec::new();
    let flush = |raw: &mut Vec<u8>, out: &mut String| {
        if !raw.is_empty() {
            out.push_str(&cp1252(raw));
            raw.clear();
        }
    };
    while i < b.len() {
        match b[i] {
            b'{' => {
                depth += 1;
                i += 1;
                // A group that starts with \* or a skipped destination is dropped whole.
                if skip_depth.is_none() {
                    let rest = &rtf[i..];
                    if rest.starts_with("\\*") || ["\\fonttbl", "\\colortbl", "\\stylesheet", "\\info", "\\pict", "\\header", "\\footer", "\\object"].iter().any(|d| rest.starts_with(d)) {
                        skip_depth = Some(depth);
                    }
                }
            }
            b'}' => {
                if skip_depth == Some(depth) {
                    skip_depth = None;
                }
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'\\' => {
                i += 1;
                if i >= b.len() {
                    break;
                }
                let c = b[i];
                if matches!(c, b'\\' | b'{' | b'}') {
                    if skip_depth.is_none() {
                        raw.push(c);
                    }
                    i += 1;
                } else if c == b'\'' {
                    if let Some(h) = rtf.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                        if skip_depth.is_none() {
                            raw.push(h);
                        }
                    }
                    i += 3;
                } else if c.is_ascii_alphabetic() {
                    let start = i;
                    while i < b.len() && b[i].is_ascii_alphabetic() {
                        i += 1;
                    }
                    let word = &rtf[start..i];
                    let num_start = i;
                    if i < b.len() && (b[i] == b'-' || b[i].is_ascii_digit()) {
                        i += 1;
                        while i < b.len() && b[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                    let num: Option<i32> = rtf[num_start..i].parse().ok();
                    if i < b.len() && b[i] == b' ' {
                        i += 1;
                    }
                    if skip_depth.is_none() {
                        flush(&mut raw, &mut out);
                        match word {
                            "par" | "line" | "sect" | "page" => out.push('\n'),
                            "tab" | "cell" => out.push(' '),
                            "row" => out.push('\n'),
                            "u" => {
                                if let Some(n) = num {
                                    let cp = if n < 0 { (n + 65536) as u32 } else { n as u32 };
                                    out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                                    // The substitute character after \uN is skipped.
                                    if i < b.len() && b[i] != b'\\' && b[i] != b'{' && b[i] != b'}' {
                                        i += 1;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                } else {
                    i += 1;
                }
            }
            b'\r' | b'\n' => i += 1,
            c => {
                if skip_depth.is_none() {
                    raw.push(c);
                }
                i += 1;
            }
        }
    }
    flush(&mut raw, &mut out);
    out
}

fn cap(mut s: String, max: usize, truncated: &mut bool) -> String {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        *truncated = true;
    }
    s
}

fn ext_of(name: &str) -> String {
    name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

/// Text of a single (non-ZIP) file by its content and its name.
fn single(name: &str, data: &[u8]) -> Option<String> {
    let text = decode_text(data)?;
    let ext = ext_of(name);
    let head: String = text.chars().take(512).collect::<String>().to_ascii_lowercase();
    if text.trim_start().starts_with("{\\rtf") {
        return Some(rtf_text(&text));
    }
    if matches!(ext.as_str(), "htm" | "html" | "xhtml" | "mht") || head.contains("<html") || head.contains("<!doctype html") {
        return Some(html_text(&text));
    }
    Some(text)
}

/// The searchable text of a file, given its name (for the extension) and all its bytes.
pub fn extract(name: &str, data: &[u8], lim: &Limits) -> Extraction {
    if data.iter().all(|&b| b == 0) {
        return Extraction::Skipped(Skip::Empty);
    }
    let mut truncated = false;
    let mut notes = Vec::new();
    if data.starts_with(b"PK\x03\x04") {
        if let Some(entries) = archive::zip_entries(data) {
            let mut docs = Vec::new();
            let names: String = entries.iter().filter(|e| !e.is_dir()).map(|e| format!("{}\n", e.name)).collect();
            if !names.is_empty() {
                docs.push(Doc { part: "<entry names>".into(), text: names });
            }
            for e in entries.iter().filter(|e| !e.is_dir() && !archive::is_bookkeeping_part(&e.name)) {
                if e.encrypted() {
                    notes.push(format!("{} is encrypted", e.name));
                    continue;
                }
                if e.size > lim.entry_limit {
                    notes.push(format!("{} is too large ({} bytes)", e.name, e.size));
                    continue;
                }
                let bytes = match archive::zip_read(data, e, lim.entry_limit) {
                    Ok(b) => b,
                    Err(err) => {
                        // One note per file is enough: the first entry says why (usually an unsupported compression method).
                        if notes.is_empty() {
                            notes.push(format!("{} could not be read: {err} (other entries of this file may be affected)", e.name));
                        }
                        continue;
                    }
                };
                let text = if archive::is_xml_part(&e.name) { Some(archive::xml_text(&bytes)) } else if matches!(ext_of(&e.name).as_str(), "txt" | "csv" | "json" | "md" | "log" | "ini" | "cfg" | "html" | "htm" | "css" | "js" | "py" | "rtf" | "svg" | "tex" | "yml" | "yaml") { single(&e.name, &bytes) } else { None };
                if let Some(t) = text.filter(|t| !t.trim().is_empty()) {
                    docs.push(Doc { part: e.name.clone(), text: cap(t, lim.max_text, &mut truncated) });
                }
            }
            return Extraction::Docs { docs, truncated, notes };
        }
    }
    let with_strings = |skip: Skip| -> Extraction {
        match &lim.strings {
            Some(o) => {
                let t = strings(data, o);
                if t.trim().is_empty() {
                    Extraction::Skipped(skip)
                } else {
                    Extraction::Docs { docs: vec![Doc { part: "<strings>".into(), text: t }], truncated: false, notes: Vec::new() }
                }
            }
            None => Extraction::Skipped(skip),
        }
    };
    if data.starts_with(b"%PDF") || (data.len() > 8 && data[..data.len().min(1024)].windows(5).any(|w| w == b"%PDF-")) {
        return match pdf::extract(data, lim.max_pages) {
            PdfText::Encrypted => Extraction::Skipped(Skip::Encrypted),
            PdfText::Invalid => with_strings(Skip::Pdf),
            PdfText::Pages { pages, info, notes: pn } => {
                let mut docs = Vec::new();
                if !info.trim().is_empty() {
                    docs.push(Doc { part: "<document info>".into(), text: info });
                }
                for (n, t) in pages {
                    docs.push(Doc { part: format!("page {n}"), text: cap(t, lim.max_text, &mut truncated) });
                }
                if docs.is_empty() {
                    return Extraction::Skipped(Skip::Empty);
                }
                notes.extend(pn);
                Extraction::Docs { docs, truncated, notes }
            }
        };
    }
    if crate::cfb::Cfb::is_cfb(data) {
        return match msoffice::extract(data) {
            OleText::Encrypted => Extraction::Skipped(Skip::Encrypted),
            OleText::Unknown => with_strings(Skip::LegacyOffice),
            OleText::Docs { docs, notes: on } => {
                if docs.is_empty() {
                    return with_strings(Skip::Empty);
                }
                notes.extend(on);
                let docs = docs.into_iter().map(|d| Doc { text: cap(d.text, lim.max_text, &mut truncated), ..d }).collect();
                Extraction::Docs { docs, truncated, notes }
            }
        };
    }
    match single(name, data) {
        Some(t) if !t.trim().is_empty() => Extraction::Docs { docs: vec![Doc { part: String::new(), text: cap(t, lim.max_text, &mut truncated) }], truncated, notes },
        Some(_) => Extraction::Skipped(Skip::Empty),
        None => with_strings(Skip::Binary),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::tests::make_zip;

    fn utf16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn one(e: Extraction) -> String {
        match e {
            Extraction::Docs { docs, .. } => {
                assert_eq!(docs.len(), 1);
                docs[0].text.clone()
            }
            Extraction::Skipped(s) => panic!("skipped: {s:?}"),
        }
    }

    #[test]
    fn decodes_the_usual_encodings() {
        let l = Limits::default();
        assert_eq!(one(extract("a.txt", "plain caf\u{e9} \u{2014} text".as_bytes(), &l)), "plain caf\u{e9} \u{2014} text");
        assert_eq!(one(extract("a.txt", b"\xEF\xBB\xBFbom text", &l)), "bom text");
        let mut le = vec![0xFF, 0xFE];
        le.extend(utf16le("utf-16 \u{e9}t\u{e9}"));
        assert_eq!(one(extract("a.txt", &le, &l)), "utf-16 \u{e9}t\u{e9}");
        let mut be = vec![0xFE, 0xFF];
        be.extend("big endian".encode_utf16().flat_map(u16::to_be_bytes));
        assert_eq!(one(extract("a.txt", &be, &l)), "big endian");
        // No byte-order mark: found by the NUL in every other byte (either way round).
        assert_eq!(one(extract("log.txt", &utf16le("registry export without a mark"), &l)), "registry export without a mark");
        assert_eq!(one(extract("log.txt", &"big endian no mark".encode_utf16().flat_map(u16::to_be_bytes).collect::<Vec<_>>(), &l)), "big endian no mark");
        // Windows-1252: 0x93/0x94 are curly quotes, 0xE9 is e-acute, and it is not valid UTF-8.
        assert_eq!(one(extract("old.txt", b"\x93quoted\x94 caf\xE9 \x80", &l)), "\u{201c}quoted\u{201d} caf\u{e9} \u{20ac}");
    }

    #[test]
    fn binary_empty_pdf_and_office_are_skipped_with_reasons() {
        let l = Limits::default();
        let skip = |name: &str, d: &[u8]| match extract(name, d, &l) {
            Extraction::Skipped(s) => s,
            e => panic!("{e:?}"),
        };
        let mut png = vec![0x89, b'P', b'N', b'G', 13, 10, 26, 10];
        png.extend((0..4000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8));
        assert_eq!(skip("a.png", &png), Skip::Binary);
        assert_eq!(skip("zeros.dat", &[0u8; 5000]), Skip::Empty);
        assert_eq!(skip("blank.txt", b"   \r\n\t \n"), Skip::Empty);
        assert_eq!(skip("a.pdf", b"%PDF-1.7\nno objects at all in here"), Skip::Pdf);
        assert_eq!(skip("b.pdf", b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj"), Skip::Empty);
        assert_eq!(skip("a.doc", &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0, 0, 0]), Skip::LegacyOffice);
        assert_eq!(skip("a.pdf", b"%PDF-1.4\ntrailer << /Encrypt 3 0 R /Root 1 0 R >>\n1 0 obj << >> endobj"), Skip::Encrypted);
        assert_eq!(skip("empty", b""), Skip::Empty);
    }

    #[test]
    fn html_and_rtf_become_text() {
        let l = Limits::default();
        let html = b"<!DOCTYPE html><html><head><title>Plan</title><style>p{color:red}</style><script>var secret = 1;</script></head><body><div>First&nbsp;line</div><p>caf&eacute; &amp; more</p><!-- c --></body></html>";
        let t = one(extract("a.html", html, &l));
        assert!(t.contains("Plan") && t.contains("First line") && t.contains("& more"));
        assert!(!t.contains("secret") && !t.contains("color") && !t.contains('<'));
        let rtf = b"{\\rtf1\\ansi{\\fonttbl{\\f0 Arial;}}{\\colortbl;\\red0;}{\\*\\generator Word;}\\pard Hello \\b bold\\b0  caf\\'e9\\par second \\u8364? line\\par}";
        let t = one(extract("a.rtf", rtf, &l));
        assert_eq!(t.trim(), "Hello bold caf\u{e9}\nsecond \u{20ac} line");
        assert!(!t.contains("Arial") && !t.contains("generator"));
    }

    #[test]
    fn zip_documents_give_one_doc_per_text_part() {
        let doc = br#"<w:document><w:p><w:r><w:t>Meeting</w:t></w:r><w:r><w:t> notes</w:t></w:r></w:p></w:document>"#;
        let z = make_zip(&[("[Content_Types].xml", b"<Types>bookkeeping</Types>", true), ("word/document.xml", doc, true), ("word/media/image1.png", b"\x89PNG\r\n\x1a\n\0\0\0", false), ("notes.txt", b"plain note", false)]);
        let Extraction::Docs { docs, .. } = extract("report.docx", &z, &Limits::default()) else { panic!() };
        let parts: Vec<(&str, String)> = docs.iter().map(|d| (d.part.as_str(), d.text.trim().to_string())).collect();
        assert_eq!(parts[0].0, "<entry names>");
        assert!(parts[0].1.contains("word/media/image1.png"));
        assert_eq!(parts[1], ("word/document.xml", "Meeting notes".to_string()));
        assert_eq!(parts[2], ("notes.txt", "plain note".to_string()));
        assert_eq!(parts.len(), 3, "bookkeeping and binary parts are not text");
    }

    #[test]
    fn long_text_is_cut_and_flagged() {
        let l = Limits { max_text: 100, ..Default::default() };
        let big = "word ".repeat(1000);
        let Extraction::Docs { docs, truncated, .. } = extract("big.txt", big.as_bytes(), &l) else { panic!() };
        assert!(truncated && docs[0].text.len() <= 100);
        let non_ascii = "\u{e9}".repeat(200);
        let Extraction::Docs { docs, .. } = extract("n.txt", non_ascii.as_bytes(), &l) else { panic!() };
        assert!(docs[0].text.len() <= 100 && docs[0].text.chars().all(|c| c == '\u{e9}'), "cut on a character boundary");
    }
}

#[cfg(test)]
mod cut_tests {
    use super::*;

    #[test]
    fn long_non_ascii_utf8_is_text_even_when_the_sample_ends_inside_a_character() {
        // Bulgarian: two bytes per letter, so a 64 KiB sample of 100 KiB ends mid-character about half the time.
        for pad in [0usize, 1] {
            let s = format!("{}{}", "a".repeat(pad), "\u{431}\u{44a}\u{43b}\u{433}\u{430}\u{440}\u{441}\u{43a}\u{438} ".repeat(8000));
            let Extraction::Docs { docs, .. } = extract("language.bg.xml", s.as_bytes(), &Limits::default()) else { panic!("skipped") };
            assert!(docs[0].text.starts_with(&"a".repeat(pad)) && docs[0].text.contains("\u{431}\u{44a}\u{43b}\u{433}\u{430}\u{440}\u{441}\u{43a}\u{438}"));
        }
        let cjk = "\u{65e5}\u{672c}\u{8a9e}\u{306e}\u{30c6}\u{30ad}\u{30b9}\u{30c8}".repeat(9000);
        assert!(matches!(extract("language.ja.xml", cjk.as_bytes(), &Limits::default()), Extraction::Docs { .. }));
    }
}
