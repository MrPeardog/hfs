//! Compressed RTF (`PidTagRtfCompressed`, "LZFu") and a small RTF reader that recovers plain text or the HTML that
//! Outlook wraps inside RTF ([MS-OXRTFCP], [MS-OXRTFEX]).

const PREBUF: &[u8] = b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";

/// Decompress a compressed-RTF blob; `None` when it is damaged or not LZFu / uncompressed RTF.
pub fn decompress(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 16 {
        return None;
    }
    let raw_size = u32::from_le_bytes(data[4..8].try_into().ok()?) as usize;
    let kind = &data[8..12];
    if kind == b"MELA" {
        return Some(data[16..].iter().copied().take(raw_size).collect());
    }
    if kind != b"LZFu" || raw_size > 512 << 20 {
        return None;
    }
    let mut dict = [0u8; 4096];
    dict[..PREBUF.len()].copy_from_slice(PREBUF);
    let mut wpos = PREBUF.len();
    let mut out: Vec<u8> = Vec::with_capacity(raw_size.min(1 << 24));
    let mut i = 16;
    'outer: while i < data.len() {
        let control = data[i];
        i += 1;
        for bit in 0..8 {
            if control & (1 << bit) != 0 {
                if i + 1 >= data.len() {
                    break 'outer;
                }
                let (b0, b1) = (data[i] as usize, data[i + 1] as usize);
                i += 2;
                let offset = (b0 << 4) | (b1 >> 4);
                let len = (b1 & 0xF) + 2;
                if offset == wpos % 4096 {
                    break 'outer; // end marker
                }
                for k in 0..len {
                    let c = dict[(offset + k) % 4096];
                    out.push(c);
                    dict[wpos % 4096] = c;
                    wpos += 1;
                }
            } else {
                if i >= data.len() {
                    break 'outer;
                }
                let c = data[i];
                i += 1;
                out.push(c);
                dict[wpos % 4096] = c;
                wpos += 1;
            }
            if out.len() >= raw_size {
                break 'outer;
            }
        }
    }
    out.truncate(raw_size);
    Some(out)
}

fn hexv(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// What an RTF document says it contains.
pub enum Rtf {
    /// HTML that was encapsulated in the RTF.
    Html(String),
    Text(String),
}

/// Read RTF: the encapsulated HTML when there is some (`\fromhtml`), else the text.
pub fn read(rtf: &[u8]) -> Rtf {
    let from_html = rtf.windows(9).any(|w| w == b"\\fromhtml");
    let mut out = String::new();
    // group stack: (skip output, is htmltag)
    let mut stack: Vec<(bool, bool)> = vec![(false, false)];
    let mut html_rtf = false; // \htmlrtf in effect: RTF-only content
    let mut uc_skip = 0usize;
    let mut i = 0;
    let mut pending_star = false;
    let mut codepage = 1252u32;
    while i < rtf.len() {
        let b = rtf[i];
        match b {
            b'{' => {
                let parent = *stack.last().unwrap_or(&(false, false));
                stack.push(parent);
                pending_star = false;
                i += 1;
            }
            b'}' => {
                if stack.len() > 1 {
                    stack.pop();
                }
                i += 1;
            }
            b'\\' => {
                i += 1;
                let Some(&c) = rtf.get(i) else { break };
                if matches!(c, b'\\' | b'{' | b'}') {
                    if uc_skip > 0 {
                        uc_skip -= 1;
                    } else if emit(&stack, html_rtf, from_html) {
                        out.push(c as char);
                    }
                    i += 1;
                } else if c == b'\'' {
                    let v = rtf.get(i + 1).copied().and_then(hexv).zip(rtf.get(i + 2).copied().and_then(hexv)).map(|(h, l)| h * 16 + l);
                    i += 3;
                    if let Some(v) = v {
                        if uc_skip > 0 {
                            uc_skip -= 1;
                        } else if emit(&stack, html_rtf, from_html) {
                            out.push_str(&super::ltp::decode_ansi(&[v], codepage));
                        }
                    }
                } else if c == b'*' {
                    pending_star = true;
                    i += 1;
                } else if c.is_ascii_alphabetic() {
                    let start = i;
                    while i < rtf.len() && rtf[i].is_ascii_alphabetic() {
                        i += 1;
                    }
                    let word = std::str::from_utf8(&rtf[start..i]).unwrap_or("");
                    let neg = rtf.get(i) == Some(&b'-');
                    if neg {
                        i += 1;
                    }
                    let nstart = i;
                    while i < rtf.len() && rtf[i].is_ascii_digit() {
                        i += 1;
                    }
                    let num: Option<i64> = std::str::from_utf8(&rtf[nstart..i]).ok().and_then(|s| s.parse().ok()).map(|n: i64| if neg { -n } else { n });
                    if rtf.get(i) == Some(&b' ') {
                        i += 1;
                    }
                    let top = stack.last_mut().unwrap();
                    if pending_star {
                        pending_star = false;
                        if word == "htmltag" {
                            // HTML source text: shown even where \htmlrtf is on
                            top.1 = true;
                        } else if !matches!(word, "mhtmltag" | "htmltag") {
                            // other destinations (\*\generator, \*\pgdsc, ...) carry no text
                            top.0 = true;
                        } else {
                            top.0 = true;
                        }
                    }
                    match word {
                        "ansicpg" => {
                            if let Some(n) = num {
                                codepage = n as u32;
                            }
                        }
                        "fonttbl" | "colortbl" | "stylesheet" | "info" | "pict" | "object" | "header" | "footer" | "themedata" | "datastore" | "latentstyles" | "listtable" | "listoverridetable" | "rsidtbl" => top.0 = true,
                        "htmlrtf" => html_rtf = num != Some(0),
                        "par" | "line" => {
                            if emit(&stack, html_rtf, from_html) {
                                out.push('\n');
                            }
                        }
                        "tab" => {
                            if emit(&stack, html_rtf, from_html) {
                                out.push('\t');
                            }
                        }
                        "u" => {
                            if let Some(n) = num {
                                let cp = if n < 0 { (n + 65536) as u32 } else { n as u32 };
                                if emit(&stack, html_rtf, from_html) {
                                    out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                                }
                                uc_skip = 1;
                            }
                        }
                        _ => {}
                    }
                } else {
                    // control symbol such as \~ (no-break space) or \- ; \<newline> is a paragraph
                    if (c == b'\n' || c == b'\r') && emit(&stack, html_rtf, from_html) {
                        out.push('\n');
                    } else if c == b'~' && emit(&stack, html_rtf, from_html) {
                        out.push('\u{a0}');
                    }
                    i += 1;
                }
            }
            b'\r' | b'\n' => i += 1,
            _ => {
                if uc_skip > 0 {
                    uc_skip -= 1;
                } else if emit(&stack, html_rtf, from_html) {
                    out.push(b as char);
                }
                i += 1;
            }
        }
    }
    if from_html {
        Rtf::Html(out)
    } else {
        Rtf::Text(out)
    }
}

/// Is text at this point part of the output? (Skipped destinations are not; with encapsulated HTML, text under \htmlrtf is not
/// unless it is inside an `\htmltag` group.)
fn emit(stack: &[(bool, bool)], html_rtf: bool, from_html: bool) -> bool {
    let (skip, tag) = *stack.last().unwrap_or(&(false, false));
    if tag {
        return true;
    }
    if skip {
        return false;
    }
    !(from_html && html_rtf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dictionary_prefix_is_207_bytes() {
        assert_eq!(PREBUF.len(), 207);
    }

    #[test]
    fn uncompressed_form_and_literals_decode() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&(12u32 + 3).to_le_bytes());
        blob.extend_from_slice(&3u32.to_le_bytes());
        blob.extend_from_slice(b"MELA");
        blob.extend_from_slice(&0u32.to_le_bytes());
        blob.extend_from_slice(b"abc");
        assert_eq!(decompress(&blob).unwrap(), b"abc");
    }

    #[test]
    fn rtf_text_and_encapsulated_html_are_recovered() {
        let t = read(b"{\\rtf1\\ansi{\\fonttbl{\\f0 Arial;}}Hello \\b world\\b0 \\par caf\\'e9 \\u8364?}");
        match t {
            Rtf::Text(s) => assert_eq!(s.trim(), "Hello world\ncafé €"),
            _ => panic!(),
        }
        let h = read(b"{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag19 <p>}\\htmlrtf {\\par}\\htmlrtf0 Hi {\\*\\htmltag27 </p>}}");
        match h {
            Rtf::Html(s) => assert_eq!(s.trim(), "<p>Hi </p>"),
            _ => panic!(),
        }
    }
}
