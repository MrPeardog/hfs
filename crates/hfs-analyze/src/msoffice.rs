//! Text from legacy Microsoft Office files (OLE2 containers): Word 97-2003 (.doc, through the piece table), Excel
//! 97-2003 (.xls, the shared string table, sheet names and text cells), PowerPoint 97-2003 (.ppt, the text atoms) and
//! Outlook messages (.msg, the property streams). Encrypted files are recognised and not read.

use crate::cfb::Cfb;
use crate::text::{cp1252, utf16, Doc};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OleText {
    /// Text found, as one or more parts.
    Docs { docs: Vec<Doc>, notes: Vec<String> },
    /// The file is password protected or otherwise encrypted.
    Encrypted,
    /// An OLE2 file that is none of the above.
    Unknown,
}

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The text of an OLE2 file, whichever kind of Office file it is.
pub fn extract(data: &[u8]) -> OleText {
    let Some(cfb) = Cfb::parse(data) else { return OleText::Unknown };
    let streams = cfb.streams();
    let has = |n: &str| streams.iter().any(|(p, _)| p.eq_ignore_ascii_case(n));
    if has("EncryptedPackage") || has("EncryptionInfo") {
        return OleText::Encrypted;
    }
    let mut notes = Vec::new();
    let docs = if has("WordDocument") {
        match word(&cfb) {
            Ok(d) => d,
            Err(WordError::Encrypted) => return OleText::Encrypted,
            Err(WordError::Other(n)) => {
                notes.push(n);
                Vec::new()
            }
        }
    } else if has("Workbook") || has("Book") {
        match excel(&cfb) {
            Ok(d) => d,
            Err(Encrypted) => return OleText::Encrypted,
        }
    } else if has("PowerPoint Document") {
        powerpoint(&cfb)
    } else if streams.iter().any(|(p, _)| p.starts_with("__substg1.0_") || p.eq_ignore_ascii_case("__properties_version1.0")) {
        outlook_message(&cfb)
    } else {
        return OleText::Unknown;
    };
    OleText::Docs { docs: docs.into_iter().filter(|d| !d.text.trim().is_empty()).collect(), notes }
}

// ---------------------------------------------------------------- Word

enum WordError {
    Encrypted,
    Other(String),
}

/// Word control characters to plain text: paragraph and cell ends, field codes dropped (their results kept).
fn word_clean(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    // One entry per open field: true while inside its instruction (before the separator).
    let mut fields: Vec<bool> = Vec::new();
    for c in raw.chars() {
        match c {
            '\u{13}' => fields.push(true),
            '\u{14}' => {
                if let Some(f) = fields.last_mut() {
                    *f = false;
                }
            }
            '\u{15}' => {
                fields.pop();
            }
            _ if fields.iter().any(|&instr| instr) => {}
            '\r' | '\u{b}' | '\u{c}' => out.push('\n'),
            '\u{7}' => out.push('\t'),
            '\u{1e}' => out.push('-'),
            '\u{1}' | '\u{2}' | '\u{8}' | '\u{1f}' | '\0' => {}
            c => out.push(c),
        }
    }
    out
}

fn word(cfb: &Cfb) -> Result<Vec<Doc>, WordError> {
    let bad = |m: &str| WordError::Other(m.to_string());
    let wd = cfb.read_path("WordDocument").ok_or_else(|| bad("no WordDocument stream"))?;
    if u16_at(&wd, 0) != Some(0xA5EC) && u16_at(&wd, 0) != Some(0xA5DC) {
        return Err(bad("not a Word 97 or later document"));
    }
    let flags = u16_at(&wd, 0x0A).ok_or_else(|| bad("short FIB"))?;
    if flags & 0x0100 != 0 {
        return Err(WordError::Encrypted);
    }
    let csw = u16_at(&wd, 32).ok_or_else(|| bad("short FIB"))? as usize;
    let cslw_at = 34 + csw * 2;
    let cslw = u16_at(&wd, cslw_at).ok_or_else(|| bad("short FIB"))? as usize;
    let lw = cslw_at + 2;
    let ccp = |i: usize| -> u64 { if i < cslw { u32_at(&wd, lw + 4 * i).unwrap_or(0) as u64 } else { 0 } };
    let main_len = ccp(3);
    let total: u64 = (3..=10).filter(|&i| i != 6).map(ccp).sum();
    let fclcb_at = lw + cslw * 4;
    let blob = fclcb_at + 2;
    let (fc_clx, lcb_clx) = (u32_at(&wd, blob + 33 * 8), u32_at(&wd, blob + 33 * 8 + 4));
    let table_name = if flags & 0x0200 != 0 { "1Table" } else { "0Table" };
    let table = cfb.read_path(table_name);
    let pieces = match (fc_clx, lcb_clx, &table) {
        (Some(fc), Some(lcb), Some(t)) if lcb > 0 => clx_pieces(t.get(fc as usize..(fc as usize).saturating_add(lcb as usize)).unwrap_or(&[])),
        _ => None,
    };
    let text: String = match pieces {
        Some(p) => piece_text(&wd, &p, total),
        None => {
            // No piece table (Word 6/95, or a damaged file): the text is one run of 8-bit characters between
            // fcMin and fcMac.
            let (min, mac) = (u32_at(&wd, 0x18).unwrap_or(0) as usize, u32_at(&wd, 0x1C).unwrap_or(0) as usize);
            cp1252(wd.get(min..mac.min(wd.len())).unwrap_or(&[]))
        }
    };
    let chars: Vec<char> = text.chars().collect();
    let split = (main_len as usize).min(chars.len());
    let main: String = chars[..split].iter().collect();
    let rest: String = chars[split..].iter().collect();
    let mut docs = vec![Doc { part: String::new(), text: word_clean(&main) }];
    if !rest.trim().is_empty() {
        docs.push(Doc { part: "<notes, headers, comments, text boxes>".into(), text: word_clean(&rest) });
    }
    Ok(docs)
}

struct Piece {
    cp_start: u64,
    cp_end: u64,
    /// File offset in the WordDocument stream of the first character.
    offset: usize,
    wide: bool,
}

fn clx_pieces(clx: &[u8]) -> Option<Vec<Piece>> {
    let mut p = 0;
    while p < clx.len() {
        match clx[p] {
            0x01 => p += 3 + u16_at(clx, p + 1)? as usize,
            0x02 => {
                let lcb = u32_at(clx, p + 1)? as usize;
                let plc = clx.get(p + 5..p + 5 + lcb)?;
                if lcb < 4 {
                    return None;
                }
                let n = (lcb - 4) / 12;
                let mut out = Vec::with_capacity(n);
                for i in 0..n {
                    let (a, b) = (u32_at(plc, 4 * i)? as u64, u32_at(plc, 4 * (i + 1))? as u64);
                    let pcd = (n + 1) * 4 + i * 8;
                    let fc = u32_at(plc, pcd + 2)?;
                    let compressed = fc & 0x4000_0000 != 0;
                    let fc = fc & 0x3FFF_FFFF;
                    out.push(Piece { cp_start: a, cp_end: b, offset: if compressed { (fc / 2) as usize } else { fc as usize }, wide: !compressed });
                }
                return Some(out);
            }
            _ => return None,
        }
    }
    None
}

fn piece_text(wd: &[u8], pieces: &[Piece], limit: u64) -> String {
    let mut out = String::new();
    for pc in pieces {
        if pc.cp_start >= limit {
            break;
        }
        let end = pc.cp_end.min(limit);
        let n = end.saturating_sub(pc.cp_start) as usize;
        if pc.wide {
            let bytes = wd.get(pc.offset..(pc.offset + n * 2).min(wd.len())).unwrap_or(&[]);
            out.push_str(&utf16(bytes, true));
        } else {
            let bytes = wd.get(pc.offset..(pc.offset + n).min(wd.len())).unwrap_or(&[]);
            out.push_str(&cp1252(bytes));
        }
    }
    out
}

// ---------------------------------------------------------------- Excel

struct Encrypted;

/// Reads strings that may continue into the next record (CONTINUE), which starts again with a flag byte for the width.
struct SstReader<'a> {
    segs: Vec<&'a [u8]>,
    seg: usize,
    pos: usize,
}

impl<'a> SstReader<'a> {
    fn avail(&self) -> usize {
        self.segs.get(self.seg).map_or(0, |s| s.len().saturating_sub(self.pos))
    }

    fn byte(&mut self) -> Option<u8> {
        while self.avail() == 0 {
            self.seg += 1;
            self.pos = 0;
            self.segs.get(self.seg)?;
        }
        let b = self.segs[self.seg][self.pos];
        self.pos += 1;
        Some(b)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes([self.byte()?, self.byte()?]))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes([self.byte()?, self.byte()?, self.byte()?, self.byte()?]))
    }

    fn skip(&mut self, mut n: usize) -> Option<()> {
        while n > 0 {
            if self.avail() == 0 {
                self.seg += 1;
                self.pos = 0;
                self.segs.get(self.seg)?;
                continue;
            }
            let k = n.min(self.avail());
            self.pos += k;
            n -= k;
        }
        Some(())
    }

    /// One XLUnicodeRichExtendedString.
    fn string(&mut self) -> Option<String> {
        let cch = self.u16()? as usize;
        let flags = self.byte()?;
        let rich = flags & 0x08 != 0;
        let ext = flags & 0x04 != 0;
        let runs = if rich { self.u16()? as usize } else { 0 };
        let ext_len = if ext { self.u32()? as usize } else { 0 };
        let mut wide = flags & 0x01 != 0;
        let mut out = String::with_capacity(cch);
        let mut left = cch;
        while left > 0 {
            if self.avail() == 0 {
                // The string goes on in the next segment, which begins with its own width flag.
                self.seg += 1;
                self.pos = 0;
                self.segs.get(self.seg)?;
                wide = self.byte()? & 0x01 != 0;
                continue;
            }
            let unit = if wide { 2 } else { 1 };
            let n = left.min(self.avail() / unit);
            if n == 0 {
                // A two-byte character split across the boundary: take a byte from each side.
                let lo = self.byte()?;
                let hi = self.byte()?;
                out.push(char::from_u32(u16::from_le_bytes([lo, hi]) as u32).unwrap_or('\u{fffd}'));
                left -= 1;
                continue;
            }
            let bytes = &self.segs[self.seg][self.pos..self.pos + n * unit];
            if wide {
                out.push_str(&utf16(bytes, true));
            } else {
                out.push_str(&cp1252(bytes));
            }
            self.pos += n * unit;
            left -= n;
        }
        self.skip(runs * 4)?;
        self.skip(ext_len)?;
        Some(out)
    }
}

fn short_string(d: &[u8]) -> Option<String> {
    // ShortXLUnicodeString: cch u8, flags u8, characters.
    let cch = *d.first()? as usize;
    let wide = d.get(1)? & 1 != 0;
    let body = d.get(2..)?;
    Some(if wide { utf16(body.get(..cch * 2)?, true) } else { cp1252(body.get(..cch)?) })
}

fn excel(cfb: &Cfb) -> Result<Vec<Doc>, Encrypted> {
    let wb = cfb.read_path("Workbook").or_else(|| cfb.read_path("Book")).unwrap_or_default();
    let (mut sheets, mut strings, mut cells) = (Vec::<String>::new(), Vec::<String>::new(), Vec::<String>::new());
    let mut p = 0;
    let mut biff8 = true;
    while p + 4 <= wb.len() {
        let (ty, len) = (u16_at(&wb, p).unwrap_or(0), u16_at(&wb, p + 2).unwrap_or(0) as usize);
        let Some(body) = wb.get(p + 4..p + 4 + len) else { break };
        match ty {
            0x0809 | 0x0009 => {
                // BOF: version 0x0600 is BIFF8.
                if p == 0 {
                    biff8 = u16_at(body, 0).is_some_and(|v| v >= 0x0600);
                }
            }
            0x002F => return Err(Encrypted), // FILEPASS
            0x0085 => {
                // BOUNDSHEET: offset u32, state u8, type u8, name.
                if let Some(n) = body.get(6..).and_then(|b| if biff8 { short_string(b) } else { b.first().and_then(|&c| b.get(1..1 + c as usize)).map(cp1252) }) {
                    sheets.push(n);
                }
            }
            0x00FC => {
                // SST: total u32, unique u32, strings; CONTINUE records follow.
                let mut segs: Vec<&[u8]> = vec![body.get(8..).unwrap_or(&[])];
                let mut q = p + 4 + len;
                while q + 4 <= wb.len() && u16_at(&wb, q) == Some(0x003C) {
                    let l = u16_at(&wb, q + 2).unwrap_or(0) as usize;
                    match wb.get(q + 4..q + 4 + l) {
                        Some(b) => segs.push(b),
                        None => break,
                    }
                    q += 4 + l;
                }
                let unique = u32_at(body, 4).unwrap_or(0) as usize;
                let mut r = SstReader { segs, seg: 0, pos: 0 };
                for _ in 0..unique {
                    match r.string() {
                        Some(s) => strings.push(s),
                        None => break,
                    }
                }
            }
            0x0204 => {
                // LABEL: row, col, xf, string (BIFF8 unicode; BIFF5 8-bit with a 16-bit length).
                if let Some(b) = body.get(6..) {
                    let s = if biff8 {
                        let cch = u16_at(b, 0).unwrap_or(0) as usize;
                        let wide = b.get(2).is_some_and(|f| f & 1 != 0);
                        b.get(3..).and_then(|c| if wide { c.get(..cch * 2).map(|x| utf16(x, true)) } else { c.get(..cch).map(cp1252) })
                    } else {
                        let cch = u16_at(b, 0).unwrap_or(0) as usize;
                        b.get(2..2 + cch).map(cp1252)
                    };
                    cells.extend(s);
                }
            }
            _ => {}
        }
        p += 4 + len;
    }
    let mut docs = Vec::new();
    if !sheets.is_empty() {
        docs.push(Doc { part: "<sheet names>".into(), text: sheets.join("\n") });
    }
    let mut text = strings.join("\n");
    for c in cells {
        text.push('\n');
        text.push_str(&c);
    }
    docs.push(Doc { part: String::new(), text });
    Ok(docs)
}

// ---------------------------------------------------------------- PowerPoint

fn ppt_records(d: &[u8], out: &mut Vec<String>, depth: usize) {
    let mut p = 0;
    while p + 8 <= d.len() {
        let ver_inst = u16_at(d, p).unwrap_or(0);
        let ty = u16_at(d, p + 2).unwrap_or(0);
        let len = u32_at(d, p + 4).unwrap_or(0) as usize;
        let Some(body) = d.get(p + 8..p + 8 + len) else { break };
        if ver_inst & 0x000F == 0x000F && depth < 32 {
            ppt_records(body, out, depth + 1);
        } else {
            match ty {
                0x0FA0 | 0x0FBA => out.push(utf16(body, true)), // TextCharsAtom, CString
                0x0FA8 => out.push(cp1252(body)),                // TextBytesAtom
                _ => {}
            }
        }
        p += 8 + len;
    }
}

fn powerpoint(cfb: &Cfb) -> Vec<Doc> {
    let d = cfb.read_path("PowerPoint Document").unwrap_or_default();
    let mut texts = Vec::new();
    ppt_records(&d, &mut texts, 0);
    let mut lines: Vec<String> = Vec::new();
    for t in texts {
        let t = t.replace(['\r', '\u{b}'], "\n");
        let t = t.trim();
        if !t.is_empty() && lines.last().is_none_or(|l| l != t) {
            lines.push(t.to_string());
        }
    }
    vec![Doc { part: String::new(), text: lines.join("\n") }]
}

// ---------------------------------------------------------------- Outlook .msg

fn outlook_message(cfb: &Cfb) -> Vec<Doc> {
    let prop = |id: &str| -> Option<String> {
        for (suffix, wide) in [("001F", true), ("001E", false)] {
            if let Some(b) = cfb.read_path(&format!("__substg1.0_{id}{suffix}")) {
                let t = if wide { utf16(&b, true) } else { cp1252(&b) };
                return Some(t.trim_end_matches('\0').to_string());
            }
        }
        None
    };
    let mut head = String::new();
    for (label, id) in [("Subject", "0037"), ("From", "0C1A"), ("From address", "5D01"), ("From address", "0C1F"), ("To", "0E04"), ("Cc", "0E03"), ("Bcc", "0E02")] {
        if let Some(v) = prop(id).filter(|v| !v.trim().is_empty()) {
            head.push_str(&format!("{label}: {v}\n"));
        }
    }
    let mut docs = vec![Doc { part: "<message>".into(), text: head }];
    if let Some(b) = prop("1000") {
        docs.push(Doc { part: String::new(), text: b });
    } else if let Some(h) = cfb.read_path("__substg1.0_10130102") {
        // Only an HTML body.
        docs.push(Doc { part: String::new(), text: crate::text::html_text(&String::from_utf8_lossy(&h)) });
    }
    if let Some(h) = prop("007D") {
        docs.push(Doc { part: "<transport headers>".into(), text: h });
    }
    let mut attachments = String::new();
    for (path, _) in cfb.streams() {
        if path.starts_with("__attach_version1.0_") && (path.ends_with("/__substg1.0_3707001F") || path.ends_with("/__substg1.0_3001001F")) {
            if let Some(b) = cfb.read_path(&path) {
                attachments.push_str(&format!("Attachment: {}\n", utf16(&b, true).trim_end_matches('\0')));
            }
        }
    }
    if !attachments.is_empty() {
        docs.push(Doc { part: "<attachments>".into(), text: attachments });
    }
    docs
}

#[cfg(test)]
mod tests;
