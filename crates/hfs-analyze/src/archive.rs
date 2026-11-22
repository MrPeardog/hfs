//! Reading inside ZIP files (and the formats built on them: docx, xlsx, pptx, odt, ods, odp, epub, jar, apk) well
//! enough to search their text: the central directory, stored and deflated entries, and a tag stripper for XML parts.
//! Encrypted entries, ZIP64 archives and other compression methods are reported, not read.

use std::io::{self, Read};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    pub name: String,
    pub method: u16,
    pub flags: u16,
    pub compressed: u64,
    pub size: u64,
    local_offset: u64,
}

impl ZipEntry {
    pub fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }
    pub fn encrypted(&self) -> bool {
        self.flags & 1 != 0
    }
}

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o + 8).map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

/// The entries of a ZIP file held in memory (ZIP64 included), or `None` if it has no readable central directory.
pub fn zip_entries(data: &[u8]) -> Option<Vec<ZipEntry>> {
    if data.len() < 22 {
        return None;
    }
    // The end-of-central-directory record is within the last 64 KiB + 22 bytes.
    let lowest = data.len().saturating_sub(65_557);
    let eocd = (lowest..=data.len() - 22).rev().find(|&i| data[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])?;
    let mut count = u16_at(data, eocd + 10)? as u64;
    let mut cd_offset = u32_at(data, eocd + 16)? as u64;
    // A ZIP64 archive says so with maxed-out fields and a ZIP64 end record found through its locator just before.
    if (count == 0xFFFF || cd_offset == 0xFFFF_FFFF) && eocd >= 20 && u32_at(data, eocd - 20) == Some(0x0706_4b50) {
        let z64 = u64_at(data, eocd - 20 + 8)? as usize;
        if u32_at(data, z64)? == 0x0606_4b50 {
            count = u64_at(data, z64 + 32)?;
            cd_offset = u64_at(data, z64 + 48)?;
        }
    }
    let mut out = Vec::new();
    let mut p = cd_offset as usize;
    for _ in 0..count {
        if u32_at(data, p)? != 0x0201_4b50 {
            break;
        }
        let flags = u16_at(data, p + 8)?;
        let method = u16_at(data, p + 10)?;
        let mut compressed = u32_at(data, p + 20)? as u64;
        let mut size = u32_at(data, p + 24)? as u64;
        let (n, x, c) = (u16_at(data, p + 28)? as usize, u16_at(data, p + 30)? as usize, u16_at(data, p + 32)? as usize);
        let mut local_offset = u32_at(data, p + 42)? as u64;
        let raw = data.get(p + 46..p + 46 + n)?;
        // ZIP64 extra field (id 1): the 64-bit values of those fields that were maxed out, in this order.
        let extra = data.get(p + 46 + n..p + 46 + n + x)?;
        let mut e = 0;
        while e + 4 <= extra.len() {
            let (id, len) = (u16_at(extra, e)?, u16_at(extra, e + 2)? as usize);
            if id == 1 {
                let mut q = e + 4;
                for field in [&mut size, &mut compressed, &mut local_offset] {
                    let was_max = *field == 0xFFFF_FFFF;
                    if was_max && q + 8 <= e + 4 + len {
                        *field = u64_at(extra, q)?;
                        q += 8;
                    }
                }
            }
            e += 4 + len;
        }
        // Names are UTF-8 when bit 11 is set, otherwise code page 437; treat both as UTF-8 with replacement.
        out.push(ZipEntry { name: String::from_utf8_lossy(raw).into_owned(), method, flags, compressed, size, local_offset });
        p += 46 + n + x + c;
    }
    (!out.is_empty()).then_some(out)
}

/// The decompressed bytes of an entry, at most `max` of them. Errors for encrypted entries, methods other than
/// stored and deflate, and damaged data.
pub fn zip_read(data: &[u8], e: &ZipEntry, max: u64) -> io::Result<Vec<u8>> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    if e.encrypted() {
        return Err(bad("entry is encrypted"));
    }
    let o = e.local_offset as usize;
    if u32_at(data, o) != Some(0x0403_4b50) {
        return Err(bad("bad local header"));
    }
    let (n, x) = (u16_at(data, o + 26).ok_or_else(|| bad("short"))? as usize, u16_at(data, o + 28).ok_or_else(|| bad("short"))? as usize);
    let start = o + 30 + n + x;
    let body = data.get(start..start.saturating_add(e.compressed as usize)).ok_or_else(|| bad("entry runs past the end of the file"))?;
    let mut out = Vec::new();
    match e.method {
        0 => out.extend_from_slice(&body[..body.len().min(max as usize)]),
        8 => {
            flate2::read::DeflateDecoder::new(body).take(max).read_to_end(&mut out).map_err(|_| bad("damaged deflate data"))?;
        }
        m => return Err(bad(&format!("compression method {m} is not supported"))),
    }
    Ok(out)
}

/// The text of an XML part: tags removed, entities decoded, and a line break (or space for tabs) where a paragraph,
/// row, cell, list item, table row or break ends, so words split over formatting runs stay whole.
pub fn xml_text(xml: &[u8]) -> String {
    let s = String::from_utf8_lossy(xml);
    let mut out = String::with_capacity(s.len() / 2);
    let mut rest: &str = &s;
    while let Some(lt) = rest.find('<') {
        decode_entities(&rest[..lt], &mut out);
        rest = &rest[lt..];
        if let Some(r) = rest.strip_prefix("<![CDATA[") {
            let end = r.find("]]>").unwrap_or(r.len());
            out.push_str(&r[..end]);
            rest = &r[(end + 3).min(r.len())..];
            continue;
        }
        if rest.starts_with("<!--") {
            rest = rest.find("-->").map_or("", |e| &rest[e + 3..]);
            continue;
        }
        let Some(gt) = rest.find('>') else { break };
        let tag = &rest[1..gt];
        let name = tag.trim_start_matches('/').split(|c: char| c.is_whitespace() || c == '/').next().unwrap_or("");
        let closing = tag.starts_with('/');
        let local = name.rsplit(':').next().unwrap_or(name);
        match (closing, local) {
            (true, "p" | "h" | "tr" | "row" | "c" | "si" | "li" | "tc" | "table-cell" | "table-row") | (false, "br" | "line-break" | "cr") => {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            (false, "tab") | (true, "tab") => out.push(' '),
            _ => {}
        }
        rest = &rest[gt + 1..];
    }
    decode_entities(rest, &mut out);
    out
}

pub(crate) fn decode_entities(s: &str, out: &mut String) {
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        let Some(semi) = rest.find(';').filter(|&i| i <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..semi];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            // The commonest HTML names (the XML stripper is also used for HTML text).
            "nbsp" => Some('\u{a0}'),
            "copy" => Some('\u{a9}'),
            "reg" => Some('\u{ae}'),
            "trade" => Some('\u{2122}'),
            "hellip" => Some('\u{2026}'),
            "mdash" => Some('\u{2014}'),
            "ndash" => Some('\u{2013}'),
            "lsquo" => Some('\u{2018}'),
            "rsquo" => Some('\u{2019}'),
            "ldquo" => Some('\u{201c}'),
            "rdquo" => Some('\u{201d}'),
            "bull" => Some('\u{2022}'),
            "euro" => Some('\u{20ac}'),
            "eacute" => Some('\u{e9}'),
            "egrave" => Some('\u{e8}'),
            "agrave" => Some('\u{e0}'),
            "aacute" => Some('\u{e1}'),
            "iacute" => Some('\u{ed}'),
            "oacute" => Some('\u{f3}'),
            "uacute" => Some('\u{fa}'),
            "ntilde" => Some('\u{f1}'),
            "uuml" => Some('\u{fc}'),
            "ouml" => Some('\u{f6}'),
            "auml" => Some('\u{e4}'),
            "ccedil" => Some('\u{e7}'),
            "szlig" => Some('\u{df}'),
            e if e.starts_with("#x") || e.starts_with("#X") => u32::from_str_radix(&e[2..], 16).ok().and_then(char::from_u32),
            e if e.starts_with('#') => e[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        match ch {
            Some(c) => out.push(c),
            None => out.push_str(&rest[..=semi]),
        }
        rest = &rest[semi + 1..];
    }
    out.push_str(rest);
}

/// Does this ZIP entry hold XML text (so [`xml_text`] applies)?
pub fn is_xml_part(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".xml") || n.ends_with(".xhtml")
}

/// Relationship, content-type and theme parts of an Office or OpenDocument file: bookkeeping, not content.
pub fn is_bookkeeping_part(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".rels") || n.ends_with("[content_types].xml") || n.contains("/theme/") || n.contains("_rels/") || n == "mimetype" || n == "meta-inf/manifest.xml"
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    /// Build a ZIP in memory: (name, data, deflate?).
    pub fn make_zip(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let (mut out, mut central) = (Vec::new(), Vec::new());
        for (name, data, deflate) in files {
            let comp: Vec<u8> = if *deflate {
                let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
                e.write_all(data).unwrap();
                e.finish().unwrap()
            } else {
                data.to_vec()
            };
            let offset = out.len() as u32;
            let method: u16 = if *deflate { 8 } else { 0 };
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0]);
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&[0, 0, 0, 0]); // time, date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc (not checked)
            out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&comp);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&[0, 0, 0, 0]);
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// The same archive written the ZIP64 way: sizes and offsets maxed out in the central directory with the real
    /// values in an extra field, and a ZIP64 end record with its locator.
    fn make_zip64(files: &[(&str, &[u8])]) -> Vec<u8> {
        let (mut out, mut central) = (Vec::new(), Vec::new());
        for (name, data) in files {
            let offset = out.len() as u64;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&[45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&16u16.to_le_bytes());
            out.extend_from_slice(&(data.len() as u64).to_le_bytes());
            out.extend_from_slice(&(data.len() as u64).to_le_bytes());
            out.extend_from_slice(data);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            central.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&28u16.to_le_bytes());
            central.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
            central.extend_from_slice(&1u16.to_le_bytes());
            central.extend_from_slice(&24u16.to_le_bytes());
            central.extend_from_slice(&(data.len() as u64).to_le_bytes());
            central.extend_from_slice(&(data.len() as u64).to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
        }
        let cd_offset = out.len() as u64;
        out.extend_from_slice(&central);
        let z64_at = out.len() as u64;
        out.extend_from_slice(&0x0606_4b50u32.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&(files.len() as u64).to_le_bytes());
        out.extend_from_slice(&(files.len() as u64).to_le_bytes());
        out.extend_from_slice(&(central.len() as u64).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0x0706_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&z64_at.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&0xFFFFu16.to_le_bytes());
        out.extend_from_slice(&0xFFFFu16.to_le_bytes());
        out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn reads_zip64_archives() {
        let z = make_zip64(&[("a.txt", b"first zip64 entry"), ("dir/b.bin", b"second entry, stored")]);
        let e = zip_entries(&z).unwrap();
        assert_eq!(e.iter().map(|x| (x.name.as_str(), x.size)).collect::<Vec<_>>(), vec![("a.txt", 17), ("dir/b.bin", 20)]);
        assert_eq!(zip_read(&z, &e[0], 100).unwrap(), b"first zip64 entry");
        assert_eq!(zip_read(&z, &e[1], 100).unwrap(), b"second entry, stored");
    }

    #[test]
    fn reads_stored_and_deflated_entries() {
        let big = "hello world ".repeat(1000);
        let z = make_zip(&[("a.txt", b"stored text", false), ("dir/", b"", false), ("b/c.xml", big.as_bytes(), true)]);
        let e = zip_entries(&z).unwrap();
        assert_eq!(e.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), vec!["a.txt", "dir/", "b/c.xml"]);
        assert!(e[1].is_dir());
        assert_eq!(zip_read(&z, &e[0], 1 << 20).unwrap(), b"stored text");
        assert_eq!(zip_read(&z, &e[2], 1 << 20).unwrap(), big.as_bytes());
        assert_eq!(zip_read(&z, &e[2], 100).unwrap().len(), 100, "capped");
        assert!(e[2].compressed < e[2].size);
    }

    #[test]
    fn damaged_and_unsupported_input_is_refused() {
        assert!(zip_entries(b"not a zip at all, just text of some length....").is_none());
        let z = make_zip(&[("a.txt", b"x", false)]);
        let mut e = zip_entries(&z).unwrap();
        e[0].method = 99;
        assert!(zip_read(&z, &e[0], 10).unwrap_err().to_string().contains("not supported"));
        e[0].method = 0;
        e[0].flags = 1;
        assert!(zip_read(&z, &e[0], 10).unwrap_err().to_string().contains("encrypted"));
        e[0].flags = 0;
        e[0].compressed = 1 << 30;
        assert!(zip_read(&z, &e[0], 10).is_err());
        assert!(zip_entries(&z[..z.len() - 10]).is_none(), "cut off in the end record");
    }

    #[test]
    fn xml_text_joins_runs_and_breaks_paragraphs() {
        let xml = br#"<?xml version="1.0"?><w:document><w:body><w:p><w:r><w:t>Hel</w:t></w:r><w:r><w:t>lo &amp; welcome</w:t></w:r></w:p><w:p><w:r><w:t xml:space="preserve">second &lt;line&gt; &#65;&#x42;</w:t><w:tab/><w:t>x</w:t></w:r></w:p><!-- hidden --><x><![CDATA[raw <b>]]></x></w:body></w:document>"#;
        assert_eq!(xml_text(xml), "Hello & welcome\nsecond <line> AB x\nraw <b>");
        assert_eq!(xml_text(b"<si><t>one</t></si><si><t>two</t></si>"), "one\ntwo\n");
        assert_eq!(xml_text(b"fish &chips; & more"), "fish &chips; & more");
    }

    #[test]
    fn which_parts_are_content() {
        assert!(is_xml_part("word/document.xml") && is_xml_part("xl/sharedStrings.xml") && is_xml_part("content.xml") && !is_xml_part("a.png"));
        assert!(is_bookkeeping_part("[Content_Types].xml") && is_bookkeeping_part("word/_rels/document.xml.rels") && is_bookkeeping_part("word/theme/theme1.xml") && is_bookkeeping_part("META-INF/manifest.xml"));
        assert!(!is_bookkeeping_part("word/document.xml") && !is_bookkeeping_part("media/image1.png"));
    }
}
