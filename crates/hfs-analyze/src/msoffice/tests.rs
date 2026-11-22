use super::*;
use crate::cfb::tests::build;

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn docs(data: &[u8]) -> Vec<(String, String)> {
    match extract(data) {
        OleText::Docs { docs, .. } => docs.into_iter().map(|d| (d.part, d.text)).collect(),
        other => panic!("{other:?}"),
    }
}

/// A Word 97 file: a WordDocument stream with a FIB and the pieces of text, and a table stream with the CLX.
fn word_file(pieces: &[(&str, bool)], ccp_text: u32, ccp_hdd: u32, encrypted: bool) -> Vec<u8> {
    let mut wd = vec![0u8; 4096];
    wd[0..2].copy_from_slice(&0xA5ECu16.to_le_bytes());
    wd[2..4].copy_from_slice(&0x00C1u16.to_le_bytes());
    let flags: u16 = 0x0200 | if encrypted { 0x0100 } else { 0 };
    wd[0x0A..0x0C].copy_from_slice(&flags.to_le_bytes());
    wd[32..34].copy_from_slice(&14u16.to_le_bytes()); // csw
    wd[62..64].copy_from_slice(&22u16.to_le_bytes()); // cslw
    wd[64 + 12..64 + 16].copy_from_slice(&ccp_text.to_le_bytes()); // ccpText = rgLw[3]
    wd[64 + 20..64 + 24].copy_from_slice(&ccp_hdd.to_le_bytes()); // ccpHdd = rgLw[5]
    wd[152..154].copy_from_slice(&93u16.to_le_bytes()); // cbRgFcLcb
    // The text, from offset 1024 on; compressed pieces are 8-bit, the others UTF-16.
    let mut at = 1024usize;
    let (mut plc_cps, mut plc_pcds) = (vec![0u32], Vec::<u8>::new());
    let mut cp = 0u32;
    for (text, compressed) in pieces {
        let bytes: Vec<u8> = if *compressed { text.chars().map(|c| if c == '\u{f6}' { 0xF6 } else { c as u8 }).collect() } else { utf16le(text) };
        let n = if *compressed { bytes.len() } else { bytes.len() / 2 } as u32;
        wd[at..at + bytes.len()].copy_from_slice(&bytes);
        let fc = if *compressed { ((at * 2) as u32) | 0x4000_0000 } else { at as u32 };
        plc_pcds.extend_from_slice(&[0, 0]);
        plc_pcds.extend_from_slice(&fc.to_le_bytes());
        plc_pcds.extend_from_slice(&[0, 0]);
        cp += n;
        plc_cps.push(cp);
        at += bytes.len() + 16;
    }
    let mut plc: Vec<u8> = plc_cps.iter().flat_map(|c| c.to_le_bytes()).collect();
    plc.extend(plc_pcds);
    let mut clx = vec![0x01u8, 2, 0, 0xAA, 0xBB]; // a Prc to skip
    clx.push(0x02);
    clx.extend_from_slice(&(plc.len() as u32).to_le_bytes());
    clx.extend(plc);
    wd[418..422].copy_from_slice(&0u32.to_le_bytes()); // fcClx: at the start of the table stream
    wd[422..426].copy_from_slice(&(clx.len() as u32).to_le_bytes());
    build(&[("WordDocument", &wd), ("1Table", &clx)])
}

#[test]
fn word_text_comes_from_the_piece_table_with_mixed_encodings_and_fields() {
    let p1 = "Hello w\u{f6}rld\r";
    let p2 = "\u{13} HYPERLINK \"http://x\" \u{14}link text\u{15} and cell\u{7}next\u{b}line\r";
    let f = word_file(&[(p1, true), (p2, false)], p1.chars().count() as u32 + p2.chars().count() as u32, 0, false);
    let d = docs(&f);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].1, "Hello w\u{f6}rld\nlink text and cell\tnext\nline\n");
    // The text after ccpText (headers, footnotes...) is its own part.
    let f = word_file(&[("Body\r", true), ("Header text\r", false)], 5, 12, false);
    let d = docs(&f);
    assert_eq!((d[0].0.as_str(), d[0].1.trim()), ("", "Body"));
    assert_eq!(d[1].1.trim(), "Header text");
    assert!(d[1].0.contains("headers"));
    // An encrypted document is recognised.
    assert_eq!(extract(&word_file(&[("x\r", true)], 2, 0, true)), OleText::Encrypted);
}

#[test]
fn encrypted_office_packages_and_unknown_ole_files() {
    assert_eq!(extract(&build(&[("EncryptionInfo", b"x"), ("EncryptedPackage", b"y")])), OleText::Encrypted);
    assert_eq!(extract(&build(&[("SomethingElse", b"x")])), OleText::Unknown);
    assert_eq!(extract(b"plain"), OleText::Unknown);
}

fn rec(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut v = ty.to_le_bytes().to_vec();
    v.extend_from_slice(&(body.len() as u16).to_le_bytes());
    v.extend_from_slice(body);
    v
}

#[test]
fn excel_shared_strings_continue_across_records_and_change_width() {
    let mut wb = rec(0x0809, &[0, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let mut sheet = vec![0u8; 6];
    sheet.extend_from_slice(&[5, 0]);
    sheet.extend_from_slice(b"Sheet");
    sheet.insert(6, 0);
    wb.extend(rec(0x0085, &[&[0u8; 6][..], &[5, 0], b"Sheet"].concat()));
    // The SST: 3 strings. The second is long and wide, cut in the middle by the record end; its continuation starts
    // with a flag byte (here 8-bit: the width changes between records).
    let first = "plain";
    let mut sst = Vec::new();
    sst.extend_from_slice(&3u32.to_le_bytes());
    sst.extend_from_slice(&3u32.to_le_bytes());
    sst.extend_from_slice(&(first.len() as u16).to_le_bytes());
    sst.push(0);
    sst.extend_from_slice(first.as_bytes());
    // second string "ab\u{e9}CDEF" : 7 characters, wide, only the first three in this record
    sst.extend_from_slice(&7u16.to_le_bytes());
    sst.push(1);
    sst.extend(utf16le("ab\u{e9}"));
    wb.extend(rec(0x00FC, &sst));
    let mut cont = vec![0u8]; // continuation: 8-bit now
    cont.extend_from_slice(b"CDEF");
    // third string, rich text with 1 run and extended data of 3 bytes: "run" + 4 + 3 bytes skipped
    cont.extend_from_slice(&3u16.to_le_bytes());
    cont.push(0x08 | 0x04);
    cont.extend_from_slice(&1u16.to_le_bytes());
    cont.extend_from_slice(&3u32.to_le_bytes());
    cont.extend_from_slice(b"run");
    cont.extend_from_slice(&[0, 0, 0, 0]);
    cont.extend_from_slice(&[9, 9, 9]);
    wb.extend(rec(0x003C, &cont));
    wb.extend(rec(0x000A, &[]));
    let f = build(&[("Workbook", &wb)]);
    let d = docs(&f);
    assert_eq!(d[0], ("<sheet names>".to_string(), "Sheet".to_string()));
    assert_eq!(d[1].1, "plain\nab\u{e9}CDEF\nrun");
    // FILEPASS means encrypted.
    let mut enc = rec(0x0809, &[0, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    enc.extend(rec(0x002F, &[0, 0, 1, 0]));
    assert_eq!(extract(&build(&[("Workbook", &enc)])), OleText::Encrypted);
}

fn ppt_rec(ver: u16, ty: u16, body: &[u8]) -> Vec<u8> {
    let mut v = ver.to_le_bytes().to_vec();
    v.extend_from_slice(&ty.to_le_bytes());
    v.extend_from_slice(&(body.len() as u32).to_le_bytes());
    v.extend_from_slice(body);
    v
}

#[test]
fn powerpoint_text_atoms_are_read_inside_containers() {
    let inner = [ppt_rec(0, 0x0FA0, &utf16le("Slide title")), ppt_rec(0, 0x0FA8, b"Body \x93text\x94\rsecond"), ppt_rec(0, 0x0FA8, b"Body \x93text\x94\rsecond"), ppt_rec(0, 0x0FBA, &utf16le("Name"))].concat();
    let doc = [ppt_rec(0x000F, 0x03EE, &ppt_rec(0x000F, 0x03F3, &inner)), ppt_rec(0, 0x1011, b"binary junk")].concat();
    let d = docs(&build(&[("PowerPoint Document", &doc), ("Current User", b"x")]));
    assert_eq!(d[0].1, "Slide title\nBody \u{201c}text\u{201d}\nsecond\nName");
}

#[test]
fn outlook_messages_give_headers_body_and_attachment_names() {
    let f = build(&[
        ("__substg1.0_0037001F", &utf16le("Quarterly report")),
        ("__substg1.0_0C1A001F", &utf16le("Alice Example")),
        ("__substg1.0_0E04001E", b"Bob Example"),
        ("__substg1.0_1000001F", &utf16le("Please see the attached figures.\r\nRegards")),
        ("__substg1.0_007D001F", &utf16le("Received: from mail.example.com")),
        ("__properties_version1.0", &[0u8; 32]),
    ]);
    let d = docs(&f);
    assert_eq!(d[0].0, "<message>");
    assert_eq!(d[0].1, "Subject: Quarterly report\nFrom: Alice Example\nTo: Bob Example\n");
    assert_eq!(d[1], (String::new(), "Please see the attached figures.\r\nRegards".to_string()));
    assert_eq!(d[2].0, "<transport headers>");
}
