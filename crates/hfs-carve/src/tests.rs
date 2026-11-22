//! Tests build small, valid files of each format with encoders written here (independent of the sizers) and check
//! that they are found with their exact length, that damaged or cut-off ones are not reported, and that noise gives
//! nothing. The real-file check (every sample file of a test disk carved byte-exact) is in the progress notes.

use super::*;
use hfs_image::MemImage;

fn carve_with(data: Vec<u8>, extents: &[Extent], opts: &Options) -> Vec<Hit> {
    let img = MemImage(data);
    let mut hits = Vec::new();
    carve(&img, extents, opts, &mut |_, _| Ok(()), &mut |h| {
        hits.push(h);
        Ok(())
    })
    .unwrap();
    hits
}

/// Carve a whole buffer as one extent, headers tried every `align` bytes.
fn carve_all(data: Vec<u8>, align: u64) -> Vec<Hit> {
    let n = data.len() as u64;
    carve_with(data, &[Extent { start: 0, len: n }], &Options { align, types: None, ..Default::default() })
}

/// Zero-filled space with each file placed at the given offset.
fn space(len: usize, files: &[(usize, &[u8])]) -> Vec<u8> {
    let mut v = vec![0u8; len];
    for (at, f) in files {
        v[*at..*at + f.len()].copy_from_slice(f);
    }
    v
}

fn only(hits: &[Hit]) -> &Hit {
    assert_eq!(hits.len(), 1, "{hits:?}");
    &hits[0]
}

// ---- encoders ---------------------------------------------------------------------------------------------

fn pseudo(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn crc32_bitwise(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 == 1 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
    }
    !c
}

fn segment(marker: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0xFF, marker];
    v.extend_from_slice(&(payload.len() as u16 + 2).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// A JPEG with an optional EXIF thumbnail (itself a JPEG, inside APP1) and `scan` bytes of entropy-coded data that
/// include stuffed `FF 00` bytes and a restart marker.
fn jpeg(thumbnail: bool, scan: usize) -> Vec<u8> {
    let mut v = vec![0xFF, 0xD8];
    v.extend(segment(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0"));
    if thumbnail {
        let mut app1 = b"Exif\0\0".to_vec();
        app1.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xD9]);
        v.extend(segment(0xE1, &app1));
    }
    v.extend(segment(0xDB, &[0u8; 65]));
    v.extend(segment(0xC0, &[8, 0, 16, 0, 16, 1, 1, 0x11, 0]));
    v.extend(segment(0xC4, &[0u8; 20]));
    v.extend(segment(0xDA, &[1, 1, 0, 0, 63, 0]));
    let mut data = pseudo(scan, 7);
    for b in data.iter_mut() {
        if *b == 0xFF {
            *b = 0xFE; // no markers by accident
        }
    }
    data.splice(scan / 3..scan / 3, [0xFF, 0x00]); // a stuffed byte
    data.splice(scan / 2..scan / 2, [0xFF, 0xD0]); // a restart marker
    v.extend(data);
    v.extend_from_slice(&[0xFF, 0xD9]);
    v
}

fn png(idat: usize) -> Vec<u8> {
    let chunk = |ty: &[u8; 4], data: &[u8]| {
        let mut c = (data.len() as u32).to_be_bytes().to_vec();
        let mut body = ty.to_vec();
        body.extend_from_slice(data);
        c.extend_from_slice(&body);
        c.extend_from_slice(&crc32_bitwise(&body).to_be_bytes());
        c
    };
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = vec![0, 0, 0, 8, 0, 0, 0, 8, 8, 2, 0, 0, 0];
    ihdr[3] = 8;
    v.extend(chunk(b"IHDR", &ihdr));
    v.extend(chunk(b"IDAT", &pseudo(idat, 3)));
    v.extend(chunk(b"IEND", &[]));
    v
}

fn gif() -> Vec<u8> {
    let mut v = b"GIF89a".to_vec();
    v.extend_from_slice(&[4, 0, 4, 0, 0x80, 0, 0]); // 4x4, a 2-colour global table
    v.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
    v.extend_from_slice(&[0x21, 0xF9, 4, 0, 0, 0, 0, 0]); // graphic control extension
    v.extend_from_slice(&[0x2C, 0, 0, 0, 0, 4, 0, 4, 0, 0]); // image descriptor, no local table
    v.extend_from_slice(&[2, 3, 0x44, 0x01, 0x05, 0]); // LZW code size, one 3-byte sub-block, terminator
    v.push(0x3B);
    v
}

fn bmp() -> Vec<u8> {
    let mut v = b"BM".to_vec();
    v.extend_from_slice(&(54u32 + 48).to_le_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(&54u32.to_le_bytes());
    v.extend_from_slice(&40u32.to_le_bytes());
    v.extend_from_slice(&4i32.to_le_bytes());
    v.extend_from_slice(&4i32.to_le_bytes());
    v.extend_from_slice(&[1, 0, 24, 0]);
    v.extend_from_slice(&[0; 24]);
    v.extend(pseudo(48, 11));
    v
}

fn pdf_body(n: usize) -> Vec<u8> {
    format!("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n{}\nxref\n0 1\ntrailer\n<< >>\nstartxref\n{}\n%%EOF\n", "x".repeat(n), n + 9).into_bytes()
}

fn zip(entries: &[(&str, &[u8])], comment: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let off = out.len() as u32;
        let crc = crc32_bitwise(data);
        out.extend_from_slice(&[b'P', b'K', 3, 4, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&[b'P', b'K', 1, 2, 20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&off.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&[b'P', b'K', 5, 6, 0, 0, 0, 0]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
    out
}

fn mp3(frames: usize, id3_size: usize, v1_tag: bool) -> Vec<u8> {
    let mut v = Vec::new();
    if id3_size > 0 {
        v.extend_from_slice(b"ID3\x03\x00\x00");
        v.extend_from_slice(&[(id3_size >> 21) as u8 & 0x7F, (id3_size >> 14) as u8 & 0x7F, (id3_size >> 7) as u8 & 0x7F, id3_size as u8 & 0x7F]);
        v.extend(vec![0u8; id3_size]);
    }
    for _ in 0..frames {
        v.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x00]); // MPEG-1 layer III, 128 kbit/s, 44.1 kHz: 417 bytes
        v.extend(vec![0x55u8; 413]);
    }
    if v1_tag {
        v.extend_from_slice(b"TAG");
        v.extend(vec![b' '; 125]);
    }
    v
}

fn mp4() -> Vec<u8> {
    let boxed = |ty: &[u8; 4], body: &[u8]| {
        let mut b = ((body.len() + 8) as u32).to_be_bytes().to_vec();
        b.extend_from_slice(ty);
        b.extend_from_slice(body);
        b
    };
    let mut v = boxed(b"ftyp", b"isom\0\0\x02\0isomiso2");
    v.extend(boxed(b"mdat", &pseudo(300, 5)));
    v.extend(boxed(b"moov", &[0u8; 80]));
    v
}

fn wav(data: usize) -> Vec<u8> {
    let mut v = b"RIFF".to_vec();
    v.extend_from_slice(&((4 + 24 + 8 + data) as u32).to_le_bytes());
    v.extend_from_slice(b"WAVEfmt ");
    v.extend_from_slice(&16u32.to_le_bytes());
    v.extend_from_slice(&[1, 0, 1, 0, 0x44, 0xAC, 0, 0, 0x88, 0x58, 1, 0, 2, 0, 16, 0]);
    v.extend_from_slice(b"data");
    v.extend_from_slice(&(data as u32).to_le_bytes());
    v.extend(pseudo(data, 9));
    v
}

fn pe(signed: bool) -> Vec<u8> {
    let mut v = vec![0u8; 0x400 + if signed { 0x100 } else { 0 }];
    v[0..2].copy_from_slice(b"MZ");
    v[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    v[0x80..0x84].copy_from_slice(b"PE\0\0");
    v[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // one section
    v[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes()); // size of optional header
    v[0x96..0x98].copy_from_slice(&0x2102u16.to_le_bytes()); // executable, DLL
    let opt = 0x98;
    v[opt..opt + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
    v[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
    v[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // data directories
    if signed {
        v[opt + 96 + 32..opt + 96 + 36].copy_from_slice(&0x400u32.to_le_bytes()); // certificate table at 0x400
        v[opt + 96 + 36..opt + 96 + 40].copy_from_slice(&0x100u32.to_le_bytes());
    }
    let sec = opt + 0xE0;
    v[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // raw size
    v[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw pointer
    v
}

fn sqlite(pages: u32) -> Vec<u8> {
    let mut v = vec![0u8; 4096 * pages as usize];
    v[..16].copy_from_slice(b"SQLite format 3\0");
    v[16..18].copy_from_slice(&4096u16.to_be_bytes());
    v[24..28].copy_from_slice(&5u32.to_be_bytes());
    v[28..32].copy_from_slice(&pages.to_be_bytes());
    v[56..60].copy_from_slice(&1u32.to_be_bytes());
    v[92..96].copy_from_slice(&5u32.to_be_bytes());
    v
}

fn sevenzip() -> Vec<u8> {
    let mut v = vec![b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4, 0, 0, 0, 0];
    v.extend_from_slice(&10u64.to_le_bytes());
    v.extend_from_slice(&20u64.to_le_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend(pseudo(30, 4));
    v
}

// ---- found with their exact length ---------------------------------------------------------------------------

#[test]
fn each_format_is_found_with_its_exact_length() {
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("jpeg", jpeg(false, 3000), "jpg"),
        ("png", png(2500), "png"),
        ("gif", gif(), "gif"),
        ("bmp", bmp(), "bmp"),
        ("pdf", pdf_body(900), "pdf"),
        ("zip", zip(&[("a.txt", b"hello"), ("b/c.bin", &[7u8; 700])], b""), "zip"),
        ("docx", zip(&[("[Content_Types].xml", b"<x/>"), ("word/document.xml", b"<d/>")], b""), "docx"),
        ("xlsx", zip(&[("[Content_Types].xml", b"<x/>"), ("xl/workbook.xml", b"<w/>")], b""), "xlsx"),
        ("pptx", zip(&[("[Content_Types].xml", b"<x/>"), ("ppt/presentation.xml", b"<p/>")], b""), "pptx"),
        ("mp3 with ID3", mp3(40, 300, false), "mp3"),
        ("mp3 with ID3v1", mp3(40, 100, true), "mp3"),
        ("mp3 raw", mp3(80, 0, false), "mp3"),
        ("mp4", mp4(), "mp4"),
        ("wav", wav(3000), "wav"),
        ("dll", pe(false), "dll"),
        ("signed dll", pe(true), "dll"),
        ("sqlite", sqlite(3), "sqlite"),
        ("7z", sevenzip(), "7z"),
        ("xml", b"<?xml version=\"1.0\"?>\r\n<!-- note -->\r\n<root><a/><root>nested</root><b>x</b></root>\r\n".to_vec(), "xml"),
        ("xml with BOM", [&[0xEF, 0xBB, 0xBF][..], b"<?xml version=\"1.0\"?><feed><e>1</e></feed>\n"].concat(), "xml"),
        ("html", b"<!DOCTYPE html>\n<html><body><p>hi</p></body></HTML>\r\n".to_vec(), "html"),
    ];
    for (name, file, ext) in cases {
        let data = space(64 << 10, &[(8192, &file)]);
        let hits = carve_all(data, 4096);
        assert_eq!(hits.len(), 1, "{name}: {hits:?}");
        let h = &hits[0];
        assert_eq!((h.offset, h.len, h.ext.as_str()), (8192, file.len() as u64, ext), "{name}");
    }
}

#[test]
fn a_thumbnail_inside_a_jpeg_does_not_end_it_early() {
    let file = jpeg(true, 5000);
    // The thumbnail has its own SOI..EOI; a footer search would stop at its FFD9.
    let first_eoi = file.windows(2).position(|w| w == [0xFF, 0xD9]).unwrap();
    assert!(first_eoi < file.len() - 2);
    let hits = carve_all(space(32 << 10, &[(4096, &file)]), 4096);
    assert_eq!(only(&hits).len, file.len() as u64);
}

#[test]
fn a_pdf_with_an_incremental_update_or_linearization_runs_to_its_last_marker() {
    let mut updated = pdf_body(500);
    updated.extend_from_slice(b"7 0 obj\n<< /Update true >>\nendobj\nxref\n7 1\ntrailer\n<< >>\nstartxref\n600\n%%EOF\n");
    let hits = carve_all(space(16 << 10, &[(0, &updated)]), 512);
    assert_eq!(only(&hits).len, updated.len() as u64);

    // Linearized: the first-page section ends `startxref 0 %%EOF`, padded with spaces, then the rest of the file.
    let mut lin = b"%PDF-1.5\n1 0 obj\n<< /Linearized 1 >>\nendobj\nxref\n0 1\ntrailer\n<< >>\nstartxref\n0\n%%EOF\n".to_vec();
    lin.extend(vec![b' '; 300]);
    lin.extend_from_slice(b"\n2 0 obj\n<< >>\nendobj\nxref\n0 1\ntrailer\n<< >>\nstartxref\n99\n%%EOF\n");
    let hits = carve_all(space(16 << 10, &[(0, &lin)]), 512);
    assert_eq!(only(&hits).len, lin.len() as u64);

    // A single marker followed by something that is not a PDF ends the file there.
    let plain = pdf_body(100);
    let hits = carve_all(space(16 << 10, &[(0, &plain), (plain.len().div_ceil(512) * 512, &jpeg(false, 200))]), 512);
    assert_eq!(hits.iter().find(|h| h.ext == "pdf").unwrap().len, plain.len() as u64);
}

#[test]
fn a_zip_comment_and_zip64_records_are_sized() {
    let with_comment = zip(&[("a", b"data")], b"a comment about this archive");
    let hits = carve_all(space(8192, &[(0, &with_comment)]), 512);
    assert_eq!(only(&hits).len, with_comment.len() as u64);

    // ZIP64: the 32-bit directory fields are 0xFFFFFFFF and the real values are in the ZIP64 end record.
    let base = zip(&[("a", b"data")], b"");
    let eocd = base.len() - 22;
    let cd_off = u32::from_le_bytes(base[eocd + 16..eocd + 20].try_into().unwrap()) as u64;
    let cd_size = u32::from_le_bytes(base[eocd + 12..eocd + 16].try_into().unwrap()) as u64;
    let mut z = base[..eocd].to_vec();
    let rec64 = z.len() as u64;
    z.extend_from_slice(b"PK\x06\x06");
    z.extend_from_slice(&44u64.to_le_bytes());
    z.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    z.extend_from_slice(&1u64.to_le_bytes());
    z.extend_from_slice(&1u64.to_le_bytes());
    z.extend_from_slice(&cd_size.to_le_bytes());
    z.extend_from_slice(&cd_off.to_le_bytes());
    z.extend_from_slice(b"PK\x06\x07\0\0\0\0");
    z.extend_from_slice(&rec64.to_le_bytes());
    z.extend_from_slice(&1u32.to_le_bytes());
    z.extend_from_slice(b"PK\x05\x06\0\0\0\0\xFF\xFF\xFF\xFF");
    z.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    z.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    z.extend_from_slice(&[0, 0]);
    let hits = carve_all(space(8192, &[(512, &z)]), 512);
    let h = only(&hits);
    assert_eq!((h.offset, h.len), (512, z.len() as u64));
}

// ---- not reported ---------------------------------------------------------------------------------------------

#[test]
fn damaged_and_cut_off_files_are_not_reported_with_a_guessed_length() {
    // A JPEG cut off before its EOI (the rest never reached this extent).
    let j = jpeg(false, 4000);
    assert!(carve_all(space(16 << 10, &[(0, &j[..j.len() - 40])]), 512).is_empty());
    // A PNG with one flipped bit in a chunk (the CRC no longer matches), and one cut off before IEND.
    let mut p = png(1000);
    p[40] ^= 0x01;
    assert!(carve_all(space(8192, &[(0, &p)]), 512).is_empty());
    let p = png(1000);
    assert!(carve_all(space(8192, &[(0, &p[..p.len() - 12])]), 512).is_empty());
    // A ZIP whose central directory is gone, a GIF without its trailer, a PDF without %%EOF, an MP4 without a moov.
    let z = zip(&[("a", b"hello world")], b"");
    assert!(carve_all(space(8192, &[(0, &z[..z.len() - 30])]), 512).is_empty());
    let g = gif();
    assert!(carve_all(space(4096, &[(0, &g[..g.len() - 1])]), 512).is_empty());
    let d = pdf_body(200);
    assert!(carve_all(space(4096, &[(0, &d[..d.len() - 12])]), 512).is_empty());
    let m = mp4();
    assert!(carve_all(space(4096, &[(0, &m[..m.len() - 88])]), 512).is_empty());
    // A SQLite header whose change counters disagree (the page count is not valid), a PE with a bad PE signature.
    let mut s = sqlite(2);
    s[92..96].copy_from_slice(&9u32.to_be_bytes());
    assert!(carve_all(space(16 << 10, &[(0, &s)]), 512).is_empty());
    let mut e = pe(false);
    e[0x80] = b'X';
    assert!(carve_all(space(4096, &[(0, &e)]), 512).is_empty());
    // A RIFF header whose size runs past the end of the extent.
    let w = wav(3000);
    assert!(carve_all(w[..2000].to_vec(), 512).is_empty());
}

#[test]
fn noise_and_zeros_give_no_hits() {
    assert!(carve_all(vec![0u8; 4 << 20], 512).is_empty());
    for seed in [1u64, 2, 3] {
        let hits = carve_all(pseudo(8 << 20, seed), 512);
        assert!(hits.is_empty(), "seed {seed}: {hits:?}");
    }
    // Headers alone, every 512 bytes, are not files.
    let mut data = vec![0u8; 1 << 20];
    for i in (0..data.len()).step_by(512) {
        data[i..i + 8].copy_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0, 0, 16, b'J', b'F']);
    }
    assert!(carve_all(data, 512).is_empty());
}

// ---- where they are looked for --------------------------------------------------------------------------------

#[test]
fn headers_are_tried_only_at_aligned_offsets_and_extent_edges_are_respected() {
    let g = gif();
    let data = space(32 << 10, &[(4096 + 512, &g)]);
    // Not on a cluster boundary: not found at 4096, found when every 512 bytes is tried.
    assert!(carve_all(data.clone(), 4096).is_empty());
    assert_eq!(only(&carve_all(data.clone(), 512)).offset, 4096 + 512);

    // Alignment is measured from the start of the image, not of the extent.
    let hits = carve_with(data.clone(), &[Extent { start: 4096 + 512, len: 8192 }], &Options { align: 512, types: None, ..Default::default() });
    assert_eq!(only(&hits).offset, 4096 + 512);
    let none = carve_with(data.clone(), &[Extent { start: 4096 + 512, len: 8192 }], &Options { align: 4096, types: None, ..Default::default() });
    assert!(none.is_empty());

    // A file that runs past the end of its extent (the next cluster belongs to something else) is not reported.
    let cut = carve_with(data, &[Extent { start: 4096, len: 512 + g.len() as u64 - 4 }], &Options { align: 512, types: None, ..Default::default() });
    assert!(cut.is_empty());
}

#[test]
fn several_files_in_several_extents_come_out_in_order_and_do_not_overlap() {
    let (a, b, c) = (png(300), jpeg(false, 800), gif());
    let data = space(64 << 10, &[(0, &a), (4096, &b), (4096 + b.len().div_ceil(512) * 512, &c), (40 << 10, &a)]);
    let hits = carve_with(
        data,
        &[Extent { start: 0, len: 20 << 10 }, Extent { start: 40 << 10, len: 8 << 10 }],
        &Options { align: 512, types: None, ..Default::default() },
    );
    let found: Vec<(u64, &str)> = hits.iter().map(|h| (h.offset, h.ext.as_str())).collect();
    assert_eq!(found, vec![(0, "png"), (4096, "jpg"), (4096 + b.len().div_ceil(512) as u64 * 512, "gif"), (40 << 10, "png")]);
    for w in hits.windows(2) {
        assert!(w[0].offset + w[0].len <= w[1].offset);
    }
}

#[test]
fn the_type_filter_limits_what_is_looked_for_and_copy_hit_returns_the_bytes() {
    let (p, g) = (png(200), gif());
    let data = space(16 << 10, &[(0, &p), (4096, &g)]);
    let only_gif = carve_with(data.clone(), &[Extent { start: 0, len: 16 << 10 }], &Options { align: 512, types: Some(vec!["GIF".into()]), ..Default::default() });
    assert_eq!(only(&only_gif).ext, "gif");
    let none = carve_with(data.clone(), &[Extent { start: 0, len: 16 << 10 }], &Options { align: 512, types: Some(vec!["xyz".into()]), ..Default::default() });
    assert!(none.is_empty());
    let mut out = Vec::new();
    copy_hit(&MemImage(data), only(&only_gif), &mut out).unwrap();
    assert_eq!(out, g);
}

#[test]
fn a_jpeg_inside_a_larger_buffer_is_measured_across_read_windows() {
    // Larger than the 1 MiB read window, with the header near the end of one window.
    let big = jpeg(false, 3 << 20);
    let at = (1 << 20) - 4096;
    let hits = carve_all(space(5 << 20, &[(at, &big)]), 4096);
    let h = only(&hits);
    assert_eq!((h.offset, h.len), (at as u64, big.len() as u64));
}

#[test]
fn every_choice_turns_on_a_format_and_every_format_can_be_chosen() {
    // Each key selects at least one format...
    for t in catalog() {
        let hits = carve_with(vec![], &[], &Options { align: 512, types: Some(vec![t.key.to_string()]), ..Default::default() });
        assert!(hits.is_empty());
        assert!(formats().iter().any(|f| f.exts.contains(&t.key)), "{} selects nothing", t.key);
    }
    // ...and no format is out of reach: some key matches one of its extensions.
    for f in formats() {
        assert!(catalog().iter().any(|t| f.exts.contains(&t.key)), "{} cannot be chosen", f.name);
    }
    // Keys are unique and written the way the filter compares them.
    let mut keys: Vec<_> = catalog().iter().map(|t| t.key).collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), catalog().len());
    // Choosing only "zip" still carves an Office file (it is a ZIP), choosing only "png" does not.
    let docx = zip(&[("[Content_Types].xml", b"<x/>"), ("word/document.xml", b"<d/>")], b"");
    let data = space(16 << 10, &[(0, &docx)]);
    let zip_only = carve_with(data.clone(), &[Extent { start: 0, len: 16 << 10 }], &Options { align: 512, types: Some(vec!["zip".into()]), ..Default::default() });
    assert_eq!(only(&zip_only).ext, "docx");
    let png_only = carve_with(data, &[Extent { start: 0, len: 16 << 10 }], &Options { align: 512, types: Some(vec!["png".into()]), ..Default::default() });
    assert!(png_only.is_empty());
}

#[test]
fn mpeg_frame_lengths_follow_the_standard() {
    // MPEG-1 layer III at 128 kbit/s, 44.1 kHz: 144 * 128000 / 44100 = 417 (+1 with padding).
    assert_eq!(formats::mpeg_frame_len([0xFF, 0xFB, 0x90, 0x00]), Some(417));
    assert_eq!(formats::mpeg_frame_len([0xFF, 0xFB, 0x92, 0x00]), Some(418));
    // MPEG-1 layer II at 192 kbit/s, 48 kHz: 144 * 192000 / 48000 = 576.
    assert_eq!(formats::mpeg_frame_len([0xFF, 0xFD, 0xA4, 0x00]), Some(576));
    // MPEG-2 layer III at 64 kbit/s, 22.05 kHz: 72 * 64000 / 22050 = 208.
    assert_eq!(formats::mpeg_frame_len([0xFF, 0xF3, 0x80, 0x00]), Some(208));
    // Not frames: bad sync, reserved version, free-format and invalid bitrate, reserved sample rate.
    for bad in [[0xFE, 0xFB, 0x90, 0], [0xFF, 0xEB, 0x90, 0], [0xFF, 0xFB, 0x00, 0], [0xFF, 0xFB, 0xF0, 0], [0xFF, 0xFB, 0x9C, 0]] {
        assert_eq!(formats::mpeg_frame_len(bad), None, "{bad:02X?}");
    }
}

mod custom_tests;
