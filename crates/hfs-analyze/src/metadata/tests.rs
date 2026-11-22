use super::*;
use crate::archive::tests::make_zip;
use crate::cfb::tests::build;

fn get(items: &[Item], key: &str) -> String {
    items.iter().find(|i| i.key == key).unwrap_or_else(|| panic!("no {key}: {items:?}")).value.clone()
}


/// A TIFF structure with the given IFD0, Exif and GPS entries, in either byte order. Entries are
/// (tag, type, count, value bytes); values over 4 bytes are placed after the IFDs.
fn make_tiff(le: bool, ifd0: &[(u16, u16, u32, Vec<u8>)], exif: &[(u16, u16, u32, Vec<u8>)], gps: &[(u16, u16, u32, Vec<u8>)]) -> Vec<u8> {
    let w16 = |v: u16| if le { v.to_le_bytes() } else { v.to_be_bytes() };
    let w32 = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
    let mut out = if le { b"II".to_vec() } else { b"MM".to_vec() };
    out.extend_from_slice(&w16(42));
    out.extend_from_slice(&w32(8));
    let sizes = [ifd0.len(), exif.len(), gps.len()].map(|n| 2 + 12 * n + 4);
    let ifd0_at = 8usize;
    let pointers = 1 + usize::from(!gps.is_empty());
    let exif_at = ifd0_at + sizes[0] + 12 * pointers; // room for the pointer entries added to IFD0
    let gps_at = exif_at + sizes[1];
    let mut data_at = gps_at + sizes[2];
    let mut data: Vec<u8> = Vec::new();
    let mut ifd = |entries: &[(u16, u16, u32, Vec<u8>)], extra: Vec<(u16, u16, u32, [u8; 4])>| -> Vec<u8> {
        let mut rows: Vec<(u16, [u8; 12])> = Vec::new();
        for (tag, typ, count, val) in entries {
            let mut e = [0u8; 12];
            e[0..2].copy_from_slice(&w16(*tag));
            e[2..4].copy_from_slice(&w16(*typ));
            e[4..8].copy_from_slice(&w32(*count));
            if val.len() <= 4 {
                e[8..8 + val.len()].copy_from_slice(val);
            } else {
                e[8..12].copy_from_slice(&w32((data_at + data.len()) as u32));
                data.extend_from_slice(val);
            }
            rows.push((*tag, e));
        }
        for (tag, typ, count, v) in extra {
            let mut e = [0u8; 12];
            e[0..2].copy_from_slice(&w16(tag));
            e[2..4].copy_from_slice(&w16(typ));
            e[4..8].copy_from_slice(&w32(count));
            e[8..12].copy_from_slice(&v);
            rows.push((tag, e));
        }
        rows.sort_by_key(|r| r.0);
        let mut b = w16(rows.len() as u16).to_vec();
        for (_, e) in rows {
            b.extend_from_slice(&e);
        }
        b.extend_from_slice(&w32(0));
        b
    };
    let mut extra = vec![(0x8769, 4, 1, w32(exif_at as u32))];
    if !gps.is_empty() {
        extra.push((0x8825, 4, 1, w32(gps_at as u32)));
    }
    let b0 = ifd(ifd0, extra);
    let b1 = ifd(exif, vec![]);
    let b2 = ifd(gps, vec![]);
    out.extend(b0);
    out.resize(exif_at, 0);
    out.extend(b1);
    out.resize(gps_at, 0);
    out.extend(b2);
    out.resize(data_at, 0);
    data_at += data.len();
    out.extend(data);
    let _ = data_at;
    out
}

fn ascii(s: &str) -> (u16, u32, Vec<u8>) {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    (2, v.len() as u32, v)
}

fn rationals(vals: &[(u32, u32)], le: bool) -> Vec<u8> {
    vals.iter().flat_map(|(n, d)| if le { [n.to_le_bytes(), d.to_le_bytes()] } else { [n.to_be_bytes(), d.to_be_bytes()] }.concat()).collect()
}

fn jpeg_with_exif(tiff: &[u8], w: u16, h: u16) -> Vec<u8> {
    let mut j = vec![0xFF, 0xD8];
    let mut app1 = b"Exif\0\0".to_vec();
    app1.extend_from_slice(tiff);
    j.extend_from_slice(&[0xFF, 0xE1]);
    j.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
    j.extend(app1);
    // SOF0: precision 8, height, width, 3 components
    j.extend_from_slice(&[0xFF, 0xC0, 0, 17, 8]);
    j.extend_from_slice(&h.to_be_bytes());
    j.extend_from_slice(&w.to_be_bytes());
    j.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    j.extend_from_slice(&[0xFF, 0xDA, 0, 2, 0xFF, 0xD9]);
    j
}

#[test]
fn exif_camera_dates_offsets_and_gps_in_either_byte_order() {
    for le in [true, false] {
        let a = |s: &str| {
            let (t, c, v) = ascii(s);
            (t, c, v)
        };
        let (mk, md, dt) = (a("Test Maker"), a("Model X1"), a("2019:10:23 09:28:58"));
        let ifd0 = vec![(0x010F, mk.0, mk.1, mk.2), (0x0110, md.0, md.1, md.2), (0x0132, dt.0, dt.1, dt.2), (0x0112, 3, 1, if le { vec![6, 0] } else { vec![0, 6] })];
        let (dto, off) = (a("2019:10:23 09:28:50"), a("-04:00"));
        let exif = vec![
            (0x9003, dto.0, dto.1, dto.2),
            (0x9011, off.0, off.1, off.2),
            (0x829D, 5, 1, rationals(&[(28, 10)], le)),
            (0x829A, 5, 1, rationals(&[(1, 250)], le)),
            (0x8827, 3, 1, if le { vec![200, 0] } else { vec![0, 200] }),
            (0x920A, 5, 1, rationals(&[(450, 100)], le)),
        ];
        let (n, w, alt, tm) = (a("N"), a("W"), (5u16, 1u32, rationals(&[(123, 2)], le)), (5u16, 3u32, rationals(&[(14, 1), (30, 1), (15, 1)], le)));
        let gps = vec![
            (1, n.0, n.1, n.2),
            (2, 5, 3, rationals(&[(34, 1), (3, 1), (3_000, 100)], le)),
            (3, w.0, w.1, w.2),
            (4, 5, 3, rationals(&[(118, 1), (14, 1), (4_500, 100)], le)),
            (6, alt.0, alt.1, alt.2),
            (7, tm.0, tm.1, tm.2),
        ];
        let tiff = make_tiff(le, &ifd0, &exif, &gps);
        let items = read("x.jpg", &jpeg_with_exif(&tiff, 4000, 3000));
        assert_eq!((get(&items, "Make").as_str(), get(&items, "Model").as_str(), get(&items, "Orientation").as_str()), ("Test Maker", "Model X1", "6"), "le={le}");
        assert_eq!(get(&items, "File changed (EXIF DateTime)"), "2019-10-23 09:28:58");
        assert_eq!(get(&items, "Taken (EXIF DateTimeOriginal)"), "2019-10-23 09:28:50");
        assert_eq!(get(&items, "Offset from UTC (taken)"), "-04:00");
        assert_eq!((get(&items, "Width").as_str(), get(&items, "Height").as_str()), ("4000", "3000"));
        assert_eq!((get(&items, "F-number").as_str(), get(&items, "ISO").as_str(), get(&items, "Exposure time").as_str(), get(&items, "Focal length").as_str()), ("f/2.8", "200", "1/250 s", "4.5 mm"));
        // 34 deg 3 min 30 sec N = 34.058333; 118 deg 14 min 45 sec W = -118.245833
        assert_eq!(get(&items, "Position"), "34.058333, -118.245833");
        assert_eq!(get(&items, "Altitude"), "61.5 m");
        assert_eq!(get(&items, "Time (UTC)"), "14:30:15");
    }
}

#[test]
fn a_jpeg_exif_thumbnail_is_located() {
    // IFD1 with JPEGInterchangeFormat/Length pointing at 6 bytes of "thumb" placed at the end.
    let mut t = b"II*\0".to_vec();
    t.extend_from_slice(&8u32.to_le_bytes());
    // IFD0: one entry (Make, short ASCII inline), next IFD at 8 + 2 + 12 + 4 = 26
    t.extend_from_slice(&1u16.to_le_bytes());
    t.extend_from_slice(&[0x0F, 0x01, 2, 0, 2, 0, 0, 0, b'A', 0, 0, 0]);
    t.extend_from_slice(&26u32.to_le_bytes());
    // IFD1 at 26: two entries, offset of the thumbnail = 26 + 2 + 24 + 4 = 56
    t.extend_from_slice(&2u16.to_le_bytes());
    t.extend_from_slice(&[0x01, 0x02, 4, 0, 1, 0, 0, 0]);
    t.extend_from_slice(&56u32.to_le_bytes());
    t.extend_from_slice(&[0x02, 0x02, 4, 0, 1, 0, 0, 0]);
    t.extend_from_slice(&6u32.to_le_bytes());
    t.extend_from_slice(&0u32.to_le_bytes());
    t.extend_from_slice(b"thumb!");
    let j = jpeg_with_exif(&t, 10, 10);
    let (a, b) = exif_thumbnail(&j).unwrap();
    assert_eq!(&j[a..b], b"thumb!");
    assert!(get(&read("p.jpg", &j), "Embedded thumbnail").starts_with("6 bytes"));
    assert!(exif_thumbnail(&[0xFF, 0xD8, 0xFF, 0xD9]).is_none());
}

fn png_chunk(ty: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut v = (body.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(ty);
    v.extend_from_slice(body);
    v.extend_from_slice(&[0, 0, 0, 0]); // crc is not checked
    v
}

#[test]
fn png_gif_bmp_and_webp_sizes_and_text() {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = 640u32.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&480u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    png.extend(png_chunk(b"IHDR", &ihdr));
    png.extend(png_chunk(b"tIME", &[0x07, 0xE3, 10, 23, 9, 28, 58]));
    png.extend(png_chunk(b"tEXt", b"Software\0Paint caf\xE9"));
    let mut phys = 3780u32.to_be_bytes().to_vec();
    phys.extend_from_slice(&3780u32.to_be_bytes());
    phys.push(1);
    png.extend(png_chunk(b"pHYs", &phys));
    png.extend(png_chunk(b"IEND", b""));
    let i = read("a.png", &png);
    assert_eq!((get(&i, "Width").as_str(), get(&i, "Height").as_str(), get(&i, "Colour type").as_str()), ("640", "480", "RGBA"));
    assert_eq!(get(&i, "Last modified (PNG tIME)"), "2019-10-23 09:28:58");
    assert_eq!(get(&i, "Software"), "Paint caf\u{e9}");
    assert_eq!(get(&i, "Resolution"), "96 x 96 dpi");

    // GIF: 3x2, a comment, two frames.
    let mut gif = b"GIF89a".to_vec();
    gif.extend_from_slice(&[3, 0, 2, 0, 0, 0, 0]);
    gif.extend_from_slice(&[0x21, 0xFE, 5, b'h', b'e', b'l', b'l', b'o', 0]);
    for _ in 0..2 {
        gif.extend_from_slice(&[0x2C, 0, 0, 0, 0, 3, 0, 2, 0, 0, 2, 2, 0x44, 0x01, 0]);
    }
    gif.push(0x3B);
    let i = read("a.gif", &gif);
    assert_eq!((get(&i, "Width").as_str(), get(&i, "Height").as_str(), get(&i, "Frames").as_str(), get(&i, "Comment").as_str()), ("3", "2", "2", "hello"));

    let mut bmp = vec![0u8; 54];
    bmp[0..2].copy_from_slice(b"BM");
    bmp[18..22].copy_from_slice(&100u32.to_le_bytes());
    bmp[22..26].copy_from_slice(&(-50i32).to_le_bytes());
    bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
    let i = read("a.bmp", &bmp);
    assert_eq!((get(&i, "Width").as_str(), get(&i, "Height").as_str(), get(&i, "Bits per pixel").as_str()), ("100", "50", "24"));

    let mut webp = b"RIFF\0\0\0\0WEBPVP8X".to_vec();
    webp.extend_from_slice(&10u32.to_le_bytes());
    webp.extend_from_slice(&[0, 0, 0, 0]);
    webp.extend_from_slice(&[(799 & 255) as u8, (799 >> 8) as u8, 0, (599 & 255) as u8, (599 >> 8) as u8, 0]);
    let i = read("a.webp", &webp);
    assert_eq!((get(&i, "Width").as_str(), get(&i, "Height").as_str()), ("800", "600"));
}

fn mp4_box(ty: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut v = ((body.len() + 8) as u32).to_be_bytes().to_vec();
    v.extend_from_slice(ty);
    v.extend_from_slice(body);
    v
}

#[test]
fn mp4_dates_duration_size_and_tags() {
    let created: u64 = (1_700_000_000i64 + MAC_EPOCH_DIFF) as u64;
    let mut mvhd = vec![0u8, 0, 0, 0];
    mvhd.extend_from_slice(&(created as u32).to_be_bytes());
    mvhd.extend_from_slice(&((created + 60) as u32).to_be_bytes());
    mvhd.extend_from_slice(&1000u32.to_be_bytes());
    mvhd.extend_from_slice(&12_500u32.to_be_bytes());
    mvhd.extend_from_slice(&[0; 80]);
    let mut tkhd = vec![0u8; 84];
    tkhd[76..80].copy_from_slice(&(1920u32 << 16).to_be_bytes());
    tkhd[80..84].copy_from_slice(&(1080u32 << 16).to_be_bytes());
    let mut mdhd = vec![0u8; 24];
    mdhd[20..22].copy_from_slice(&(((b'e' - 0x60) as u16) << 10 | ((b'n' - 0x60) as u16) << 5 | (b'g' - 0x60) as u16).to_be_bytes());
    let data_box = [mp4_box(b"data", &[&[0, 0, 0, 1, 0, 0, 0, 0][..], b"My Clip"].concat())].concat();
    let ilst = mp4_box(b"ilst", &mp4_box(b"\xA9nam", &data_box));
    let meta = mp4_box(b"meta", &[&[0u8; 4][..], &ilst].concat());
    let trak = mp4_box(b"trak", &[mp4_box(b"tkhd", &tkhd), mp4_box(b"mdia", &mp4_box(b"mdhd", &mdhd))].concat());
    let moov = mp4_box(b"moov", &[mp4_box(b"mvhd", &mvhd), trak, mp4_box(b"udta", &meta)].concat());
    let file = [mp4_box(b"ftyp", b"isom\0\0\0\0isom"), moov].concat();
    let i = read("c.mp4", &file);
    assert_eq!(get(&i, "Brand"), "isom");
    assert_eq!(get(&i, "Created (movie header, UTC)"), "2023-11-14 22:13:20");
    assert_eq!(get(&i, "Modified (movie header, UTC)"), "2023-11-14 22:14:20");
    assert_eq!(get(&i, "Duration"), "12.50 s");
    assert_eq!(get(&i, "Video track 1 size"), "1920 x 1080");
    assert_eq!(get(&i, "Track 1 language"), "eng");
    assert_eq!(get(&i, "Title"), "My Clip");
}

#[test]
fn mp3_tags_and_first_frame() {
    // ID3v2.3: TIT2 as UTF-16 with a byte-order mark, TPE1 ISO-8859-1, TALB UTF-8 (v2.4 style flag is not used here).
    let frame = |id: &[u8; 4], body: &[u8]| -> Vec<u8> { [id.to_vec(), (body.len() as u32).to_be_bytes().to_vec(), vec![0, 0], body.to_vec()].concat() };
    let mut utf16 = vec![1u8, 0xFF, 0xFE];
    utf16.extend("Caf\u{e9} Song".encode_utf16().flat_map(u16::to_le_bytes));
    let frames = [frame(b"TIT2", &utf16), frame(b"TPE1", &[&[0u8][..], b"The Band"].concat()), frame(b"TYER", &[&[0u8][..], b"2019"].concat())].concat();
    let size = frames.len();
    let mut file = b"ID3\x03\x00\x00".to_vec();
    file.extend_from_slice(&[((size >> 21) & 0x7F) as u8, ((size >> 14) & 0x7F) as u8, ((size >> 7) & 0x7F) as u8, (size & 0x7F) as u8]);
    file.extend(frames);
    // An MPEG-1 Layer III frame header: 128 kbps, 44.1 kHz; then about 160000 bytes of audio (10 seconds).
    file.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
    file.resize(file.len() + 160_000, 0);
    let i = read("s.mp3", &file);
    assert_eq!((get(&i, "Title").as_str(), get(&i, "Artist").as_str(), get(&i, "Year").as_str()), ("Caf\u{e9} Song", "The Band", "2019"));
    assert_eq!((get(&i, "Bit rate (first frame)").as_str(), get(&i, "Sample rate").as_str()), ("128 kbps", "44100 Hz"));
    assert!(get(&i, "Duration (estimate, constant bit rate)").starts_with("10."), "{i:?}");
    // ID3v1 at the end of a file with no ID3v2.
    let mut v1 = vec![0u8; 5000];
    v1.extend_from_slice(b"TAG");
    for (s, n) in [("Old Title", 30), ("Old Artist", 30), ("Old Album", 30), ("1999", 4)] {
        let mut f = s.as_bytes().to_vec();
        f.resize(n, 0);
        v1.extend(f);
    }
    v1.resize(v1.len() + 31, 0);
    let i = read("old.mp3", &v1);
    assert_eq!((get(&i, "Title (ID3v1)").as_str(), get(&i, "Artist (ID3v1)").as_str(), get(&i, "Year (ID3v1)").as_str()), ("Old Title", "Old Artist", "1999"));
}

#[test]
fn wav_and_sqlite_headers() {
    let mut w = b"RIFF\0\0\0\0WAVEfmt ".to_vec();
    w.extend_from_slice(&16u32.to_le_bytes());
    w.extend_from_slice(&[1, 0, 2, 0]);
    w.extend_from_slice(&44_100u32.to_le_bytes());
    w.extend_from_slice(&176_400u32.to_le_bytes());
    w.extend_from_slice(&[4, 0, 16, 0]);
    w.extend_from_slice(b"data");
    w.extend_from_slice(&352_800u32.to_le_bytes());
    let i = read("a.wav", &w);
    assert_eq!((get(&i, "Channels").as_str(), get(&i, "Sample rate").as_str(), get(&i, "Duration").as_str(), get(&i, "Encoding").as_str()), ("2", "44100 Hz", "2.00 s", "PCM"));
    let mut db = vec![0u8; 100];
    db[..16].copy_from_slice(b"SQLite format 3\0");
    db[16..18].copy_from_slice(&4096u16.to_be_bytes());
    db[18] = 2;
    db[28..32].copy_from_slice(&12u32.to_be_bytes());
    db[56..60].copy_from_slice(&1u32.to_be_bytes());
    db[60..64].copy_from_slice(&7u32.to_be_bytes());
    db[96..100].copy_from_slice(&3_040_000u32.to_be_bytes());
    let i = read("History", &db);
    assert_eq!((get(&i, "Page size").as_str(), get(&i, "Pages").as_str(), get(&i, "Text encoding").as_str(), get(&i, "User version").as_str(), get(&i, "Last written by SQLite").as_str()), ("4096", "12", "UTF-8", "7", "3.40.0"));
    assert!(get(&i, "Write-ahead log").starts_with("yes"));
}

#[test]
fn office_properties_in_zip_and_ole_files() {
    let core = br#"<cp:coreProperties><dc:title>Plan &amp; budget</dc:title><dc:creator>Jane Doe</dc:creator><cp:lastModifiedBy>Bob</cp:lastModifiedBy><dcterms:created xsi:type="dcterms:W3CDTF">2019-10-23T09:28:58Z</dcterms:created><cp:revision>4</cp:revision></cp:coreProperties>"#;
    let app = br#"<Properties><Application>Microsoft Office Word</Application><Company>Acme</Company><Pages>3</Pages><Words>1200</Words></Properties>"#;
    let z = make_zip(&[("word/document.xml", b"<w:document/>", true), ("docProps/core.xml", core, true), ("docProps/app.xml", app, true)]);
    let i = read("r.docx", &z);
    assert_eq!(get(&i, "Type"), "Word document (docx)");
    assert_eq!((get(&i, "Title").as_str(), get(&i, "Author").as_str(), get(&i, "Last saved by").as_str(), get(&i, "Created").as_str()), ("Plan & budget", "Jane Doe", "Bob", "2019-10-23T09:28:58Z"));
    assert_eq!((get(&i, "Application").as_str(), get(&i, "Company").as_str(), get(&i, "Words").as_str()), ("Microsoft Office Word", "Acme", "1200"));
    assert_eq!(get(&read("p.zip", &make_zip(&[("a.txt", b"x", false)])), "Type"), "ZIP archive");

    // An OLE property set: SummaryInformation with a title, an author, a created FILETIME.
    let ft = ((1_700_000_000u64 + 11_644_473_600) * 10_000_000).to_le_bytes();
    let lpstr = |s: &str| -> Vec<u8> { let mut v = 30u32.to_le_bytes().to_vec(); v.extend_from_slice(&((s.len() + 1) as u32).to_le_bytes()); v.extend_from_slice(s.as_bytes()); v.push(0); while v.len() % 4 != 0 { v.push(0); } v };
    let props: Vec<(u32, Vec<u8>)> = vec![(2, lpstr("Quarterly numbers")), (4, lpstr("Alice")), (12, [64u32.to_le_bytes().to_vec(), ft.to_vec()].concat())];
    let mut section = Vec::new();
    let header = 8 + 8 * props.len();
    let mut offsets = Vec::new();
    let mut body = Vec::new();
    for (_, v) in &props {
        offsets.push(header + body.len());
        body.extend_from_slice(v);
    }
    section.extend_from_slice(&((header + body.len()) as u32).to_le_bytes());
    section.extend_from_slice(&(props.len() as u32).to_le_bytes());
    for ((id, _), off) in props.iter().zip(&offsets) {
        section.extend_from_slice(&id.to_le_bytes());
        section.extend_from_slice(&(*off as u32).to_le_bytes());
    }
    section.extend(body);
    let mut stream = vec![0xFE, 0xFF, 0, 0, 0x06, 0x01, 2, 0];
    stream.extend_from_slice(&[0u8; 16]);
    stream.extend_from_slice(&1u32.to_le_bytes());
    stream.extend_from_slice(&[0u8; 16]);
    stream.extend_from_slice(&48u32.to_le_bytes());
    stream.extend(section);
    let f = build(&[("WordDocument", &[0u8; 8]), ("\u{5}SummaryInformation", &stream)]);
    let i = read("old.doc", &f);
    assert_eq!(get(&i, "Type"), "Word 97-2003 document");
    assert_eq!((get(&i, "Title").as_str(), get(&i, "Author").as_str(), get(&i, "Created").as_str()), ("Quarterly numbers", "Alice", "2023-11-14 22:13:20"));
    assert_eq!(get(&read("e.doc", &build(&[("EncryptedPackage", b"x")])), "Type"), "Encrypted Office document (password protected)");
}

#[test]
fn damaged_and_unknown_files_give_nothing_and_do_not_panic() {
    assert!(read("a.bin", b"plain text").is_empty());
    assert!(read("a.exe", b"MZ garbage").is_empty());
    for data in [&b"\xFF\xD8\xFF\xE1\x00\x10Exif\0\0II*"[..], &b"\x89PNG\r\n\x1a\n\0\0"[..], b"GIF89a", b"RIFF\0\0\0\0WEBP", b"%PDF-1.4", b"PK\x03\x04", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", b"\0\0\0\x18ftypisom", b"ID3\x03\0\0\0\0\0\x0A"] {
        let _ = read("x.dat", data);
    }
    assert_eq!(format_time(0), "1970-01-01 00:00:00");
    assert_eq!(format_time(1_700_000_000), "2023-11-14 22:13:20");
    assert_eq!(format_time(-1), "1969-12-31 23:59:59");
}
