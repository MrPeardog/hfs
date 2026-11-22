use super::*;
use crate::archive::tests::make_zip;
use std::io::Write;

fn terms(t: &[&str]) -> Vec<String> {
    t.iter().map(|s| s.to_string()).collect()
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn utf16be(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

fn run(m: &Matcher, data: &[u8], chunk: usize) -> Vec<Hit> {
    let mut s = m.searcher(1_000_000);
    for c in data.chunks(chunk.max(1)) {
        s.write_all(c).unwrap();
    }
    s.finish()
}

fn summary(h: &[Hit]) -> Vec<(usize, Encoding, u64)> {
    h.iter().map(|x| (x.term, x.encoding, x.offset)).collect()
}

#[test]
fn finds_literals_in_each_encoding_with_offsets_and_context() {
    let mut data = b"xx The quick brown fox jumps. ".to_vec();
    let ascii_at = 7u64;
    data.extend_from_slice(&[0, 0]);
    let le_at = data.len() as u64;
    data.extend(utf16le("quick brown"));
    data.extend_from_slice(&[0xff, 0xff]);
    let be_at = data.len() as u64;
    data.extend(utf16be("lazy dog"));
    let o = Options { utf16be: true, ..Default::default() };
    let m = Matcher::new(&terms(&["quick", "lazy dog", "brown"]), &o).unwrap();
    let h = run(&m, &data, 1 << 20);
    assert_eq!(
        summary(&h),
        vec![(0, Encoding::Ascii, ascii_at), (2, Encoding::Ascii, ascii_at + 6), (0, Encoding::Utf16Le, le_at), (2, Encoding::Utf16Le, le_at + 12), (1, Encoding::Utf16Be, be_at)]
    );
    assert_eq!((h[0].before.as_str(), h[0].matched.as_str()), ("xx The ", "quick"));
    assert!(h[0].after.starts_with(" brown fox jumps. quick brown"), "{}", h[0].after);
    assert_eq!(h[0].length, 5);
    assert_eq!(h[2].length, 10, "UTF-16 length is in bytes");
    assert_eq!(h[4].matched, "lazy dog");
    // Only the encodings asked for.
    let only_be = Matcher::new(&terms(&["quick"]), &Options { ascii: false, utf16le: false, utf16be: true, ..Default::default() }).unwrap();
    assert!(run(&only_be, &data, 4096).is_empty());
}

#[test]
fn case_and_whole_word_options() {
    let data = b"Password passwords PASSWORD _password password1 (password) password";
    let all = |d: &[u8]| -> Vec<u64> { (0..d.len().saturating_sub(7)).filter(|&i| d[i..i + 8].eq_ignore_ascii_case(b"password")).map(|i| i as u64).collect() };
    let ci = Matcher::new(&terms(&["password"]), &Options::default()).unwrap();
    assert_eq!(run(&ci, data, 100).iter().map(|h| h.offset).collect::<Vec<_>>(), all(data));
    assert_eq!(all(data).len(), 7);
    let cs = Matcher::new(&terms(&["password"]), &Options { case_insensitive: false, ..Default::default() }).unwrap();
    let exact: Vec<u64> = all(data).into_iter().filter(|&i| &data[i as usize..i as usize + 8] == b"password").collect();
    assert_eq!(run(&cs, data, 100).iter().map(|h| h.offset).collect::<Vec<_>>(), exact);
    assert_eq!(exact.len(), 5);
    let ww = Matcher::new(&terms(&["password"]), &Options { whole_word: true, ..Default::default() }).unwrap();
    let words = manual_word_offsets(data);
    assert_eq!(words.len(), 4, "Password, PASSWORD, (password) and the last one");
    assert_eq!(run(&ww, data, 100).iter().map(|h| h.offset).collect::<Vec<_>>(), words);
    // The same for UTF-16.
    let u = utf16le("a password b passwords");
    let w16 = Matcher::new(&terms(&["password"]), &Options { whole_word: true, ascii: false, ..Default::default() }).unwrap();
    assert_eq!(run(&w16, &u, 7).iter().map(|h| h.offset).collect::<Vec<_>>(), vec![4]);
}

/// Independent oracle: offsets of "password" (any case) with a non-word byte on both sides.
fn manual_word_offsets(data: &[u8]) -> Vec<u64> {
    let lower: Vec<u8> = data.to_ascii_lowercase();
    let mut out = Vec::new();
    for i in 0..lower.len().saturating_sub(7) {
        if &lower[i..i + 8] == b"password" {
            let before_ok = i == 0 || !(lower[i - 1].is_ascii_alphanumeric() || lower[i - 1] == b'_');
            let after_ok = i + 8 == lower.len() || !(lower[i + 8].is_ascii_alphanumeric() || lower[i + 8] == b'_');
            if before_ok && after_ok {
                out.push(i as u64);
            }
        }
    }
    out
}

#[test]
fn chunking_never_changes_the_result_and_matches_a_naive_search() {
    // 3 MiB of filler with terms planted at awkward places: around chunk edges, at both ends, in UTF-16.
    let mut data = vec![b'.'; 3 << 20];
    let plant = |data: &mut Vec<u8>, at: usize, bytes: &[u8]| data[at..at + bytes.len()].copy_from_slice(bytes);
    plant(&mut data, 0, b"needle");
    for at in [(1 << 20) - 3, (1 << 20) + 5, (2 << 20) - 2, (3 << 20) - 6, 1_234_567] {
        plant(&mut data, at, b"needle");
    }
    plant(&mut data, (1 << 20) + 1000, &utf16le("needle"));
    plant(&mut data, (2 << 20) + 2000, &utf16le("needle"));
    let m = Matcher::new(&terms(&["needle"]), &Options::default()).unwrap();
    let expect_ascii: Vec<u64> = {
        let mut v = Vec::new();
        let mut i = 0;
        while let Some(p) = data[i..].windows(6).position(|w| w == b"needle") {
            v.push((i + p) as u64);
            i += p + 1;
        }
        v
    };
    assert_eq!(expect_ascii.len(), 6);
    let reference = run(&m, &data, 1 << 22);
    assert_eq!(reference.iter().filter(|h| h.encoding == Encoding::Ascii).map(|h| h.offset).collect::<Vec<_>>(), expect_ascii);
    assert_eq!(reference.iter().filter(|h| h.encoding == Encoding::Utf16Le).map(|h| h.offset).collect::<Vec<_>>(), vec![(1 << 20) + 1000, (2 << 20) + 2000]);
    for chunk in [1usize << 17, 65_537, 4093, 999_983] {
        assert_eq!(run(&m, &data, chunk), reference, "chunk size {chunk}");
    }
    // Context is intact even for a hit that straddles a chunk edge.
    let edge = reference.iter().find(|h| h.offset == (1 << 20) - 3).unwrap();
    assert_eq!((edge.before.len(), edge.matched.as_str(), edge.after.len()), (40, "needle", 40));
}

#[test]
fn regular_expressions_work_on_ascii_and_utf16() {
    let mut data = b"call 555-1234 or 555-9876; mail bob@example.com".to_vec();
    while data.len() % 2 != 0 {
        data.push(0);
    }
    let at = data.len();
    data.extend(utf16le("tel 555-0000"));
    let o = Options::default();
    let m = Matcher::new(&terms(&[r"\d{3}-\d{4}", r"[a-z]+@[a-z.]+"]), &Options { regex: true, ..o.clone() }).unwrap();
    let h = run(&m, &data, 10);
    assert_eq!(summary(&h), vec![(0, Encoding::Ascii, 5), (0, Encoding::Ascii, 17), (1, Encoding::Ascii, 32), (0, Encoding::Utf16Le, at as u64 + 8)]);
    assert_eq!(h[2].matched, "bob@example.com");
    assert_eq!(h[3].length, 16);
    // Case-sensitivity applies to expressions too.
    let cs = Matcher::new(&terms(&["BOB@"]), &Options { regex: true, case_insensitive: false, ..o.clone() }).unwrap();
    assert!(run(&cs, &data, 100).is_empty());
    // Bad expressions are reported against the term.
    let e = Matcher::new(&terms(&["ok", "a(b"]), &Options { regex: true, ..o }).err().unwrap();
    assert!(e.contains("a(b"), "{e}");
}

#[test]
fn limits_blank_terms_and_no_encoding() {
    assert!(Matcher::new(&[], &Options::default()).is_err());
    assert!(Matcher::new(&terms(&["  ", ""]), &Options::default()).is_err());
    assert!(Matcher::new(&terms(&["a"]), &Options { ascii: false, utf16le: false, ..Default::default() }).is_err());
    let m = Matcher::new(&terms(&["ab"]), &Options::default()).unwrap();
    let mut s = m.searcher(3);
    assert!(s.write_all(b"ab ab ab ab ab ab").is_ok());
    let mut s2 = m.searcher(3);
    s2.write_all(b"ab ab ab ab ab ab").unwrap();
    assert_eq!(s2.finish().len(), 3);
    // Once the limit was reached by a processed chunk, the next write refuses data so the read can stop.
    let mut big = vec![b'x'; 3 << 20];
    for i in 0..10 {
        big[i * 100..i * 100 + 2].copy_from_slice(b"ab");
    }
    let mut s3 = m.searcher(3);
    let mut refused = false;
    for c in big.chunks(1 << 20) {
        if s3.write_all(c).is_err() {
            refused = true;
            break;
        }
    }
    assert!(refused && s3.is_full());
    assert_eq!(s3.finish().len(), 3);
    drop(s);
}

#[test]
fn zip_documents_are_searched_part_by_part_as_text() {
    let doc = br#"<w:document><w:p><w:r><w:t>The secr</w:t></w:r><w:r><w:t>et plan</w:t></w:r></w:p></w:document>"#;
    let z = make_zip(&[
        ("[Content_Types].xml", b"<Types>secret</Types>", true),
        ("word/document.xml", doc, true),
        ("media/secret_image.bin", b"binary secret data", false),
    ]);
    let m = Matcher::new(&terms(&["secret"]), &Options::default()).unwrap();
    // Fed in awkward pieces.
    let mut it = ItemSearch::new(&m, 100, 1 << 20);
    for c in z.chunks(3) {
        it.write_all(c).unwrap();
    }
    let r = it.finish();
    let parts: Vec<(&str, &str)> = r.hits.iter().map(|h| (h.part.as_str(), h.hit.matched.as_str())).collect();
    assert_eq!(parts, vec![("<entry names>", "secret"), ("word/document.xml", "secret"), ("media/secret_image.bin", "secret")]);
    assert!(r.notes.is_empty(), "{:?}", r.notes);
    let in_doc = r.hits.iter().find(|h| h.part == "word/document.xml").unwrap();
    assert_eq!((in_doc.hit.before.as_str(), in_doc.hit.after.as_str()), ("The ", " plan "));
    // [Content_Types].xml is bookkeeping and not searched.
    assert!(r.hits.iter().all(|h| h.part != "[Content_Types].xml"));

    // A zip larger than the limit is searched as raw bytes instead; non-zip files are plain.
    let mut it = ItemSearch::new(&m, 100, 16);
    it.write_all(&z).unwrap();
    assert!(it.finish().hits.iter().all(|h| h.part.is_empty()));
    let mut it = ItemSearch::new(&m, 100, 1 << 20);
    it.write_all(b"se").unwrap();
    it.write_all(b"cret!").unwrap();
    let r = it.finish();
    assert_eq!((r.hits.len(), r.bytes), (1, 7));
    let mut tiny = ItemSearch::new(&m, 100, 1 << 20);
    tiny.write_all(b"ab").unwrap();
    assert!(tiny.finish().hits.is_empty());
}

#[test]
fn encodings_keys_round_trip() {
    for e in [Encoding::Ascii, Encoding::Utf16Le, Encoding::Utf16Be] {
        assert_eq!(Encoding::from_key(e.key()), Some(e));
    }
    assert_eq!(Encoding::from_key("UTF-16"), Some(Encoding::Utf16Le));
    assert_eq!(Encoding::from_key("latin9"), None);
}
