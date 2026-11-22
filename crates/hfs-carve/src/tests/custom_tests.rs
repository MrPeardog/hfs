//! User-defined signatures and learning them from sample files. The sample files are built by encoders that do not
//! share code with the learner.

use super::*;

fn sample(name: &str, data: Vec<u8>) -> Sample {
    Sample { name: name.to_string(), data }
}

fn bmp_sized(width: i32, height: i32) -> Vec<u8> {
    let row = (width as usize * 3).div_ceil(4) * 4;
    let pixels = row * height as usize;
    let mut v = b"BM".to_vec();
    v.extend_from_slice(&((54 + pixels) as u32).to_le_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(&54u32.to_le_bytes());
    v.extend_from_slice(&40u32.to_le_bytes());
    v.extend_from_slice(&width.to_le_bytes());
    v.extend_from_slice(&height.to_le_bytes());
    v.extend_from_slice(&[1, 0, 24, 0]);
    v.extend_from_slice(&[0; 24]);
    v.extend(pseudo(pixels, width as u64 * 31 + height as u64));
    v
}

/// "RIFF", a size that is the length minus 8, a form type, then data.
fn riff_like(data: usize, seed: u64) -> Vec<u8> {
    let mut v = b"RIFF".to_vec();
    v.extend_from_slice(&((4 + data) as u32).to_le_bytes());
    v.extend_from_slice(b"ZZZZ");
    v.extend(pseudo(data, seed));
    v
}

#[test]
fn patterns_parse_and_print_with_wildcards() {
    assert_eq!(parse_pattern("FF D8 ?? E0").unwrap(), vec![Some(0xFF), Some(0xD8), None, Some(0xE0)]);
    assert_eq!(parse_pattern("0xff,0xd8").unwrap(), vec![Some(0xFF), Some(0xD8)]);
    assert_eq!(parse_pattern("ffd8??e0").unwrap().len(), 4);
    assert_eq!(format_pattern(&parse_pattern("ff d8 ?? e0").unwrap()), "FF D8 ?? E0");
    for bad in ["", "F", "FFG0", "FF D", "é"] {
        assert!(parse_pattern(bad).is_err(), "{bad:?}");
    }
    assert_eq!(fixed_bytes(&parse_pattern("FF ?? ?? D9").unwrap()), 2);
}

#[test]
fn a_signature_that_would_match_everywhere_is_refused_with_a_reason() {
    let ok = CustomSignature { name: "Mine".into(), ext: "xyz".into(), header: "58 59 5A 21".into(), header_offset: 0, size: SizeRule::Fixed { length: 64 }, max_len: 1 << 20 };
    assert!(ok.validate().is_ok());
    let cases: Vec<(CustomSignature, &str)> = vec![
        (CustomSignature { name: " ".into(), ..ok.clone() }, "name"),
        (CustomSignature { ext: ".xyz".into(), ..ok.clone() }, "extension"),
        (CustomSignature { ext: String::new(), ..ok.clone() }, "extension"),
        (CustomSignature { header: "58 ?? ?? ??".into(), ..ok.clone() }, "at least 2 fixed bytes"),
        (CustomSignature { header: "58 5".into(), ..ok.clone() }, "header"),
        (CustomSignature { header_offset: 5000, ..ok.clone() }, "offset"),
        (CustomSignature { size: SizeRule::Fixed { length: 2 }, ..ok.clone() }, "fixed size"),
        (CustomSignature { size: SizeRule::Footer { footer: "FF ??".into(), last: false, trailing: 0, eat_whitespace: false }, ..ok.clone() }, "footer"),
        (CustomSignature { size: SizeRule::LengthField { offset: 4, width: 3, big_endian: false, adjust: 0 }, ..ok.clone() }, "wide"),
        (CustomSignature { max_len: 2, ..ok.clone() }, "maximum size"),
    ];
    for (sig, word) in cases {
        let e = sig.validate().unwrap_err();
        assert!(e.contains(word), "{e} should mention {word}");
    }
    // The carver refuses to start with a bad signature rather than carving with it.
    let bad = CustomSignature { header: "58 ?? ?? ??".into(), ..ok };
    let img = MemImage(vec![0u8; 4096]);
    let err = carve(&img, &[Extent { start: 0, len: 4096 }], &Options { custom: vec![bad], ..Default::default() }, &mut |_, _| Ok(()), &mut |_| Ok(())).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("Mine"), "{err}");
}

#[test]
fn a_stored_length_is_found_in_bmp_and_riff_style_files() {
    // Several BMPs of different sizes: the size field at offset 2 is found, the header keeps the constant bytes.
    let bmps: Vec<Sample> = [(10, 10), (33, 7), (64, 48)].iter().enumerate().map(|(i, (w, h))| sample(&format!("b{i}.bmp"), bmp_sized(*w, *h))).collect();
    let p = learn(&bmps, "Windows bitmap (mine)", "bmp").unwrap();
    assert_eq!(p.signature.size, SizeRule::LengthField { offset: 2, width: 4, big_endian: false, adjust: 0 });
    assert!(p.signature.header.starts_with("42 4D ?? ?? ?? ?? 00 00 00 00 36 00 00 00 28 00 00 00"), "{}", p.signature.header);
    assert!(p.strength >= Strength::Strong);
    let t = self_test(&p.signature, &bmps);
    assert!(t.iter().all(|r| r.exact), "{t:?}");

    // One file is enough to find the field; the header is then short and the field's bytes are wildcards.
    let one = learn(&bmps[..1], "bmp", "bmp").unwrap();
    assert_eq!(one.signature.size, SizeRule::LengthField { offset: 2, width: 4, big_endian: false, adjust: 0 });
    assert_eq!(one.signature.header, "42 4D ?? ?? ?? ?? 00 00");
    assert!(one.notes.iter().any(|n| n.contains("one file")));
    assert!(self_test(&one.signature, &bmps).iter().all(|r| r.exact));

    // A length that is the file size minus a constant (RIFF counts from the 8th byte on).
    let riffs: Vec<Sample> = [(100, 1), (777, 2), (3000, 3)].iter().map(|(n, s)| sample(&format!("r{n}"), riff_like(*n, *s))).collect();
    let r = learn(&riffs, "riff-ish", "rif").unwrap();
    assert_eq!(r.signature.size, SizeRule::LengthField { offset: 4, width: 4, big_endian: false, adjust: 8 });
    assert_eq!(r.signature.header, "52 49 46 46 ?? ?? ?? ?? 5A 5A 5A 5A");
    assert!(self_test(&r.signature, &riffs).iter().all(|x| x.exact));

    // A big-endian length is found too.
    let be: Vec<Sample> = [50usize, 400, 4000]
        .iter()
        .map(|&n| {
            let mut v = b"BEFX".to_vec();
            v.extend_from_slice(&((n + 12) as u32).to_be_bytes());
            v.extend_from_slice(b"\x00\x01\x02\x03");
            v.extend(pseudo(n, n as u64));
            sample(&format!("be{n}"), v)
        })
        .collect();
    let b = learn(&be, "be", "bef").unwrap();
    assert_eq!(b.signature.size, SizeRule::LengthField { offset: 4, width: 4, big_endian: true, adjust: 0 });
    assert!(self_test(&b.signature, &be).iter().all(|x| x.exact));
}

#[test]
fn a_footer_a_fixed_size_or_nothing_is_found_when_there_is_no_length() {
    let tail = b"\nEND-OF-FILE\n";
    let make = |n: usize, seed: u64| {
        let mut v = b"DOC1".to_vec();
        v.extend(pseudo(n, seed).into_iter().map(|b| (b % 0x5F + 0x20) | 0x01));
        v.extend_from_slice(tail);
        v
    };
    let footers: Vec<Sample> = [(300usize, 1u64), (800, 2), (2100, 3)].iter().map(|(n, s)| sample(&format!("f{n}"), make(*n, *s))).collect();
    let p = learn(&footers, "Docs", "doc").unwrap();
    assert!(matches!(&p.signature.size, SizeRule::Footer { footer, last: false, trailing: 0, .. } if footer == "0A 45 4E 44 2D 4F 46 2D 46 49 4C 45 0A"), "{:?}", p.signature.size);
    assert!(self_test(&p.signature, &footers).iter().all(|r| r.exact));

    // Samples of one size are taken to have one size.
    let fixed: Vec<Sample> = (1..=3).map(|s| sample("same", [b"FIX1".to_vec(), pseudo(500, s)].concat())).collect();
    let f = learn(&fixed, "Fixed", "fix").unwrap();
    assert_eq!(f.signature.size, SizeRule::Fixed { length: 504 });
    assert!(self_test(&f.signature, &fixed).iter().all(|r| r.exact));

    // Nothing to go on: the length is "to the next header"; the test says it is not exact and the notes explain.
    let loose: Vec<Sample> = [(300usize, 1u64), (900, 2), (1700, 3)].iter().map(|(n, s)| sample("loose", [b"LOS1".to_vec(), pseudo(*n, *s)].concat())).collect();
    let l = learn(&loose, "Loose", "los").unwrap();
    assert_eq!(l.signature.size, SizeRule::UntilNext);
    assert!(l.notes.iter().any(|n| n.contains("next file of this type")));
    let t = self_test(&l.signature, &loose);
    assert!(t.iter().all(|r| r.carved.is_some() && !r.exact), "{t:?}: the length is a cluster boundary, not the file's");
}

#[test]
fn a_header_with_a_variable_byte_gets_a_wildcard_and_unlike_files_are_refused() {
    let v: Vec<Sample> = (1u8..=3).map(|ver| sample("v", [b"ABCD".to_vec(), vec![ver], b"XYZ".to_vec(), pseudo(100 + ver as usize * 40, ver as u64)].concat())).collect();
    let p = learn(&v, "Versioned", "abc").unwrap();
    assert!(p.signature.header.starts_with("41 42 43 44 ?? 58 59 5A"), "{}", p.signature.header);
    assert!(p.notes.iter().any(|n| n.contains("??")));

    // The header need not start at byte 0: an MP4-like file has a size first and the name after it.
    let mp4ish: Vec<Sample> = [200usize, 500, 900]
        .iter()
        .map(|&n| {
            let mut d = ((n + 12) as u32).to_be_bytes().to_vec();
            d.extend_from_slice(b"ftypisom");
            d.extend(pseudo(n, n as u64));
            sample("m", d)
        })
        .collect();
    let m = learn(&mp4ish, "ftyp", "mv").unwrap();
    assert_eq!(m.signature.header_offset, 4);
    assert!(m.signature.header.starts_with("66 74 79 70 69 73 6F 6D"), "{}", m.signature.header);
    assert!(self_test(&m.signature, &mp4ish).iter().all(|r| r.exact));

    // Files of different kinds have nothing in common to learn from.
    let different = vec![sample("a", pseudo(100, 1)), sample("b", pseudo(100, 2))];
    assert!(learn(&different, "x", "xx").unwrap_err().contains("more than one kind"));
    assert!(learn(&[], "x", "xx").is_err());
    assert!(learn(&[sample("tiny", vec![1, 2, 3])], "x", "xx").unwrap_err().contains("too small"));
}

#[test]
fn a_single_sample_gets_a_known_footer_and_a_short_header() {
    // A closing tag at the end of one text file is recognised as the footer; a JPEG's FFD9 and a PNG's IEND too.
    let doc = sample("one.xyzml", [b"<xyzml>".to_vec(), vec![b'a'; 200], b"</xyzml>\r\n".to_vec()].concat());
    let p = learn(std::slice::from_ref(&doc), "xyzml", "xyzml").unwrap();
    assert_eq!(p.signature.header, "3C 78 79 7A 6D 6C 3E", "the printable start of the file");
    assert!(matches!(&p.signature.size, SizeRule::Footer { footer, eat_whitespace: true, .. } if footer == "3C 2F 78 79 7A 6D 6C 3E"), "{:?}", p.signature.size);
    assert!(self_test(&p.signature, &[doc]).iter().all(|r| r.exact));

    let j = jpeg(false, 900);
    let p = learn(&[sample("a.jpg", j.clone())], "jpeg", "jpg").unwrap();
    assert!(matches!(&p.signature.size, SizeRule::Footer { footer, last: false, .. } if footer == "FF D9"), "{:?}", p.signature.size);
    assert!(self_test(&p.signature, &[sample("a.jpg", j)]).iter().all(|r| r.exact));

    let q = learn(&[sample("a.png", png(700))], "png", "png").unwrap();
    assert!(matches!(&q.signature.size, SizeRule::Footer { footer, .. } if footer == "49 45 4E 44 AE 42 60 82"));
}

#[test]
fn a_footer_that_also_occurs_inside_the_files_ends_a_file_at_the_last_one() {
    // JPEGs with an EXIF thumbnail contain FFD9 twice; the first one is not the end.
    let js: Vec<Sample> = [(true, 1500usize), (false, 800), (true, 3000)].iter().enumerate().map(|(i, (t, n))| sample(&format!("j{i}.jpg"), jpeg(*t, *n))).collect();
    let p = learn(&js, "My JPEG", "jpg").unwrap();
    assert!(matches!(&p.signature.size, SizeRule::Footer { footer, last: true, .. } if footer == "FF D9"), "{:?}", p.signature.size);
    assert!(p.notes.iter().any(|n| n.contains("last")));
    // In empty space every sample is carved exactly. With other data right after it, a two-byte footer that also
    // occurs inside the files can be found again in that data, and the test says so instead of claiming "exact".
    let t = self_test(&p.signature, &js);
    assert!(t.iter().all(|r| r.carved == Some(r.size) && r.carved_with_data_after.is_some()), "{t:?}");
    assert!(t.iter().all(|r| r.exact == (r.carved_with_data_after == Some(r.size))));
    assert!(p.signature.max_len <= 2 * js.iter().map(|s| s.data.len() as u64).max().unwrap().max(1 << 19), "the size limit is kept tight for a last-occurrence rule");
}

#[test]
fn the_self_test_also_tries_each_sample_with_other_data_after_it() {
    // A footer that is also found in the noise after the file: exact in empty space, wrong with data after it.
    let make = |n: usize, seed: u64| {
        let mut v = b"TOY1".to_vec();
        v.extend(pseudo(n, seed).into_iter().map(|b| b | 0x01));
        v.extend_from_slice(b"ZZ");
        v
    };
    let toys: Vec<Sample> = (1..=3u64).map(|s| sample("t", make(500 + 300 * s as usize, s))).collect();
    let mut p = learn(&toys, "Toy", "toy").unwrap();
    // Force the tolerant rule: last occurrence of a two-byte footer.
    p.signature.size = SizeRule::Footer { footer: "5A 5A".into(), last: true, trailing: 0, eat_whitespace: false };
    p.signature.max_len = 1 << 20;
    let t = self_test(&p.signature, &toys);
    assert!(t.iter().all(|r| r.carved == Some(r.size)), "exact when nothing follows: {t:?}");
    // A footer that cannot occur in the noise (the noise bytes are arbitrary, so use one that cannot be built from it):
    // the carved length with data after is always at least the file's own length, and exact only if nothing else matched.
    assert!(t.iter().all(|r| r.carved_with_data_after.unwrap_or(0) >= r.size));
}

#[test]
fn unusable_headers_are_refused_and_the_odd_file_out_is_named() {
    // Four files of one kind and one that is not: the message names the odd one and shows what the others share.
    let mut samples: Vec<Sample> = (1u8..=4).map(|i| sample(&format!("ok{i}.dat"), [b"WXYZ\x01\x02".to_vec(), vec![i], pseudo(200 + i as usize * 17, i as u64)].concat())).collect();
    samples.push(sample("odd.bin", [vec![0u8; 24], pseudo(300, 99)].concat()));
    let e = learn(&samples, "x", "dat").unwrap_err();
    assert!(e.contains("odd.bin") && e.contains("57 58 59 5A"), "{e}");
    // Two files whose shared start is only zero padding are refused instead of making a header that matches empty space.
    let zeros = vec![sample("a", [vec![0u8; 24], pseudo(100, 1)].concat()), sample("b", [vec![0u8; 24], pseudo(120, 2)].concat())];
    let e = learn(&zeros, "x", "dat").unwrap_err();
    assert!(e.contains("zero") || e.contains("no two bytes"), "{e}");
}

#[test]
fn a_footer_followed_by_different_line_breaks_is_learned_with_the_line_break_included() {
    // Files ending "%%EOF" plus "\n", "\r\n" or nothing: no common last bytes, but a common ending once the white space
    // is set aside; a carved file then takes whatever line break follows (and nothing more).
    let make = |n: usize, seed: u64, tail: &[u8]| {
        let mut v = b"DOC2".to_vec();
        v.extend(pseudo(n, seed).into_iter().map(|b| (b % 0x5F + 0x20) | 0x01));
        v.extend_from_slice(b"\n%%EOF");
        v.extend_from_slice(tail);
        v
    };
    let docs = vec![sample("a", make(300, 1, b"\n")), sample("b", make(700, 2, b"\r\n")), sample("c", make(1500, 3, b""))];
    let p = learn(&docs, "Docs2", "dc2").unwrap();
    assert!(matches!(&p.signature.size, SizeRule::Footer { eat_whitespace: true, last: false, .. }), "{:?}", p.signature.size);
    assert!(p.notes.iter().any(|n| n.contains("line break")));
    assert!(self_test(&p.signature, &docs).iter().all(|r| r.exact), "{:?}", self_test(&p.signature, &docs));
}

#[test]
fn custom_signatures_carve_next_to_the_built_in_formats_and_are_saved_in_a_library() {
    let bmps: Vec<Sample> = [(10, 10), (40, 20)].iter().map(|(w, h)| sample("b", bmp_sized(*w, *h))).collect();
    let mut sig = learn(&bmps, "Bitmap, mine", "bmx").unwrap().signature;
    assert_eq!(sig.ext, "bmx");

    // An image with a built-in format (a GIF) and a BMP; only "gif" is chosen, so the BMP comes out through the
    // custom signature, under its own extension and name.
    let (g, b) = (gif(), bmp_sized(25, 17));
    let data = space(64 << 10, &[(4096, &g), (8192, &b)]);
    let whole = [Extent { start: 0, len: 64 << 10 }];
    let hits = carve_with(data.clone(), &whole, &Options { align: 4096, types: Some(vec!["gif".into()]), custom: vec![sig.clone()] });
    let found: Vec<(u64, u64, String, String)> = hits.iter().map(|h| (h.offset, h.len, h.ext.clone(), h.kind.clone())).collect();
    assert_eq!(found, vec![(4096, g.len() as u64, "gif".into(), "GIF image".into()), (8192, b.len() as u64, "bmx".into(), "Bitmap, mine (custom)".into())]);
    // `types: Some([])` is custom only; no custom signatures and no filter is the built-ins only.
    assert_eq!(carve_with(data.clone(), &whole, &Options { align: 4096, types: Some(Vec::new()), custom: vec![sig.clone()] }).len(), 1);
    assert_eq!(carve_with(data, &whole, &Options { align: 4096, ..Default::default() }).len(), 2);

    // The library: save, replace by name, list, remove (through a private file).
    let dir = std::env::temp_dir().join(format!("hfs-sig-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("HFS_SIGNATURES", dir.join("signatures.json"));
    assert!(load_library().unwrap().is_empty(), "no file yet means no signatures");
    save_signature(sig.clone()).unwrap();
    sig.max_len += 1;
    save_signature(sig.clone()).unwrap();
    let mut other = sig.clone();
    other.name = "Another".into();
    other.ext = "oth".into();
    save_signature(other).unwrap();
    let lib = load_library().unwrap();
    assert_eq!(lib.len(), 2, "a signature of the same name is replaced, not duplicated");
    assert_eq!(lib.iter().find(|s| s.name == "Bitmap, mine").unwrap(), &sig, "everything survives the round trip");
    assert!(describe(&sig).contains("length in 4 bytes at 2"));
    assert!(save_signature(CustomSignature { header: "58 ?? ??".into(), ..sig.clone() }).is_err(), "an invalid signature is not saved");
    assert!(remove_signature("another").unwrap() && !remove_signature("another").unwrap());
    assert_eq!(load_library().unwrap().len(), 1);
    std::fs::write(dir.join("signatures.json"), "not json").unwrap();
    assert!(load_library().unwrap_err().contains("signatures.json"));
    std::env::remove_var("HFS_SIGNATURES");
    let _ = std::fs::remove_dir_all(&dir);
}
