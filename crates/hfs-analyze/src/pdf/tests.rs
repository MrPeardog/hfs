use super::*;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::io::Write;

/// A PDF from object bodies (number, text between "obj" and "endobj"); the trailer names object 1 as the catalog.
fn pdf(objs: &[(u32, Vec<u8>)], trailer_extra: &str) -> Vec<u8> {
    let mut out = b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n".to_vec();
    for (n, body) in objs {
        out.extend_from_slice(format!("{n} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    out.extend_from_slice(format!("trailer\n<< /Root 1 0 R /Size 99 {trailer_extra} >>\nstartxref\n0\n%%EOF\n").as_bytes());
    out
}

fn stream(dict: &str, data: &[u8], flate: bool) -> Vec<u8> {
    let body = if flate {
        let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    } else {
        data.to_vec()
    };
    let mut v = format!("<< {dict} {} /Length {} >>\nstream\n", if flate { "/Filter /FlateDecode" } else { "" }, body.len()).into_bytes();
    v.extend(body);
    v.extend_from_slice(b"\nendstream");
    v
}

fn s(x: &str) -> Vec<u8> {
    x.as_bytes().to_vec()
}

fn text_of(data: &[u8]) -> Vec<(usize, String)> {
    match extract(data, 1000) {
        PdfText::Pages { pages, .. } => pages,
        other => panic!("{other:?}"),
    }
}

/// One page whose content is `content`, with the given font dictionary as /F1.
fn one_page(content: &[u8], font: &str, flate: bool) -> Vec<u8> {
    pdf(
        &[
            (1, s("<< /Type /Catalog /Pages 2 0 R >>")),
            (2, s("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")),
            (3, s("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>")),
            (4, stream("", content, flate)),
            (5, s(font)),
        ],
        "",
    )
}

const HELV: &str = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";

#[test]
fn simple_fonts_lines_escapes_and_kerned_words() {
    let c = b"BT /F1 12 Tf 72 700 Td (Hello World) Tj 0 -14 Td (Second line caf\\351 \\(paren\\) \\\\ \\101) Tj ET BT /F1 12 Tf 72 600 Td [(Wor) -20 (ld) -400 (next) 30 (word)] TJ ET";
    for flate in [false, true] {
        assert_eq!(text_of(&one_page(c, HELV, flate)), vec![(1, "Hello World\nSecond line caf\u{e9} (paren) \\ A\nWorld nextword".to_string())]);
    }
}

#[test]
fn words_placed_one_by_one_are_separated_and_lines_break_when_y_changes() {
    let c = b"BT /F1 10 Tf 1 0 0 1 72 700 Tm (one) Tj 1 0 0 1 100 700 Tm (two) Tj 1 0 0 1 72 680 Tm (three) Tj ET";
    assert_eq!(text_of(&one_page(c, HELV, false)), vec![(1, "one two\nthree".to_string())]);
}

#[test]
fn composite_fonts_use_the_tounicode_map_and_differences_use_glyph_names() {
    let cmap = b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n1 begincodespacerange <0000> <FFFF> endcodespacerange\n2 beginbfchar <0001> <0048> <0002> <00E9> endbfchar\n1 beginbfrange <0010> <0012> <0061> endbfrange\n1 beginbfrange <0020> <0021> [<0058> <0059005A>] endbfrange\nendcmap";
    let doc = pdf(
        &[
            (1, s("<< /Type /Catalog /Pages 2 0 R >>")),
            (2, s("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")),
            (3, s("<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R /F2 7 0 R >> >> >>")),
            (4, stream("", b"BT /F1 12 Tf <0001000200100011001200200021> Tj ET BT /F2 12 Tf (A) Tj (B) Tj (C!) Tj ET", true)),
            (5, s("<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /DescendantFonts [8 0 R] /ToUnicode 6 0 R >>")),
            (6, stream("", cmap, true)),
            (7, s("<< /Type /Font /Subtype /Type1 /BaseFont /Y /Encoding << /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [65 /fi /fl /uni00E9] >> >>")),
            (8, s("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /X >>")),
        ],
        "",
    );
    assert_eq!(text_of(&doc), vec![(1, "H\u{e9}abcXYZ\n\u{fb01}\u{fb02}\u{e9}!".to_string())]);
}

#[test]
fn objects_inside_object_streams_and_the_page_order_of_the_tree() {
    // Objects 2 (Pages), 3 and 4 (pages) and 6 (font) live in an object stream; page 4 comes first in Kids.
    let members: Vec<(u32, &str)> = vec![
        (2, "<< /Type /Pages /Kids [4 0 R 3 0 R] /Count 2 >>"),
        (3, "<< /Type /Page /Parent 2 0 R /Contents 7 0 R /Resources << /Font << /F1 6 0 R >> >> >>"),
        (4, "<< /Type /Page /Parent 2 0 R /Contents 8 0 R /Resources << /Font << /F1 6 0 R >> >> >>"),
        (6, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"),
    ];
    let (mut header, mut body) = (String::new(), String::new());
    for (n, text) in &members {
        header.push_str(&format!("{n} {} ", body.len()));
        body.push_str(text);
        body.push(' ');
    }
    let data = format!("{header}{body}");
    let doc = pdf(
        &[
            (1, s("<< /Type /Catalog /Pages 2 0 R >>")),
            (5, stream(&format!("/Type /ObjStm /N {} /First {}", members.len(), header.len()), data.as_bytes(), true)),
            (7, stream("", b"BT /F1 12 Tf (second in order) Tj ET", true)),
            (8, stream("", b"BT /F1 12 Tf (first in order) Tj ET", false)),
        ],
        "",
    );
    assert_eq!(text_of(&doc), vec![(1, "first in order".to_string()), (2, "second in order".to_string())]);
}

#[test]
fn form_xobjects_inline_images_and_split_content_streams_are_handled() {
    let doc = pdf(
        &[
            (1, s("<< /Type /Catalog /Pages 2 0 R >>")),
            (2, s("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")),
            (3, s("<< /Type /Page /Parent 2 0 R /Contents [4 0 R 9 0 R] /Resources << /Font << /F1 5 0 R >> /XObject << /Fm1 6 0 R >> >> >>")),
            (4, stream("", b"BT /F1 12 Tf (before) Tj ET q BI /W 2 /H 2 /BPC 8 /CS /G ID (not) Tj \x00\xFF EI Q /Fm1 Do", false)),
            (5, s(HELV)),
            (6, stream("/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /Font << /F1 5 0 R >> >>", b"BT /F1 12 Tf (inside form) Tj ET", true)),
            (9, stream("", b"BT /F1 12 Tf (after) Tj ET", false)),
        ],
        "",
    );
    assert_eq!(text_of(&doc), vec![(1, "before\ninside form\nafter".to_string())]);
}

#[test]
fn document_info_and_annotations_and_encryption() {
    let doc = pdf(
        &[
            (1, s("<< /Type /Catalog /Pages 2 0 R >>")),
            (2, s("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")),
            (3, s("<< /Type /Page /Parent 2 0 R /Annots [6 0 R] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>")),
            (4, stream("", b"BT /F1 12 Tf (body) Tj ET", false)),
            (5, s(HELV)),
            (6, s("<< /Type /Annot /Subtype /Text /Contents (A comment) >>")),
            (7, s("<< /Title <FEFF00540069007400E9> /Author (Jane Doe) >>")),
        ],
        "/Info 7 0 R",
    );
    let PdfText::Pages { pages, info, .. } = extract(&doc, 10) else { panic!() };
    assert_eq!(pages, vec![(1, "body\nA comment".to_string())]);
    assert_eq!(info, "Title: Tit\u{e9}\nAuthor: Jane Doe\n");
    let enc = pdf(&[(1, s("<< /Type /Catalog /Pages 2 0 R >>")), (2, s("<< /Type /Pages /Kids [] /Count 0 >>"))], "/Encrypt 9 0 R");
    assert_eq!(extract(&enc, 10), PdfText::Encrypted);
}

#[test]
fn damaged_and_odd_files_do_not_panic_and_say_what_they_are() {
    assert_eq!(extract(b"not a pdf", 10), PdfText::Invalid);
    assert_eq!(extract(b"%PDF-1.4\n garbage with no objects", 10), PdfText::Invalid);
    let good = one_page(b"BT /F1 12 Tf (Hello) Tj ET", HELV, true);
    for cut in [30, 80, 200, good.len() / 2, good.len() - 20] {
        let _ = extract(&good[..cut], 10);
    }
    // A wrong /Length is repaired by looking for endstream; a missing Pages tree falls back to the page objects.
    let bad_len = String::from_utf8_lossy(&good).replace("/Length", "/Length 5 /Ignored").into_bytes();
    let _ = extract(&bad_len, 10);
    let no_tree = pdf(
        &[(3, s("<< /Type /Page /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>")), (4, stream("", b"BT /F1 12 Tf (found anyway) Tj ET", false)), (5, s(HELV))],
        "",
    );
    assert_eq!(text_of(&no_tree), vec![(1, "found anyway".to_string())]);
    // Fonts that cannot be decoded are noted, not guessed.
    let cid = one_page(b"BT /F1 12 Tf <0001> Tj ET", "<< /Type /Font /Subtype /Type0 /Encoding /Identity-H /DescendantFonts [] >>", false);
    let PdfText::Pages { pages, notes, .. } = extract(&cid, 10) else { panic!() };
    assert!(pages.is_empty() && notes.iter().any(|n| n.contains("ToUnicode")), "{notes:?}");
}

#[test]
fn filters_and_predictors() {
    assert_eq!(ascii85(b"<~87cURD]i,\"Ebo80~>"), b"Hello World!");
    assert_eq!(ascii_hex(b"48 65 6C6c 6F>"), b"Hello");
    assert_eq!(run_length(&[2, b'a', b'b', b'c', 254, b'x', 128]), b"abcxxx");
    // PNG "Up" predictor over two rows of 3 bytes.
    assert_eq!(unpredict(vec![2, 1, 2, 3, 2, 1, 1, 1], 12, 3, 1), vec![1, 2, 3, 2, 3, 4]);
}

// ---------------------------------------------------------------- page pictures

fn view(data: &[u8]) -> PageView {
    render_page(data, 0).expect("page")
}

fn texts(v: &PageView) -> Vec<&Item> {
    v.items.iter().filter(|i| matches!(i, Item::Text { .. })).collect()
}

#[test]
fn page_size_and_text_position_come_from_the_file() {
    let d = one_page(b"BT /F1 12 Tf 72 700 Td (Hello) Tj ET", HELV, false);
    assert_eq!(page_count(&d), 1);
    let v = view(&d);
    assert_eq!((v.width, v.height), (612.0, 792.0));
    let t = texts(&v);
    let Item::Text { glyphs, size, kind, bold, color, .. } = t[0] else { panic!() };
    assert_eq!(glyphs.iter().map(|g| g.s.as_str()).collect::<String>(), "Hello");
    assert_eq!((glyphs[0].x, glyphs[0].y), (72.0, 92.0));
    assert!((size - 12.0).abs() < 0.01);
    assert_eq!((*kind, *bold, *color), (FontKind::Sans, false, [0, 0, 0, 255]));
    assert!(glyphs[1].x > glyphs[0].x);
}

#[test]
fn glyphs_advance_by_the_listed_widths_and_tj_numbers() {
    let font = "<< /Type /Font /Subtype /Type1 /BaseFont /Times-Bold /Encoding /WinAnsiEncoding /FirstChar 65 /LastChar 66 /Widths [1000 500] >>";
    let d = one_page(b"BT /F1 10 Tf 100 100 Td [(AB) -1000 (A)] TJ ET", font, false);
    let v = view(&d);
    let t = texts(&v);
    let Item::Text { glyphs, kind, bold, .. } = t[0] else { panic!() };
    assert_eq!(glyphs.len(), 3);
    assert_eq!(glyphs[1].x - glyphs[0].x, 10.0); // A is 1000/1000 of 10 pt
    assert_eq!(glyphs[2].x - glyphs[1].x, 5.0 + 10.0); // B is 5 pt, then the -1000 kern adds 10 pt
    assert_eq!((*kind, *bold), (FontKind::Serif, true));
}

#[test]
fn rectangles_lines_and_colours() {
    let d = one_page(b"1 0 0 rg 10 20 100 50 re f 0 0 1 RG 2 w 0 0 m 100 0 l S 0.5 g 0 0 5 5 re f", HELV, false);
    let v = view(&d);
    let Item::Fill { polys, color } = &v.items[0] else { panic!("{:?}", v.items) };
    assert_eq!(*color, [255, 0, 0, 255]);
    assert_eq!(polys[0], vec![[10.0, 772.0], [110.0, 772.0], [110.0, 722.0], [10.0, 722.0]]);
    let Item::Stroke { lines, color, width } = &v.items[1] else { panic!() };
    assert_eq!((*color, *width), ([0, 0, 255, 255], 2.0));
    assert_eq!(lines[0].0, vec![[0.0, 792.0], [100.0, 792.0]]);
    let Item::Fill { color, .. } = &v.items[2] else { panic!() };
    assert_eq!(*color, [128, 128, 128, 255]);
}

#[test]
fn pictures_are_decoded_and_placed() {
    // A 2x1 RGB image (red, green) drawn 40x20 at (50,60).
    let img = stream("/Type /XObject /Subtype /Image /Width 2 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8", &[255, 0, 0, 0, 255, 0], true);
    let d = pdf(
        &[
            (1, s("<< /Type /Catalog /Pages 2 0 R >>")),
            (2, s("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")),
            (3, s("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Contents 4 0 R /Resources << /XObject << /Im0 5 0 R >> >> >>")),
            (4, stream("", b"q 40 0 0 20 50 60 cm /Im0 Do Q", false)),
            (5, img),
        ],
        "",
    );
    let v = view(&d);
    let Item::Image { corners, img } = &v.items[0] else { panic!("{:?}", v.items) };
    assert_eq!(corners[0], [50.0, 40.0]);
    assert_eq!(corners[2], [90.0, 20.0]);
    assert_eq!(img.data, ImgData::Rgba { w: 2, h: 1, px: vec![255, 0, 0, 255, 0, 255, 0, 255] });
}

#[test]
fn indexed_one_bit_and_stencil_pictures() {
    // Indexed, 1 bit: palette black, white; row bits 10 -> white, black.
    let idx = stream("/Type /XObject /Subtype /Image /Width 2 /Height 1 /ColorSpace [/Indexed /DeviceRGB 1 <000000FFFFFF>] /BitsPerComponent 1", &[0b1000_0000], false);
    let stencil = stream("/Type /XObject /Subtype /Image /Width 2 /Height 1 /ImageMask true /BitsPerComponent 1", &[0b0100_0000], false);
    let d = pdf(
        &[
            (1, s("<< /Type /Catalog /Pages 2 0 R >>")),
            (2, s("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")),
            (3, s("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R /Resources << /XObject << /A 5 0 R /B 6 0 R >> >> >>")),
            (4, stream("", b"/A Do 0 1 0 rg /B Do", false)),
            (5, idx),
            (6, stencil),
        ],
        "",
    );
    let v = view(&d);
    let Item::Image { img, .. } = &v.items[0] else { panic!() };
    assert_eq!(img.data, ImgData::Rgba { w: 2, h: 1, px: vec![255, 255, 255, 255, 0, 0, 0, 255] });
    let Item::Image { img, .. } = &v.items[1] else { panic!() };
    // Stencil bits 0,1: the first pixel is painted in the fill colour, the second is not.
    assert_eq!(img.data, ImgData::Rgba { w: 2, h: 1, px: vec![0, 255, 0, 255, 0, 255, 0, 0] });
}

#[test]
fn a_rotated_page_swaps_its_size_and_turns_its_content() {
    let d = pdf(
        &[
            (1, s("<< /Type /Catalog /Pages 2 0 R >>")),
            (2, s("<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 200 100] /Rotate 90 >>")),
            (3, s("<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << >> >>")),
            (4, stream("", b"0 0 10 10 re f", false)),
        ],
        "",
    );
    let v = view(&d);
    assert_eq!((v.width, v.height), (100.0, 200.0)); // MediaBox inherited from the page tree
    let Item::Fill { polys, .. } = &v.items[0] else { panic!() };
    // The bottom-left corner of an unrotated page ends up top-left after a 90 degree clockwise turn.
    assert_eq!(polys[0][0], [0.0, 0.0]);
}

#[test]
fn form_xobjects_and_invisible_text() {
    let form = stream("/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Matrix [1 0 0 1 5 5] /Resources << /Font << /F1 5 0 R >> >>", b"BT /F1 10 Tf 0 0 Td (in form) Tj ET", false);
    let d = pdf(
        &[
            (1, s("<< /Type /Catalog /Pages 2 0 R >>")),
            (2, s("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")),
            (3, s("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R /Resources << /XObject << /Fm 6 0 R >> /Font << /F1 5 0 R >> >> >>")),
            (4, stream("", b"/Fm Do BT /F1 10 Tf 3 Tr 0 50 Td (hidden ocr) Tj ET", false)),
            (5, s(HELV)),
            (6, form),
        ],
        "",
    );
    let v = view(&d);
    let t = texts(&v);
    assert_eq!(t.len(), 1);
    let Item::Text { glyphs, .. } = t[0] else { panic!() };
    assert_eq!((glyphs[0].x, glyphs[0].y), (5.0, 95.0));
}
