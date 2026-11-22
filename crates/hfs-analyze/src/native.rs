//! A document as its own program would show it, for the "Native" tab: RTF, Word (docx), Excel (xlsx), PDF and the
//! legacy Office files, turned into formatted blocks (paragraphs with bold, italic, underline, colour and size;
//! lists; tables; sheet grids) that a viewer can draw. Nothing is run or opened outside HFS: macros, links and
//! embedded objects are only reported. It is a reading view, not page-faithful: no page layout, no pictures.

use crate::archive::{self, ZipEntry};
use crate::msoffice::{self, OleText};
use crate::pdf::{self, PdfText};
use std::collections::HashMap;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Style {
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strike: bool,
    pub sup: bool,
    pub sub: bool,
    pub mono: bool,
    pub serif: bool,
    /// Size in points.
    pub size: Option<f32>,
    pub color: Option<[u8; 3]>,
    pub bg: Option<[u8; 3]>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Span {
    pub text: String,
    pub style: Style,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Align {
    #[default]
    Left,
    Center,
    Right,
    Justify,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Para {
    pub spans: Vec<Span>,
    pub align: Align,
    /// 1..=6 for headings, 0 for body text.
    pub heading: u8,
    /// The bullet or number in front of a list item.
    pub bullet: Option<String>,
    /// Left indent in points.
    pub indent: f32,
}

impl Para {
    pub fn text(&self) -> String {
        self.spans.iter().map(|s| s.text.as_str()).collect()
    }
    pub fn plain(s: &str) -> Para {
        let mut p = Para::default();
        push_span(&mut p.spans, s, &Style::default());
        p
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct GridCell {
    pub text: String,
    pub formula: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct GridRow {
    /// The row number as the sheet numbers it (1-based).
    pub num: u32,
    pub hidden: bool,
    pub cells: Vec<GridCell>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Grid {
    pub rows: Vec<GridRow>,
    pub cols: usize,
    pub hidden_cols: Vec<bool>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Block {
    Para(Para),
    Table(Vec<Vec<Vec<Para>>>),
    Grid(Grid),
    /// A page break.
    Rule,
    /// A picture stored in the document (PNG or JPEG), with its size on the page in points.
    Image(Pic),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pic {
    pub bytes: Vec<u8>,
    pub w: f32,
    pub h: f32,
}

/// Paper size and margins in points.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Paper {
    pub w: f32,
    pub h: f32,
    pub left: f32,
    pub right: f32,
    pub top: f32,
    pub bottom: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub title: String,
    pub blocks: Vec<Block>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Native {
    /// "Word document", "Excel workbook", ...
    pub kind: &'static str,
    pub sections: Vec<Section>,
    pub notes: Vec<String>,
    /// The page the text is set on, when the file says (RTF).
    pub paper: Option<Paper>,
}

/// A PDF for the Native tab: the page count (pages are drawn on demand with `pdf::render_page`), the text of each
/// page for the text view, and the document properties.
#[derive(Debug, Clone, PartialEq)]
pub struct NativePdf {
    pub pages: usize,
    /// Text per page (empty when a page has none); `pages` long.
    pub texts: Vec<String>,
    pub props: Vec<(String, String)>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum NativeResult {
    Doc(Native),
    Pdf(NativePdf),
    Encrypted,
    Unsupported,
}

/// Can this file be shown in the Native tab? Judged by its content (the name is only a tie-breaker for ZIP files).
pub fn render(name: &str, data: &[u8]) -> NativeResult {
    let _ = name;
    if data.starts_with(b"PK\x03\x04") {
        let Some(entries) = archive::zip_entries(data) else { return NativeResult::Unsupported };
        let has = |n: &str| entries.iter().any(|e| e.name.eq_ignore_ascii_case(n));
        if has("word/document.xml") {
            return NativeResult::Doc(docx(data, &entries));
        }
        if has("xl/workbook.xml") {
            return NativeResult::Doc(xlsx(data, &entries));
        }
        return NativeResult::Unsupported;
    }
    let head = &data[..data.len().min(1024)];
    if head.windows(5).any(|w| w == b"%PDF-") {
        return pdf_doc(data);
    }
    if crate::cfb::Cfb::is_cfb(data) {
        return match msoffice::extract(data) {
            OleText::Encrypted => NativeResult::Encrypted,
            OleText::Unknown => NativeResult::Unsupported,
            OleText::Docs { docs, notes } => {
                let mut n = notes;
                n.insert(0, "Older Office format: the text is shown, but its formatting is not read.".into());
                let sections = docs.into_iter().map(|d| Section { title: if d.part.is_empty() { "Text".into() } else { d.part }, blocks: lines_to_blocks(&d.text) }).collect::<Vec<_>>();
                if sections.is_empty() {
                    return NativeResult::Unsupported;
                }
                NativeResult::Doc(Native { kind: "Office document (older format)", sections, notes: n, paper: None })
            }
        };
    }
    let skip = data.iter().take_while(|b| b.is_ascii_whitespace() || **b == 0xEF || **b == 0xBB || **b == 0xBF).count();
    if data[skip..].starts_with(b"{\\rtf") {
        return NativeResult::Doc(rtf(&data[skip..]));
    }
    NativeResult::Unsupported
}

// ---------------------------------------------------------------- shared helpers

fn push_span(spans: &mut Vec<Span>, text: &str, st: &Style) {
    if text.is_empty() {
        return;
    }
    if let Some(l) = spans.last_mut() {
        if &l.style == st {
            l.text.push_str(text);
            return;
        }
    }
    spans.push(Span { text: text.to_string(), style: st.clone() });
}

fn lines_to_blocks(text: &str) -> Vec<Block> {
    text.lines().map(|l| Block::Para(Para::plain(l))).collect()
}

fn has_text(blocks: &[Block]) -> bool {
    blocks.iter().any(|b| match b {
        Block::Para(p) => !p.text().trim().is_empty(),
        Block::Table(t) => t.iter().any(|r| r.iter().any(|c| c.iter().any(|p| !p.text().trim().is_empty()))),
        Block::Grid(g) => !g.rows.is_empty(),
        Block::Rule => false,
        Block::Image(_) => true,
    })
}

const CP1252_HIGH: [u32; 32] = [
    0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x8D, 0x017D, 0x8F, 0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x9D, 0x017E,
    0x0178,
];

fn cp1252_char(c: u8) -> char {
    match c {
        0x80..=0x9F => char::from_u32(CP1252_HIGH[(c - 0x80) as usize]).unwrap_or('\u{fffd}'),
        _ => c as char,
    }
}

fn hex_rgb(s: &str) -> Option<[u8; 3]> {
    if s.len() != 6 {
        return None;
    }
    let v = u32::from_str_radix(s, 16).ok()?;
    Some([(v >> 16) as u8, (v >> 8) as u8, v as u8])
}

fn roman(mut n: u32, upper: bool) -> String {
    let t = [(1000, "m"), (900, "cm"), (500, "d"), (400, "cd"), (100, "c"), (90, "xc"), (50, "l"), (40, "xl"), (10, "x"), (9, "ix"), (5, "v"), (4, "iv"), (1, "i")];
    let mut s = String::new();
    for (v, r) in t {
        while n >= v {
            s.push_str(r);
            n -= v;
        }
    }
    if upper {
        s.to_uppercase()
    } else {
        s
    }
}

fn letters(n: u32, upper: bool) -> String {
    let c = (b'a' + ((n.max(1) - 1) % 26) as u8) as char;
    let s = c.to_string().repeat(((n.max(1) - 1) / 26 + 1) as usize);
    if upper {
        s.to_uppercase()
    } else {
        s
    }
}

// ---------------------------------------------------------------- a small XML reader

enum Ev {
    /// Local name, attributes (local names), and whether the tag was self-closing.
    Open(String, Vec<(String, String)>, bool),
    Close(String),
    Text(String),
}

fn local(n: &str) -> &str {
    n.rsplit(':').next().unwrap_or(n)
}

fn tag_end(s: &str) -> Option<usize> {
    let mut quote = None;
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (None, '"') | (None, '\'') => quote = Some(c),
            (None, '>') => return Some(i),
            _ => {}
        }
    }
    None
}

fn xml_events(xml: &str) -> Vec<Ev> {
    let mut out = Vec::new();
    let mut rest = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let text = |s: &str, out: &mut Vec<Ev>| {
        if !s.is_empty() {
            let mut d = String::new();
            archive::decode_entities(s, &mut d);
            out.push(Ev::Text(d));
        }
    };
    while !rest.is_empty() {
        let Some(lt) = rest.find('<') else {
            text(rest, &mut out);
            break;
        };
        text(&rest[..lt], &mut out);
        rest = &rest[lt..];
        if let Some(r) = rest.strip_prefix("<![CDATA[") {
            let end = r.find("]]>").unwrap_or(r.len());
            out.push(Ev::Text(r[..end].to_string()));
            rest = &r[(end + 3).min(r.len())..];
            continue;
        }
        if rest.starts_with("<!--") {
            rest = rest.find("-->").map_or("", |e| &rest[e + 3..]);
            continue;
        }
        if rest.starts_with("<?") || rest.starts_with("<!") {
            rest = rest.find('>').map_or("", |e| &rest[e + 1..]);
            continue;
        }
        let Some(gt) = tag_end(rest) else { break };
        let tag = &rest[1..gt];
        rest = &rest[gt + 1..];
        if let Some(n) = tag.strip_prefix('/') {
            out.push(Ev::Close(local(n.trim()).to_string()));
            continue;
        }
        let empty = tag.ends_with('/');
        let tag = tag.trim_end_matches('/');
        let name_end = tag.find(|c: char| c.is_whitespace()).unwrap_or(tag.len());
        let name = local(&tag[..name_end]).to_string();
        let mut attrs = Vec::new();
        let mut a = tag[name_end..].trim_start();
        while !a.is_empty() {
            let Some(eq) = a.find('=') else { break };
            let key = local(a[..eq].trim()).to_string();
            let v = a[eq + 1..].trim_start();
            let Some(q) = v.chars().next().filter(|c| *c == '"' || *c == '\'') else { break };
            let Some(end) = v[1..].find(q) else { break };
            let mut val = String::new();
            archive::decode_entities(&v[1..1 + end], &mut val);
            attrs.push((key, val));
            a = v[end + 2..].trim_start();
        }
        out.push(Ev::Open(name, attrs, empty));
    }
    out
}

fn attr<'a>(a: &'a [(String, String)], k: &str) -> Option<&'a str> {
    a.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}

/// A toggle such as `<w:b/>` or `<w:b w:val="0"/>`.
fn on(a: &[(String, String)]) -> bool {
    !matches!(attr(a, "val"), Some("0" | "false" | "off" | "none"))
}

fn zip_text(data: &[u8], entries: &[ZipEntry], name: &str) -> Option<String> {
    let e = entries.iter().find(|e| e.name.eq_ignore_ascii_case(name) && !e.is_dir() && !e.encrypted())?;
    archive::zip_read(data, e, 64 << 20).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// `name: value` lines for the named elements of a properties part.
fn property_lines(xml: &str, names: &[(&str, &str)]) -> Vec<Para> {
    let mut out = Vec::new();
    let mut cur: Option<&str> = None;
    for e in xml_events(xml) {
        match e {
            Ev::Open(n, _, false) => cur = names.iter().find(|(k, _)| *k == n).map(|(_, l)| *l),
            Ev::Text(t) => {
                if let Some(l) = cur {
                    if !t.trim().is_empty() {
                        let mut p = Para::default();
                        push_span(&mut p.spans, &format!("{l}: "), &Style { bold: true, ..Style::default() });
                        push_span(&mut p.spans, t.trim(), &Style::default());
                        out.push(Block::Para(p));
                    }
                }
            }
            Ev::Close(_) => cur = None,
            _ => {}
        }
    }
    out.into_iter().filter_map(|b| if let Block::Para(p) = b { Some(p) } else { None }).collect()
}

fn external_links(data: &[u8], entries: &[ZipEntry], notes: &mut Vec<String>) {
    let mut seen = 0;
    for e in entries.iter().filter(|e| e.name.to_ascii_lowercase().ends_with(".rels")) {
        let Some(xml) = zip_text(data, entries, &e.name) else { continue };
        for ev in xml_events(&xml) {
            if let Ev::Open(n, a, _) = ev {
                if n == "Relationship" && attr(&a, "TargetMode") == Some("External") {
                    seen += 1;
                    if seen <= 8 {
                        notes.push(format!("External link: {}", attr(&a, "Target").unwrap_or("")));
                    }
                }
            }
        }
    }
    if seen > 8 {
        notes.push(format!("... and {} more external links", seen - 8));
    }
}

fn package_flags(entries: &[ZipEntry], notes: &mut Vec<String>) {
    if entries.iter().any(|e| e.name.to_ascii_lowercase().ends_with("vbaproject.bin")) {
        notes.push("Contains a VBA macro project (vbaProject.bin). It was not run.".into());
    }
    let emb = entries.iter().filter(|e| !e.is_dir() && e.name.to_ascii_lowercase().contains("/embeddings/")).count();
    if emb > 0 {
        notes.push(format!("Contains {emb} embedded object(s)."));
    }
}

// ---------------------------------------------------------------- Word (docx)

#[derive(Default)]
struct DocxCtx {
    styles: HashMap<String, String>,
    nums: HashMap<String, String>,
    abs: HashMap<String, Vec<(u32, String)>>,
    counters: HashMap<(String, u32), u32>,
    tracked: bool,
    hidden: bool,
    images: usize,
}

#[derive(Default)]
struct Tbl {
    rows: Vec<Vec<Vec<Para>>>,
    row: Vec<Vec<Para>>,
    cell: Vec<Para>,
}

fn docx_styles(xml: &str, cx: &mut DocxCtx) {
    let mut cur: Option<String> = None;
    for e in xml_events(xml) {
        match e {
            Ev::Open(n, a, _) if n == "style" => cur = attr(&a, "styleId").map(str::to_string),
            Ev::Open(n, a, _) if n == "name" => {
                if let (Some(id), Some(v)) = (&cur, attr(&a, "val")) {
                    cx.styles.insert(id.clone(), v.to_lowercase());
                }
            }
            Ev::Close(n) if n == "style" => cur = None,
            _ => {}
        }
    }
}

fn docx_numbering(xml: &str, cx: &mut DocxCtx) {
    let (mut cur_abs, mut cur_lvl, mut cur_num): (Option<String>, u32, Option<String>) = (None, 0, None);
    for e in xml_events(xml) {
        match e {
            Ev::Open(n, a, _) => match n.as_str() {
                "abstractNum" => cur_abs = attr(&a, "abstractNumId").map(str::to_string),
                "lvl" => cur_lvl = attr(&a, "ilvl").and_then(|v| v.parse().ok()).unwrap_or(0),
                "numFmt" => {
                    if let (Some(id), Some(f)) = (&cur_abs, attr(&a, "val")) {
                        cx.abs.entry(id.clone()).or_default().push((cur_lvl, f.to_string()));
                    }
                }
                "num" => cur_num = attr(&a, "numId").map(str::to_string),
                "abstractNumId" => {
                    if let (Some(n), Some(v)) = (&cur_num, attr(&a, "val")) {
                        cx.nums.insert(n.clone(), v.to_string());
                    }
                }
                _ => {}
            },
            Ev::Close(n) => match n.as_str() {
                "abstractNum" => cur_abs = None,
                "num" => cur_num = None,
                _ => {}
            },
            _ => {}
        }
    }
}

fn list_label(cx: &mut DocxCtx, num_id: &str, lvl: u32) -> Option<String> {
    let abs = cx.nums.get(num_id)?;
    let fmt = cx.abs.get(abs).and_then(|v| v.iter().find(|(l, _)| *l == lvl)).map(|(_, f)| f.clone()).unwrap_or_else(|| "bullet".into());
    if fmt == "none" {
        return None;
    }
    if fmt == "bullet" {
        return Some(if lvl % 2 == 0 { "\u{2022}".into() } else { "\u{25e6}".into() });
    }
    cx.counters.retain(|(n, l), _| !(n == num_id && *l > lvl));
    let n = cx.counters.entry((num_id.to_string(), lvl)).and_modify(|c| *c += 1).or_insert(1);
    let n = *n;
    Some(match fmt.as_str() {
        "lowerLetter" => format!("{}.", letters(n, false)),
        "upperLetter" => format!("{}.", letters(n, true)),
        "lowerRoman" => format!("{}.", roman(n, false)),
        "upperRoman" => format!("{}.", roman(n, true)),
        _ => format!("{n}."),
    })
}

fn docx_blocks(xml: &str, cx: &mut DocxCtx) -> Vec<Block> {
    let mut blocks: Vec<Block> = Vec::new();
    let mut tables: Vec<Tbl> = Vec::new();
    let mut para = Para::default();
    let (mut in_ppr, mut in_rpr, mut in_t, mut in_del, mut in_ins, mut page_after) = (false, false, false, false, false, false);
    let mut style = Style::default();
    let mut numid: Option<String> = None;
    let mut lvl = 0u32;
    let mut ind: Option<f32> = None;
    let finish = |para: &mut Para, blocks: &mut Vec<Block>, tables: &mut Vec<Tbl>, page_after: &mut bool| {
        let p = std::mem::take(para);
        match tables.last_mut() {
            Some(t) => t.cell.push(p),
            None => blocks.push(Block::Para(p)),
        }
        if std::mem::take(page_after) && tables.is_empty() {
            blocks.push(Block::Rule);
        }
    };
    for e in xml_events(xml) {
        match e {
            Ev::Open(n, a, empty) => match n.as_str() {
                "p" => {
                    para = Para::default();
                    numid = None;
                    lvl = 0;
                    ind = None;
                    if empty {
                        finish(&mut para, &mut blocks, &mut tables, &mut page_after);
                    }
                }
                "pPr" if !empty => in_ppr = true,
                "pStyle" if in_ppr => {
                    if let Some(name) = attr(&a, "val").map(|v| cx.styles.get(v).cloned().unwrap_or_else(|| v.to_lowercase())) {
                        let digit = name.chars().rev().find(|c| c.is_ascii_digit()).and_then(|c| c.to_digit(10)).unwrap_or(1) as u8;
                        if name.starts_with("heading") {
                            para.heading = digit.clamp(1, 6);
                        } else if name == "title" {
                            para.heading = 1;
                        } else if name == "subtitle" {
                            para.heading = 2;
                        }
                    }
                }
                "numId" if in_ppr => numid = attr(&a, "val").filter(|v| *v != "0").map(str::to_string),
                "ilvl" if in_ppr => lvl = attr(&a, "val").and_then(|v| v.parse().ok()).unwrap_or(0),
                "jc" if in_ppr => {
                    para.align = match attr(&a, "val") {
                        Some("center") => Align::Center,
                        Some("right" | "end") => Align::Right,
                        Some("both" | "distribute") => Align::Justify,
                        _ => Align::Left,
                    }
                }
                "ind" if in_ppr => ind = attr(&a, "left").or_else(|| attr(&a, "start")).and_then(|v| v.parse::<f32>().ok()).map(|t| t / 20.0),
                "r" => {
                    style = Style::default();
                }
                "rPr" if !empty => in_rpr = true,
                "b" | "bCs" if in_rpr => style.bold = on(&a),
                "i" | "iCs" if in_rpr => style.italic = on(&a),
                "u" if in_rpr => style.underline = on(&a),
                "strike" | "dstrike" if in_rpr => style.strike = on(&a),
                "color" if in_rpr => style.color = attr(&a, "val").and_then(hex_rgb),
                "sz" if in_rpr => style.size = attr(&a, "val").and_then(|v| v.parse::<f32>().ok()).map(|h| h / 2.0),
                "highlight" if in_rpr => {
                    style.bg = Some(match attr(&a, "val") {
                        Some("yellow") => [255, 240, 120],
                        Some("green" | "brightGreen") => [150, 230, 150],
                        Some("cyan") => [150, 230, 240],
                        Some("magenta") => [240, 160, 240],
                        Some("red") => [250, 150, 150],
                        Some("blue") => [150, 170, 250],
                        Some("lightGray") => [210, 210, 210],
                        _ => [240, 240, 140],
                    })
                }
                "vertAlign" if in_rpr => {
                    style.sup = attr(&a, "val") == Some("superscript");
                    style.sub = attr(&a, "val") == Some("subscript");
                }
                "rFonts" if in_rpr => {
                    let f = attr(&a, "ascii").unwrap_or("").to_lowercase();
                    style.mono = f.contains("courier") || f.contains("consolas") || f.contains("mono") || f.contains("console");
                }
                "vanish" if in_rpr && on(&a) => {
                    style.color = Some([140, 140, 140]);
                    style.italic = true;
                    cx.hidden = true;
                }
                "ins" if !in_rpr => {
                    in_ins = true;
                    cx.tracked = true;
                }
                "del" if !in_rpr => {
                    in_del = true;
                    cx.tracked = true;
                }
                "t" | "delText" if !empty => in_t = true,
                "tab" if !in_ppr => push_span(&mut para.spans, "    ", &style),
                "br" => {
                    if attr(&a, "type") == Some("page") {
                        page_after = true;
                    } else {
                        push_span(&mut para.spans, "\n", &style);
                    }
                }
                "cr" => push_span(&mut para.spans, "\n", &style),
                "noBreakHyphen" => push_span(&mut para.spans, "-", &style),
                "drawing" | "pict" | "object" => cx.images += 1,
                "tbl" => tables.push(Tbl::default()),
                "tr" => {
                    if let Some(t) = tables.last_mut() {
                        t.row = Vec::new();
                    }
                }
                "tc" => {
                    if let Some(t) = tables.last_mut() {
                        t.cell = Vec::new();
                    }
                }
                _ => {}
            },
            Ev::Close(n) => match n.as_str() {
                "pPr" => in_ppr = false,
                "rPr" => in_rpr = false,
                "t" | "delText" => in_t = false,
                "ins" if !in_rpr => in_ins = false,
                "del" if !in_rpr => in_del = false,
                "p" => {
                    if let Some(id) = numid.take() {
                        para.bullet = list_label(cx, &id, lvl);
                        para.indent = ind.unwrap_or(lvl as f32 * 18.0 + 18.0);
                    } else if let Some(i) = ind {
                        para.indent = i;
                    }
                    finish(&mut para, &mut blocks, &mut tables, &mut page_after);
                }
                "tc" => {
                    if let Some(t) = tables.last_mut() {
                        let c = std::mem::take(&mut t.cell);
                        t.row.push(c);
                    }
                }
                "tr" => {
                    if let Some(t) = tables.last_mut() {
                        let r = std::mem::take(&mut t.row);
                        t.rows.push(r);
                    }
                }
                "tbl" => {
                    if let Some(t) = tables.pop() {
                        match tables.last_mut() {
                            None => blocks.push(Block::Table(t.rows)),
                            Some(parent) => {
                                for r in t.rows {
                                    let line: Vec<String> = r.iter().map(|c| c.iter().map(Para::text).collect::<Vec<_>>().join(" ")).collect();
                                    parent.cell.push(Para::plain(&line.join(" | ")));
                                }
                            }
                        }
                    }
                }
                _ => {}
            },
            Ev::Text(t) => {
                if in_t {
                    let mut st = style.clone();
                    if in_del {
                        st.strike = true;
                        st.color = Some([200, 40, 40]);
                    } else if in_ins {
                        st.underline = true;
                        st.color = Some([30, 90, 200]);
                    }
                    push_span(&mut para.spans, &t, &st);
                }
            }
        }
    }
    blocks
}

fn docx(data: &[u8], entries: &[ZipEntry]) -> Native {
    let mut cx = DocxCtx::default();
    let mut notes = Vec::new();
    if let Some(x) = zip_text(data, entries, "word/styles.xml") {
        docx_styles(&x, &mut cx);
    }
    if let Some(x) = zip_text(data, entries, "word/numbering.xml") {
        docx_numbering(&x, &mut cx);
    }
    let mut sections = Vec::new();
    let body = zip_text(data, entries, "word/document.xml").map(|x| docx_blocks(&x, &mut cx)).unwrap_or_default();
    sections.push(Section { title: "Document".into(), blocks: body });
    let mut named: Vec<&ZipEntry> = entries.iter().filter(|e| !e.is_dir()).collect();
    named.sort_by(|a, b| a.name.cmp(&b.name));
    for e in named {
        let lower = e.name.to_ascii_lowercase();
        let title = if lower.starts_with("word/header") && lower.ends_with(".xml") {
            "Header"
        } else if lower.starts_with("word/footer") && lower.ends_with(".xml") {
            "Footer"
        } else if lower == "word/footnotes.xml" {
            "Footnotes"
        } else if lower == "word/endnotes.xml" {
            "Endnotes"
        } else {
            continue;
        };
        if let Some(x) = zip_text(data, entries, &e.name) {
            let blocks = docx_blocks(&x, &mut cx);
            if has_text(&blocks) {
                let file = e.name.rsplit('/').next().unwrap_or(&e.name);
                sections.push(Section { title: if title == "Footnotes" || title == "Endnotes" { title.into() } else { format!("{title} ({file})") }, blocks });
            }
        }
    }
    if let Some(x) = zip_text(data, entries, "word/comments.xml") {
        let mut blocks = Vec::new();
        for chunk in x.split("<w:comment ").skip(1) {
            let head = chunk.split('>').next().unwrap_or("");
            let get = |k: &str| head.split(&format!("{k}=\"")).nth(1).and_then(|s| s.split('"').next()).unwrap_or("").to_string();
            let mut p = Para::default();
            push_span(&mut p.spans, &format!("{} ({}):", get("w:author"), get("w:date")), &Style { bold: true, ..Style::default() });
            blocks.push(Block::Para(p));
            blocks.extend(docx_blocks(chunk, &mut cx));
            blocks.push(Block::Para(Para::default()));
        }
        if has_text(&blocks) {
            sections.push(Section { title: "Comments".into(), blocks });
        }
    }
    let mut props = Vec::new();
    if let Some(x) = zip_text(data, entries, "docProps/core.xml") {
        props.extend(property_lines(&x, &[("title", "Title"), ("subject", "Subject"), ("creator", "Author"), ("lastModifiedBy", "Last saved by"), ("created", "Created"), ("modified", "Modified"), ("keywords", "Keywords"), ("description", "Comments"), ("revision", "Revision")]));
    }
    if let Some(x) = zip_text(data, entries, "docProps/app.xml") {
        props.extend(property_lines(&x, &[("Application", "Program"), ("Company", "Company"), ("TotalTime", "Editing time (minutes)"), ("Pages", "Pages"), ("Words", "Words")]));
    }
    if !props.is_empty() {
        sections.push(Section { title: "Properties".into(), blocks: props.into_iter().map(Block::Para).collect() });
    }
    if cx.tracked {
        notes.push("Tracked changes: deletions are struck through in red, insertions underlined in blue.".into());
    }
    if cx.hidden {
        notes.push("Hidden text is shown in grey italics.".into());
    }
    if cx.images > 0 {
        notes.push(format!("{} picture(s) or drawing(s) are not drawn.", cx.images));
    }
    package_flags(entries, &mut notes);
    external_links(data, entries, &mut notes);
    Native { kind: "Word document", sections, notes, paper: None }
}

// ---------------------------------------------------------------- RTF

#[derive(Clone, Copy, PartialEq)]
enum Dest {
    Text,
    Skip,
    Fonts,
    Colors,
    /// The data of a picture: hex digits to collect.
    Pict,
}

#[derive(Clone)]
struct RSt {
    st: Style,
    align: Align,
    indent: f32,
    dest: Dest,
    uc: usize,
}

#[derive(Default)]
struct RtfOut {
    blocks: Vec<Block>,
    rows: Vec<Vec<Vec<Para>>>,
    row: Vec<Vec<Para>>,
    cell: Vec<Para>,
    cur: Vec<Span>,
    in_tbl: bool,
    pictures: usize,
    pict: PictBuf,
    /// paperw, paperh, margl, margr, margt, margb in twips.
    paper: [Option<f32>; 6],
}

#[derive(Default)]
struct PictBuf {
    /// 1 PNG, 2 JPEG, 0 anything else (metafiles, bitmaps).
    kind: u8,
    wgoal: f32,
    hgoal: f32,
    wpx: f32,
    hpx: f32,
    sx: f32,
    sy: f32,
    hex: Vec<u8>,
}

/// Width and height in pixels of a PNG or JPEG.
fn image_size(b: &[u8]) -> Option<(u32, u32)> {
    if b.starts_with(&[0x89, b'P', b'N', b'G']) && b.len() >= 24 {
        return Some((u32::from_be_bytes(b[16..20].try_into().ok()?), u32::from_be_bytes(b[20..24].try_into().ok()?)));
    }
    if b.starts_with(&[0xFF, 0xD8]) {
        let mut i = 2;
        while i + 9 < b.len() {
            if b[i] != 0xFF {
                i += 1;
                continue;
            }
            let m = b[i + 1];
            if (0xC0..=0xCF).contains(&m) && !matches!(m, 0xC4 | 0xC8 | 0xCC) {
                return Some((u16::from_be_bytes([b[i + 7], b[i + 8]]) as u32, u16::from_be_bytes([b[i + 5], b[i + 6]]) as u32));
            }
            if m == 0xD8 || m == 0x01 || (0xD0..=0xD7).contains(&m) || m == 0xFF {
                i += if m == 0xFF { 1 } else { 2 };
                continue;
            }
            i += 2 + u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
        }
    }
    None
}

fn is_serif_name(n: &str) -> bool {
    let n = n.to_lowercase();
    ["times", "georgia", "garamond", "palatino", "cambria", "book antiqua", "century", "minion", "serif"].iter().any(|w| n.contains(w)) && !n.contains("sans")
}

fn finish_pict(out: &mut RtfOut, st: &RSt) {
    let p = std::mem::take(&mut out.pict);
    let hex = p.hex;
    let bytes: Vec<u8> = hex.chunks(2).filter(|c| c.len() == 2).filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect();
    let ok = match p.kind {
        1 => bytes.starts_with(&[0x89, b'P', b'N', b'G']),
        2 => bytes.starts_with(&[0xFF, 0xD8]),
        _ => false,
    };
    if !ok {
        out.pictures += 1;
        return;
    }
    let (iw, ih) = image_size(&bytes).unwrap_or((200, 150));
    let (mut w, mut h) = (
        if p.wgoal > 0.0 { p.wgoal / 20.0 } else if p.wpx > 0.0 { p.wpx * 0.75 } else { iw as f32 * 0.75 },
        if p.hgoal > 0.0 { p.hgoal / 20.0 } else if p.hpx > 0.0 { p.hpx * 0.75 } else { ih as f32 * 0.75 },
    );
    if p.sx > 0.0 && p.sx != 100.0 {
        w *= p.sx / 100.0;
    }
    if p.sy > 0.0 && p.sy != 100.0 {
        h *= p.sy / 100.0;
    }
    if !out.cur.is_empty() {
        out.end_para(st);
    }
    out.blocks.push(Block::Image(Pic { bytes, w: w.max(1.0), h: h.max(1.0) }));
}

impl RtfOut {
    fn para(&mut self, s: &RSt) -> Para {
        Para { spans: std::mem::take(&mut self.cur), align: s.align, heading: 0, bullet: None, indent: s.indent }
    }
    fn flush_table(&mut self) {
        if !self.rows.is_empty() {
            let t = std::mem::take(&mut self.rows);
            self.blocks.push(Block::Table(t));
        }
    }
    fn end_para(&mut self, s: &RSt) {
        let p = self.para(s);
        if self.in_tbl {
            self.cell.push(p);
        } else {
            self.flush_table();
            self.blocks.push(Block::Para(p));
        }
    }
    fn end_cell(&mut self, s: &RSt) {
        if !self.cur.is_empty() {
            let p = self.para(s);
            self.cell.push(p);
        }
        let c = std::mem::take(&mut self.cell);
        self.row.push(c);
        self.in_tbl = true;
    }
    fn end_row(&mut self) {
        if !self.row.is_empty() {
            let r = std::mem::take(&mut self.row);
            self.rows.push(r);
        }
        self.in_tbl = false;
    }
}

/// An RTF file as formatted paragraphs and tables.
pub fn rtf(data: &[u8]) -> Native {
    let b = data;
    let mut out = RtfOut::default();
    let base = RSt { st: Style::default(), align: Align::Left, indent: 0.0, dest: Dest::Text, uc: 1 };
    let mut stack: Vec<RSt> = vec![base.clone()];
    let mut colors: Vec<Option<[u8; 3]>> = Vec::new();
    let mut cur_color: [Option<u8>; 3] = [None; 3];
    let mut fonts: HashMap<i32, (bool, String)> = HashMap::new();
    let mut cur_font = 0i32;
    let mut romans: Vec<i32> = Vec::new();
    let mut deff = 0i32;
    let (mut group_start, mut star) = (false, false);
    let mut skip_chars = 0usize;
    let mut i = 0;
    let emit = |out: &mut RtfOut, s: &RSt, ch: &str, fonts: &mut HashMap<i32, (bool, String)>, cur_font: i32, colors: &mut Vec<Option<[u8; 3]>>, cur_color: &mut [Option<u8>; 3]| match s.dest {
        Dest::Text => push_span(&mut out.cur, ch, &s.st),
        Dest::Fonts => {
            if ch == ";" {
                let e = fonts.entry(cur_font).or_default();
                let n = e.1.to_lowercase();
                e.0 = n.contains("courier") || n.contains("consolas") || n.contains("mono") || n.contains("console");
            } else {
                fonts.entry(cur_font).or_default().1.push_str(ch);
            }
        }
        Dest::Colors => {
            if ch == ";" {
                let c = if cur_color.iter().all(Option::is_none) { None } else { Some([cur_color[0].unwrap_or(0), cur_color[1].unwrap_or(0), cur_color[2].unwrap_or(0)]) };
                colors.push(c);
                *cur_color = [None; 3];
            }
        }
        Dest::Pict => out.pict.hex.extend(ch.bytes().filter(u8::is_ascii_hexdigit)),
        Dest::Skip => {}
    };
    while i < b.len() {
        let s = stack.last().cloned().unwrap_or_else(|| base.clone());
        match b[i] {
            b'{' => {
                stack.push(s);
                group_start = true;
                star = false;
                i += 1;
            }
            b'}' => {
                if stack.len() > 1 {
                    stack.pop();
                    if s.dest == Dest::Pict && stack.last().map(|t| t.dest) != Some(Dest::Pict) {
                        finish_pict(&mut out, &s);
                    }
                    if s.dest == Dest::Fonts && stack.last().map(|t| t.dest) != Some(Dest::Fonts) {
                        // The default font is known now: text with no font word of its own uses it.
                        let mono = fonts.get(&deff).map(|f| f.0).unwrap_or(false);
                        let serif = fonts.get(&deff).map(|f| is_serif_name(&f.1) || romans.contains(&deff)).unwrap_or(false);
                        for e in stack.iter_mut() {
                            e.st.mono = mono;
                            e.st.serif = serif;
                        }
                    }
                }
                i += 1;
            }
            b'\\' => {
                i += 1;
                let Some(&c) = b.get(i) else { break };
                match c {
                    b'\\' | b'{' | b'}' => {
                        if skip_chars > 0 {
                            skip_chars -= 1;
                        } else {
                            emit(&mut out, &s, &(c as char).to_string(), &mut fonts, cur_font, &mut colors, &mut cur_color);
                        }
                        i += 1;
                    }
                    b'\'' => {
                        let h = std::str::from_utf8(b.get(i + 1..i + 3).unwrap_or(b"")).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
                        if skip_chars > 0 {
                            skip_chars -= 1;
                        } else if let Some(h) = h {
                            emit(&mut out, &s, &cp1252_char(h).to_string(), &mut fonts, cur_font, &mut colors, &mut cur_color);
                        }
                        i += 3;
                    }
                    b'*' => {
                        star = true;
                        i += 1;
                    }
                    b'~' => {
                        emit(&mut out, &s, "\u{a0}", &mut fonts, cur_font, &mut colors, &mut cur_color);
                        i += 1;
                    }
                    b'_' => {
                        emit(&mut out, &s, "-", &mut fonts, cur_font, &mut colors, &mut cur_color);
                        i += 1;
                    }
                    b'\r' | b'\n' => {
                        if s.dest == Dest::Text {
                            out.end_para(&s);
                        }
                        i += 1;
                    }
                    c if c.is_ascii_alphabetic() => {
                        let start = i;
                        while i < b.len() && b[i].is_ascii_alphabetic() {
                            i += 1;
                        }
                        let word = std::str::from_utf8(&b[start..i]).unwrap_or("");
                        let ns = i;
                        if i < b.len() && (b[i] == b'-' || b[i].is_ascii_digit()) {
                            i += 1;
                            while i < b.len() && b[i].is_ascii_digit() {
                                i += 1;
                            }
                        }
                        let num: Option<i32> = std::str::from_utf8(&b[ns..i]).ok().and_then(|n| n.parse().ok());
                        if i < b.len() && b[i] == b' ' {
                            i += 1;
                        }
                        let top = stack.last_mut().unwrap();
                        if group_start || star {
                            let skip_words = ["stylesheet", "info", "header", "headerl", "headerr", "headerf", "footer", "footerl", "footerr", "footerf", "footnote", "object", "themedata", "colorschememapping", "latentstyles", "listtable", "listoverridetable", "rsidtbl", "generator", "fldinst", "datastore", "xmlnstbl", "pgdsctbl", "revtbl", "private", "mmathPr", "wgrffmtfilter", "userprops", "bkmkstart", "bkmkend", "nonshppict"];
                            if word == "fonttbl" {
                                top.dest = Dest::Fonts;
                            } else if word == "colortbl" {
                                top.dest = Dest::Colors;
                            } else if word == "shppict" {
                                // Word's wrapper around the picture it can draw itself; its metafile twin is skipped.
                            } else if star || skip_words.contains(&word) {
                                top.dest = Dest::Skip;
                            }
                        }
                        group_start = false;
                        star = false;
                        let n = num.unwrap_or(0);
                        match top.dest {
                            Dest::Skip => {}
                            Dest::Fonts => {
                                match word {
                                    "f" => cur_font = n,
                                    "froman" => romans.push(cur_font),
                                    _ => {}
                                }
                            }
                            Dest::Pict => match word {
                                "pngblip" => out.pict.kind = 1,
                                "jpegblip" => out.pict.kind = 2,
                                "picwgoal" => out.pict.wgoal = n as f32,
                                "pichgoal" => out.pict.hgoal = n as f32,
                                "picw" => out.pict.wpx = n as f32,
                                "pich" => out.pict.hpx = n as f32,
                                "picscalex" => out.pict.sx = n as f32,
                                "picscaley" => out.pict.sy = n as f32,
                                _ => {}
                            },
                            Dest::Colors => match word {
                                "red" => cur_color[0] = Some(n.clamp(0, 255) as u8),
                                "green" => cur_color[1] = Some(n.clamp(0, 255) as u8),
                                "blue" => cur_color[2] = Some(n.clamp(0, 255) as u8),
                                _ => {}
                            },
                            Dest::Text => {
                                let on = num != Some(0);
                                match word {
                                    "b" => top.st.bold = on,
                                    "i" => top.st.italic = on,
                                    "ul" | "uld" | "uldb" | "ulw" | "ulth" => top.st.underline = on,
                                    "ulnone" => top.st.underline = false,
                                    "strike" | "striked" => top.st.strike = on,
                                    "super" => {
                                        top.st.sup = true;
                                        top.st.sub = false;
                                    }
                                    "sub" => {
                                        top.st.sub = true;
                                        top.st.sup = false;
                                    }
                                    "nosupersub" => {
                                        top.st.sup = false;
                                        top.st.sub = false;
                                    }
                                    "fs" => top.st.size = Some(n as f32 / 2.0),
                                    "cf" => top.st.color = if n > 0 { colors.get(n as usize).copied().flatten() } else { None },
                                    "cb" | "highlight" => top.st.bg = if n > 0 { colors.get(n as usize).copied().flatten() } else { None },
                                    "f" => {
                                        top.st.mono = fonts.get(&n).map(|f| f.0).unwrap_or(false);
                                        top.st.serif = fonts.get(&n).map(|f| is_serif_name(&f.1) || romans.contains(&n)).unwrap_or(false);
                                    }
                                    "deff" => deff = n,
                                    "paperw" => out.paper[0] = Some(n as f32),
                                    "paperh" => out.paper[1] = Some(n as f32),
                                    "margl" => out.paper[2] = Some(n as f32),
                                    "margr" => out.paper[3] = Some(n as f32),
                                    "margt" => out.paper[4] = Some(n as f32),
                                    "margb" => out.paper[5] = Some(n as f32),
                                    "plain" => {
                                        top.st = Style::default();
                                        top.st.mono = fonts.get(&deff).map(|f| f.0).unwrap_or(false);
                                        top.st.serif = fonts.get(&deff).map(|f| is_serif_name(&f.1) || romans.contains(&deff)).unwrap_or(false);
                                    }
                                    "pard" => {
                                        top.align = Align::Left;
                                        top.indent = 0.0;
                                    }
                                    "ql" => top.align = Align::Left,
                                    "qc" => top.align = Align::Center,
                                    "qr" => top.align = Align::Right,
                                    "qj" => top.align = Align::Justify,
                                    "li" => top.indent = n.max(0) as f32 / 20.0,
                                    "uc" => top.uc = n.max(0) as usize,
                                    "par" | "sect" => {
                                        let s2 = top.clone();
                                        out.end_para(&s2);
                                    }
                                    "page" => {
                                        let s2 = top.clone();
                                        if !out.cur.is_empty() {
                                            out.end_para(&s2);
                                        }
                                        out.flush_table();
                                        out.blocks.push(Block::Rule);
                                    }
                                    "line" => push_span(&mut out.cur, "\n", &top.st.clone()),
                                    "tab" => push_span(&mut out.cur, "    ", &top.st.clone()),
                                    "cell" => {
                                        let s2 = top.clone();
                                        out.end_cell(&s2);
                                    }
                                    "row" => out.end_row(),
                                    "trowd" | "intbl" => out.in_tbl = true,
                                    "pict" => {
                                        if out.in_tbl {
                                            out.pictures += 1;
                                            top.dest = Dest::Skip;
                                        } else {
                                            out.pict = PictBuf::default();
                                            top.dest = Dest::Pict;
                                        }
                                    }
                                    "u" => {
                                        let cp = if n < 0 { (n + 65536) as u32 } else { n as u32 };
                                        let st = top.st.clone();
                                        let uc = top.uc;
                                        push_span(&mut out.cur, &char::from_u32(cp).unwrap_or('\u{fffd}').to_string(), &st);
                                        skip_chars = uc;
                                    }
                                    "emdash" => push_span(&mut out.cur, "\u{2014}", &top.st.clone()),
                                    "endash" => push_span(&mut out.cur, "\u{2013}", &top.st.clone()),
                                    "bullet" => push_span(&mut out.cur, "\u{2022}", &top.st.clone()),
                                    "lquote" => push_span(&mut out.cur, "\u{2018}", &top.st.clone()),
                                    "rquote" => push_span(&mut out.cur, "\u{2019}", &top.st.clone()),
                                    "ldblquote" => push_span(&mut out.cur, "\u{201c}", &top.st.clone()),
                                    "rdblquote" => push_span(&mut out.cur, "\u{201d}", &top.st.clone()),
                                    _ => {}
                                }
                            }
                        }
                    }
                    _ => i += 1,
                }
            }
            b'\r' | b'\n' => i += 1,
            c => {
                group_start = false;
                if skip_chars > 0 {
                    skip_chars -= 1;
                } else if c >= 0x80 {
                    emit(&mut out, &s, &cp1252_char(c).to_string(), &mut fonts, cur_font, &mut colors, &mut cur_color);
                } else {
                    // Runs of ordinary characters are taken together.
                    let start = i;
                    while i + 1 < b.len() && !matches!(b[i + 1], b'{' | b'}' | b'\\' | b'\r' | b'\n') && b[i + 1] < 0x80 && skip_chars == 0 && matches!(s.dest, Dest::Text | Dest::Pict) {
                        i += 1;
                    }
                    let run = String::from_utf8_lossy(&b[start..=i]).into_owned();
                    if s.dest == Dest::Text {
                        push_span(&mut out.cur, &run, &s.st);
                    } else if s.dest == Dest::Pict {
                        out.pict.hex.extend(run.bytes().filter(u8::is_ascii_hexdigit));
                    } else {
                        for ch in run.chars() {
                            emit(&mut out, &s, &ch.to_string(), &mut fonts, cur_font, &mut colors, &mut cur_color);
                        }
                    }
                }
                i += 1;
            }
        }
    }
    let last = stack.last().cloned().unwrap_or(base);
    if !out.cur.is_empty() {
        out.end_para(&last);
    }
    out.flush_table();
    let mut notes = Vec::new();
    if out.pictures > 0 {
        notes.push(format!("{} picture(s) are not drawn (only PNG and JPEG pictures outside tables are; metafiles and bitmaps are not).", out.pictures));
    }
    let paper = out.paper[0].zip(out.paper[1]).filter(|(w, h)| *w > 2000.0 && *h > 2000.0).map(|(w, h)| {
        let m = |i: usize, d: f32| out.paper[i].unwrap_or(d).max(0.0) / 20.0;
        Paper { w: w / 20.0, h: h / 20.0, left: m(2, 1800.0), right: m(3, 1800.0), top: m(4, 1440.0), bottom: m(5, 1440.0) }
    });
    Native { kind: "Rich Text document", sections: vec![Section { title: "Document".into(), blocks: out.blocks }], notes, paper }
}

// ---------------------------------------------------------------- Excel (xlsx)

fn col_index(r: &str) -> usize {
    let mut n = 0usize;
    for c in r.chars().take_while(|c| c.is_ascii_alphabetic()) {
        n = n * 26 + (c.to_ascii_uppercase() as usize - 'A' as usize + 1);
    }
    n.saturating_sub(1)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// An Excel serial date as text: the date, the time, or both.
pub fn excel_date(serial: f64, date1904: bool) -> String {
    if !serial.is_finite() || serial < 0.0 {
        return serial.to_string();
    }
    let days = serial.floor();
    let secs = ((serial - days) * 86_400.0).round() as i64;
    let (days, secs) = if secs >= 86_400 { (days as i64 + 1, 0) } else { (days as i64, secs) };
    let time = format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60);
    if days == 0 {
        return time;
    }
    // Day 25569 is 1970-01-01 in the 1900 system (which counts a 29 February 1900 that never was); 1904 starts 1462 days later.
    let unix_days = days - if date1904 { 24_107 } else { 25_569 };
    let (y, m, d) = civil_from_days(unix_days);
    if secs == 0 {
        format!("{y:04}-{m:02}-{d:02}")
    } else {
        format!("{y:04}-{m:02}-{d:02} {time}")
    }
}

fn is_date_format(id: u32, code: Option<&str>) -> bool {
    if let Some(code) = code {
        let mut plain = String::new();
        let (mut quoted, mut bracket) = (false, false);
        for c in code.chars() {
            match c {
                '"' => quoted = !quoted,
                '[' if !quoted => bracket = true,
                ']' if !quoted => bracket = false,
                c if !quoted && !bracket => plain.push(c.to_ascii_lowercase()),
                _ => {}
            }
        }
        return plain.contains(['y', 'd', 'h', 's']) || plain.contains("mmm");
    }
    matches!(id, 14..=22 | 27..=36 | 45..=47 | 50..=58)
}

fn number_text(v: &str) -> String {
    if v.len() <= 14 {
        return v.to_string();
    }
    match v.parse::<f64>() {
        Ok(x) if x.is_finite() => {
            let s = format!("{x:.10}");
            let s = s.trim_end_matches('0').trim_end_matches('.');
            if s.is_empty() || s == "-" { "0".into() } else { s.to_string() }
        }
        _ => v.to_string(),
    }
}

fn xlsx(data: &[u8], entries: &[ZipEntry]) -> Native {
    let mut notes = Vec::new();
    let strings: Vec<String> = zip_text(data, entries, "xl/sharedStrings.xml")
        .map(|x| {
            let (mut out, mut cur, mut in_si, mut in_t, mut in_ph) = (Vec::new(), String::new(), false, false, false);
            for e in xml_events(&x) {
                match e {
                    Ev::Open(n, _, false) if n == "si" => {
                        in_si = true;
                        cur.clear();
                    }
                    Ev::Open(n, _, empty) if n == "si" && empty => out.push(String::new()),
                    Ev::Open(n, _, false) if n == "rPh" => in_ph = true,
                    Ev::Open(n, _, false) if n == "t" => in_t = true,
                    Ev::Close(n) if n == "t" => in_t = false,
                    Ev::Close(n) if n == "rPh" => in_ph = false,
                    Ev::Close(n) if n == "si" => {
                        in_si = false;
                        out.push(std::mem::take(&mut cur));
                    }
                    Ev::Text(t) if in_si && in_t && !in_ph => cur.push_str(&t),
                    _ => {}
                }
            }
            out
        })
        .unwrap_or_default();
    // Which cell formats are dates.
    let mut custom: HashMap<u32, String> = HashMap::new();
    let mut xf_date: Vec<bool> = Vec::new();
    if let Some(x) = zip_text(data, entries, "xl/styles.xml") {
        let mut in_xfs = false;
        let mut ids: Vec<u32> = Vec::new();
        for e in xml_events(&x) {
            match e {
                Ev::Open(n, a, _) if n == "numFmt" => {
                    if let (Some(id), Some(code)) = (attr(&a, "numFmtId").and_then(|v| v.parse().ok()), attr(&a, "formatCode")) {
                        custom.insert(id, code.to_string());
                    }
                }
                Ev::Open(n, _, false) if n == "cellXfs" => in_xfs = true,
                Ev::Close(n) if n == "cellXfs" => in_xfs = false,
                Ev::Open(n, a, _) if n == "xf" && in_xfs => ids.push(attr(&a, "numFmtId").and_then(|v| v.parse().ok()).unwrap_or(0)),
                _ => {}
            }
        }
        xf_date = ids.iter().map(|id| is_date_format(*id, custom.get(id).map(String::as_str))).collect();
    }
    let wb = zip_text(data, entries, "xl/workbook.xml").unwrap_or_default();
    let date1904 = wb.contains("date1904=\"1\"") || wb.contains("date1904=\"true\"");
    let mut rels: HashMap<String, String> = HashMap::new();
    if let Some(x) = zip_text(data, entries, "xl/_rels/workbook.xml.rels") {
        for e in xml_events(&x) {
            if let Ev::Open(n, a, _) = e {
                if n == "Relationship" {
                    if let (Some(id), Some(t)) = (attr(&a, "Id"), attr(&a, "Target")) {
                        let path = t.strip_prefix('/').map(str::to_string).unwrap_or_else(|| format!("xl/{t}"));
                        rels.insert(id.to_string(), path);
                    }
                }
            }
        }
    }
    let mut sections = Vec::new();
    let mut hidden_sheets = 0;
    let mut formulas = 0usize;
    for e in xml_events(&wb) {
        let Ev::Open(n, a, _) = e else { continue };
        if n != "sheet" {
            continue;
        }
        let name = attr(&a, "name").unwrap_or("Sheet").to_string();
        let state = attr(&a, "state").unwrap_or("visible");
        let Some(path) = attr(&a, "id").and_then(|id| rels.get(id)) else { continue };
        let Some(xml) = zip_text(data, entries, path) else { continue };
        let mut grid = Grid::default();
        let mut hidden_cols: Vec<bool> = Vec::new();
        let (mut row_hidden, mut row_num) = (false, 0u32);
        let mut row: Option<GridRow> = None;
        let (mut ctype, mut cstyle, mut cref) = (String::new(), 0usize, String::new());
        let (mut cv, mut cf, mut ct) = (String::new(), String::new(), String::new());
        let (mut in_v, mut in_f, mut in_t, mut in_c) = (false, false, false, false);
        let mut truncated = false;
        for ev in xml_events(&xml) {
            match ev {
                Ev::Open(n, a, empty) => match n.as_str() {
                    "col" => {
                        let (lo, hi): (usize, usize) = (attr(&a, "min").and_then(|v| v.parse().ok()).unwrap_or(1), attr(&a, "max").and_then(|v| v.parse().ok()).unwrap_or(1));
                        if matches!(attr(&a, "hidden"), Some("1" | "true")) {
                            for c in lo.saturating_sub(1)..hi.min(256) {
                                if hidden_cols.len() <= c {
                                    hidden_cols.resize(c + 1, false);
                                }
                                hidden_cols[c] = true;
                            }
                        }
                    }
                    "row" => {
                        row_num = attr(&a, "r").and_then(|v| v.parse().ok()).unwrap_or(row_num + 1);
                        row_hidden = matches!(attr(&a, "hidden"), Some("1" | "true"));
                        if grid.rows.len() >= 20_000 {
                            truncated = true;
                        } else if !empty {
                            row = Some(GridRow { num: row_num, hidden: row_hidden, cells: Vec::new() });
                        }
                    }
                    "c" if !empty => {
                        in_c = true;
                        ctype = attr(&a, "t").unwrap_or("n").to_string();
                        cstyle = attr(&a, "s").and_then(|v| v.parse().ok()).unwrap_or(0);
                        cref = attr(&a, "r").unwrap_or("").to_string();
                        cv.clear();
                        cf.clear();
                        ct.clear();
                    }
                    "v" if in_c && !empty => in_v = true,
                    "f" if in_c && !empty => in_f = true,
                    "t" if in_c && !empty => in_t = true,
                    _ => {}
                },
                Ev::Close(n) => match n.as_str() {
                    "v" => in_v = false,
                    "f" => in_f = false,
                    "t" => in_t = false,
                    "c" if in_c => {
                        in_c = false;
                        let text = match ctype.as_str() {
                            "s" => cv.trim().parse::<usize>().ok().and_then(|i| strings.get(i).cloned()).unwrap_or_default(),
                            "inlineStr" => ct.clone(),
                            "b" => if cv.trim() == "1" { "TRUE".into() } else { "FALSE".into() },
                            "str" | "e" => cv.clone(),
                            "d" => cv.clone(),
                            _ => match cv.trim().parse::<f64>() {
                                Ok(x) if xf_date.get(cstyle).copied().unwrap_or(false) => excel_date(x, date1904),
                                _ => number_text(cv.trim()),
                            },
                        };
                        if let Some(r) = row.as_mut() {
                            let c = col_index(&cref);
                            if c < 256 {
                                if r.cells.len() <= c {
                                    r.cells.resize(c + 1, GridCell::default());
                                }
                                if !cf.is_empty() {
                                    formulas += 1;
                                }
                                r.cells[c] = GridCell { text, formula: if cf.is_empty() { None } else { Some(cf.clone()) } };
                            }
                        }
                    }
                    "row" => {
                        if let Some(r) = row.take() {
                            grid.cols = grid.cols.max(r.cells.len());
                            grid.rows.push(r);
                        }
                    }
                    _ => {}
                },
                Ev::Text(t) => {
                    if in_v {
                        cv.push_str(&t);
                    } else if in_f {
                        cf.push_str(&t);
                    } else if in_t {
                        ct.push_str(&t);
                    }
                }
            }
        }
        let _ = (row_hidden, row_num);
        hidden_cols.resize(grid.cols.max(hidden_cols.len()), false);
        grid.hidden_cols = hidden_cols;
        let title = match state {
            "hidden" => {
                hidden_sheets += 1;
                format!("{name} (hidden sheet)")
            }
            "veryHidden" => {
                hidden_sheets += 1;
                format!("{name} (very hidden sheet)")
            }
            _ => name,
        };
        if truncated {
            notes.push(format!("Sheet \"{title}\": only the first 20,000 rows are shown."));
        }
        sections.push(Section { title, blocks: vec![Block::Grid(grid)] });
    }
    let mut props = Vec::new();
    if let Some(x) = zip_text(data, entries, "docProps/core.xml") {
        props.extend(property_lines(&x, &[("title", "Title"), ("creator", "Author"), ("lastModifiedBy", "Last saved by"), ("created", "Created"), ("modified", "Modified")]));
    }
    if let Some(x) = zip_text(data, entries, "docProps/app.xml") {
        props.extend(property_lines(&x, &[("Application", "Program"), ("Company", "Company")]));
    }
    if !props.is_empty() {
        sections.push(Section { title: "Properties".into(), blocks: props.into_iter().map(Block::Para).collect() });
    }
    if hidden_sheets > 0 {
        notes.push(format!("{hidden_sheets} hidden sheet(s) are included, marked in their names."));
    }
    if formulas > 0 {
        notes.push(format!("{formulas} cell(s) hold formulas: hover over a cell to see its formula."));
    }
    package_flags(entries, &mut notes);
    external_links(data, entries, &mut notes);
    Native { kind: "Excel workbook", sections, notes, paper: None }
}

// ---------------------------------------------------------------- PDF

fn pdf_doc(data: &[u8]) -> NativeResult {
    match pdf::extract(data, 5000) {
        PdfText::Encrypted => NativeResult::Encrypted,
        PdfText::Invalid => NativeResult::Unsupported,
        PdfText::Pages { pages, notes, .. } => {
            let count = pdf::page_count(data);
            let last = pages.iter().map(|p| p.0).max().unwrap_or(0);
            let total = count.max(last);
            if total == 0 {
                return NativeResult::Unsupported;
            }
            let mut texts = vec![String::new(); total];
            for (num, text) in pages {
                if let Some(t) = texts.get_mut(num - 1) {
                    *t = text;
                }
            }
            let mut n = vec!["Pages are drawn from the file's own page description: text is placed where the file puts it, in a system font of the same kind (embedded fonts are not used). Use \"Text\" for the extracted text.".to_string()];
            n.extend(notes);
            NativeResult::Pdf(NativePdf { pages: total, texts, props: pdf::info(data), notes: n })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::tests::make_zip;

    fn doc(r: NativeResult) -> Native {
        match r {
            NativeResult::Doc(d) => d,
            other => panic!("not a document: {other:?}"),
        }
    }

    fn paras(s: &Section) -> Vec<&Para> {
        s.blocks.iter().filter_map(|b| if let Block::Para(p) = b { Some(p) } else { None }).collect()
    }

    #[test]
    fn rtf_keeps_formatting_and_drops_control_codes() {
        let rtf = br"{\rtf1\ansi\deff0{\fonttbl{\f0 Arial;}{\f1 Courier New;}}{\colortbl;\red255\green0\blue0;}\pard\qc\b Title\b0\par\pard Plain \i italic\i0  and \cf1 red\cf0  caf\'e9 \u8364?\line next{\*\generator Word}\par {\pict\wmetafile8 0102}\f1 code\par}";
        let d = doc(render("a.rtf", rtf));
        let ps = paras(&d.sections[0]);
        assert_eq!(ps[0].text(), "Title");
        assert!(ps[0].spans[0].style.bold);
        assert_eq!(ps[0].align, Align::Center);
        let t = ps[1].text();
        assert!(t.starts_with("Plain italic and red caf\u{e9} \u{20ac}"), "{t:?}");
        assert!(!t.contains('\\') && !t.contains("Word"));
        assert!(ps[1].spans.iter().any(|s| s.style.italic && s.text == "italic"));
        assert!(ps[1].spans.iter().any(|s| s.style.color == Some([255, 0, 0]) && s.text == "red"));
        assert!(ps[2].spans.iter().any(|s| s.style.mono), "Courier New is monospace");
        assert!(d.notes.iter().any(|n| n.contains("picture")));
    }

    #[test]
    fn rtf_pictures_paper_and_fonts() {
        let png = "89504e470d0a1a0a0000000d4948445200000004000000020806000000";
        let rtf = format!(r"{{\rtf1\ansi\deff0\paperw12240\paperh15840\margl1440\margr1440\margt720\margb720{{\fonttbl{{\f0\froman Times New Roman;}}{{\f1\fswiss Arial;}}}}\pard Before\par{{\*\shppict{{\pict\picwgoal2880\pichgoal1440\pngblip {png}00}}}}{{\nonshppict{{\pict\wmetafile8 0102}}}}\pard\plain\f1 After\par}}");
        let d = doc(render("p.rtf", rtf.as_bytes()));
        let p = d.paper.expect("paper");
        assert_eq!((p.w, p.h, p.left, p.top), (612.0, 792.0, 72.0, 36.0));
        let blocks = &d.sections[0].blocks;
        assert_eq!(blocks.len(), 3, "{blocks:?}");
        let Block::Image(pic) = &blocks[1] else { panic!("{:?}", blocks[1]) };
        assert_eq!((pic.w, pic.h), (144.0, 72.0));
        assert!(pic.bytes.starts_with(&[0x89, b'P', b'N', b'G']));
        let Block::Para(first) = &blocks[0] else { panic!() };
        assert!(first.spans[0].style.serif, "the default font is Times New Roman");
        let Block::Para(last) = &blocks[2] else { panic!() };
        assert!(!last.spans[0].style.serif && !last.spans[0].style.mono);
        assert!(!d.notes.iter().any(|n| n.contains("not drawn")), "{:?}", d.notes);
    }

    #[test]
    fn rtf_tables() {
        let rtf = br"{\rtf1\trowd\intbl a\cell b\cell\row\trowd\intbl c\cell d\cell\row\pard after\par}";
        let d = doc(render("t.rtf", rtf));
        match &d.sections[0].blocks[0] {
            Block::Table(t) => {
                assert_eq!(t.len(), 2);
                assert_eq!(t[1][1][0].text(), "d");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(d.sections[0].blocks[1], Block::Para(_)));
    }

    #[test]
    fn docx_paragraphs_lists_tables_and_changes() {
        let body = r#"<?xml version="1.0"?><w:document xmlns:w="x"><w:body>
<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Big</w:t></w:r></w:p>
<w:p><w:pPr><w:jc w:val="center"/></w:pPr><w:r><w:rPr><w:b/><w:color w:val="FF0000"/><w:sz w:val="28"/></w:rPr><w:t>Bold red</w:t></w:r><w:r><w:t xml:space="preserve"> plain &amp; more</w:t></w:r></w:p>
<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>one</w:t></w:r></w:p>
<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>two</w:t></w:r></w:p>
<w:p><w:del><w:r><w:delText>gone</w:delText></w:r></w:del><w:ins><w:r><w:t>new</w:t></w:r></w:ins></w:p>
<w:tbl><w:tr><w:tc><w:p><w:r><w:t>A1</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>B1</w:t></w:r></w:p></w:tc></w:tr></w:tbl>
</w:body></w:document>"#;
        let styles = r#"<w:styles xmlns:w="x"><w:style w:styleId="Heading1"><w:name w:val="heading 1"/></w:style></w:styles>"#;
        let num = r#"<w:numbering xmlns:w="x"><w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:numFmt w:val="decimal"/></w:lvl></w:abstractNum><w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num></w:numbering>"#;
        let core = r#"<cp:coreProperties xmlns:cp="x" xmlns:dc="y"><dc:creator>Pat</dc:creator></cp:coreProperties>"#;
        let zip = make_zip(&[("word/document.xml", body.as_bytes(), false), ("word/styles.xml", styles.as_bytes(), false), ("word/numbering.xml", num.as_bytes(), false), ("docProps/core.xml", core.as_bytes(), false), ("word/vbaProject.bin", b"x", false)]);
        let d = doc(render("a.docx", &zip));
        let ps = paras(&d.sections[0]);
        assert_eq!(ps[0].heading, 1);
        assert_eq!(ps[1].align, Align::Center);
        assert!(ps[1].spans[0].style.bold && ps[1].spans[0].style.size == Some(14.0) && ps[1].spans[0].style.color == Some([255, 0, 0]));
        assert_eq!(ps[1].text(), "Bold red plain & more");
        assert_eq!((ps[2].bullet.as_deref(), ps[3].bullet.as_deref()), (Some("1."), Some("2.")));
        assert!(ps[4].spans[0].style.strike && ps[4].spans[1].style.underline);
        assert!(matches!(&d.sections[0].blocks[5], Block::Table(t) if t[0][1][0].text() == "B1"));
        assert!(d.sections.iter().any(|s| s.title == "Properties"));
        assert!(d.notes.iter().any(|n| n.contains("macro")) && d.notes.iter().any(|n| n.contains("Tracked")));
    }

    #[test]
    fn excel_dates() {
        assert_eq!(excel_date(44_197.0, false), "2021-01-01");
        assert_eq!(excel_date(44_197.5, false), "2021-01-01 12:00:00");
        assert_eq!(excel_date(0.25, false), "06:00:00");
        assert_eq!(excel_date(42_735.0, true), "2021-01-01");
    }

    #[test]
    fn xlsx_grid_with_strings_dates_formulas_and_hidden_sheet() {
        let wb = r#"<workbook xmlns:r="r"><sheets><sheet name="Data" sheetId="1" r:id="rId1"/><sheet name="Secret" sheetId="2" state="hidden" r:id="rId2"/></sheets></workbook>"#;
        let rels = r#"<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>"#;
        let ss = r#"<sst><si><t>Name</t></si><si><r><t>Al</t></r><r><t>ice</t></r></si></sst>"#;
        let styles = r#"<styleSheet><cellXfs count="2"><xf numFmtId="0"/><xf numFmtId="14"/></cellXfs></styleSheet>"#;
        let s1 = r#"<worksheet><cols><col min="2" max="2" hidden="1"/></cols><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="3" hidden="1"><c r="A3" s="1"><v>44197</v></c><c r="C3"><f>1+2</f><v>3</v></c></row></sheetData></worksheet>"#;
        let s2 = r#"<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>hush</t></is></c></row></sheetData></worksheet>"#;
        let zip = make_zip(&[("xl/workbook.xml", wb.as_bytes(), false), ("xl/_rels/workbook.xml.rels", rels.as_bytes(), false), ("xl/sharedStrings.xml", ss.as_bytes(), false), ("xl/styles.xml", styles.as_bytes(), false), ("xl/worksheets/sheet1.xml", s1.as_bytes(), false), ("xl/worksheets/sheet2.xml", s2.as_bytes(), false)]);
        let d = doc(render("a.xlsx", &zip));
        assert_eq!(d.sections[0].title, "Data");
        let Block::Grid(g) = &d.sections[0].blocks[0] else { panic!() };
        assert_eq!(g.rows[0].cells[1].text, "Alice");
        assert_eq!(g.rows[1].num, 3);
        assert!(g.rows[1].hidden);
        assert_eq!(g.rows[1].cells[0].text, "2021-01-01");
        assert_eq!(g.rows[1].cells[2].formula.as_deref(), Some("1+2"));
        assert!(g.hidden_cols[1]);
        assert_eq!(d.sections[1].title, "Secret (hidden sheet)");
        assert!(d.notes.iter().any(|n| n.contains("hidden sheet")));
    }

    #[test]
    fn other_files_have_no_native_view() {
        assert_eq!(render("a.bin", b"\x00\x01\x02 plain bytes"), NativeResult::Unsupported);
        assert_eq!(render("a.zip", &make_zip(&[("x.txt", b"hi", false)])), NativeResult::Unsupported);
    }
}
