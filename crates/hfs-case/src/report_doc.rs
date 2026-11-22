//! The report as a list of blocks, and what turns the list into a file: HTML (the master copy, self-contained),
//! DOCX (written directly: a zip of XML parts, nothing to install) and PDF (the HTML printed by the browser that is
//! already on the machine). One model, three outputs, so the three cannot disagree about what the report says.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::report::esc;
use crate::{other, Result};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Style {
    Plain,
    Good,
    Warn,
    Mono,
}

/// A piece of text with one style.
#[derive(Debug, Clone)]
pub struct Span(pub Style, pub String);

pub fn plain(s: impl Into<String>) -> Span {
    Span(Style::Plain, s.into())
}

pub fn mono(s: impl Into<String>) -> Span {
    Span(Style::Mono, s.into())
}

pub fn good(s: impl Into<String>) -> Span {
    Span(Style::Good, s.into())
}

pub fn warn(s: impl Into<String>) -> Span {
    Span(Style::Warn, s.into())
}

/// One bookmark: a picture, a flag, the path, what the examiner said, an excerpt, facts and metadata.
#[derive(Debug, Clone, Default)]
pub struct Item {
    pub jpeg: Option<Vec<u8>>,
    /// Flag name and colour.
    pub flag: Option<(String, (u8, u8, u8))>,
    pub path: String,
    pub deleted: bool,
    pub comment: String,
    /// Label and text of an excerpt (selected text, metadata, keyword context).
    pub excerpt: Option<(String, String)>,
    /// Label, value, value in a fixed-width font.
    pub facts: Vec<(String, String, bool)>,
    /// Group, key, value.
    pub metadata: Vec<(String, String, String)>,
}

#[derive(Debug, Clone)]
pub enum Block {
    Title(String),
    /// The grey line under the title (or under a heading).
    Meta(Vec<Span>),
    Para(Vec<Span>),
    /// The examiner's own text, line breaks kept.
    Notes(String),
    H2(String),
    /// Third-level heading with an optional grey remark after it.
    H3(String, String),
    /// Two columns: label and value.
    Facts(Vec<(String, Vec<Span>)>),
    Table(Vec<String>, Vec<Vec<String>>),
    Item(Item),
    Footer(String),
}

pub struct Doc {
    pub title: String,
    pub blocks: Vec<Block>,
}

// ------------------------------------------------------------------------------------------------ HTML

const CSS: &str = ".flag{color:#fff;border-radius:9px;padding:1px 9px;font-size:12px}.excerpt{background:#f3f4f7;border:1px solid #d9dce3;border-radius:4px;padding:6px 8px;margin:4px 0;white-space:pre-wrap;word-break:break-word;font:12px/1.4 Consolas,monospace}body{font:14px/1.45 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#1d2330;max-width:1100px;margin:24px auto;padding:0 18px}\
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:30px 0 8px;border-bottom:2px solid #31497a;padding-bottom:3px;color:#31497a}\
h3{font-size:15px;margin:18px 0 6px}table{border-collapse:collapse;width:100%;margin:6px 0 12px;font-size:13px}\
th,td{border:1px solid #cdd3df;padding:4px 7px;text-align:left;vertical-align:top}th{background:#eef1f7}\
.meta{color:#566;font-size:13px}.warn{color:#a4331c;font-weight:600}.good{color:#1f7a3a;font-weight:600}.mono{font-family:Consolas,Menlo,monospace;font-size:12px;word-break:break-all}\
.item{border:1px solid #cdd3df;border-radius:6px;padding:10px;margin:10px 0;display:flex;gap:12px;page-break-inside:avoid}\
.item img{max-width:160px;max-height:160px;object-fit:contain;border:1px solid #ccd;background:#f6f7fa;align-self:flex-start}\
.item .body{flex:1;min-width:0}.item .path{font-weight:600;word-break:break-all}.cmt{margin:4px 0;white-space:pre-wrap}\
.kv td:first-child{width:130px;color:#566;border:none;padding:1px 6px 1px 0}.kv td{border:none;padding:1px 6px 1px 0}\
details summary{cursor:pointer;color:#31497a;font-size:12px}.foot{margin-top:30px;color:#566;font-size:12px;border-top:1px solid #cdd3df;padding-top:8px}\
@media print{body{margin:0;max-width:none}.item{border-color:#999}details{display:none}}";

pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        o.push(T[(n >> 18) as usize & 63] as char);
        o.push(T[(n >> 12) as usize & 63] as char);
        o.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        o.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    o
}

fn html_spans(spans: &[Span]) -> String {
    let mut o = String::new();
    for Span(st, t) in spans {
        match st {
            Style::Plain => o.push_str(&esc(t)),
            Style::Good => {
                let _ = write!(o, "<span class=\"good\">{}</span>", esc(t));
            }
            Style::Warn => {
                let _ = write!(o, "<span class=\"warn\">{}</span>", esc(t));
            }
            Style::Mono => {
                let _ = write!(o, "<span class=\"mono\">{}</span>", esc(t));
            }
        }
    }
    o
}

pub fn render_html(doc: &Doc) -> String {
    let mut h = String::new();
    let _ = write!(h, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{}</title><style>{CSS}</style></head><body>", esc(&doc.title));
    let mut foot = String::new();
    for b in &doc.blocks {
        match b {
            Block::Title(t) => {
                let _ = write!(h, "<h1>{}</h1>", esc(t));
            }
            Block::Meta(s) => {
                let _ = write!(h, "<div class=\"meta\">{}</div>", html_spans(s));
            }
            Block::Para(s) => {
                let _ = write!(h, "<p>{}</p>", html_spans(s));
            }
            Block::Notes(t) => {
                let _ = write!(h, "<p class=\"cmt\">{}</p>", esc(t));
            }
            Block::H2(t) => {
                let _ = write!(h, "<h2>{}</h2>", esc(t));
            }
            Block::H3(t, rest) => {
                if rest.is_empty() {
                    let _ = write!(h, "<h3>{}</h3>", esc(t));
                } else {
                    let _ = write!(h, "<h3>{} <span class=\"meta\">{}</span></h3>", esc(t), esc(rest));
                }
            }
            Block::Facts(rows) => {
                h.push_str("<table class=\"kv\">");
                for (k, v) in rows {
                    let _ = write!(h, "<tr><td>{}</td><td>{}</td></tr>", esc(k), html_spans(v));
                }
                h.push_str("</table>");
            }
            Block::Table(head, rows) => {
                h.push_str("<table><tr>");
                for c in head {
                    let _ = write!(h, "<th>{}</th>", esc(c));
                }
                h.push_str("</tr>");
                for r in rows {
                    h.push_str("<tr>");
                    for c in r {
                        let _ = write!(h, "<td>{}</td>", esc(c));
                    }
                    h.push_str("</tr>");
                }
                h.push_str("</table>");
            }
            Block::Item(it) => {
                h.push_str("<div class=\"item\">");
                if let Some(j) = &it.jpeg {
                    let _ = write!(h, "<img alt=\"\" src=\"data:image/jpeg;base64,{}\">", base64(j));
                }
                h.push_str("<div class=\"body\">");
                if let Some((n, c)) = &it.flag {
                    let _ = write!(h, "<div><span class=\"flag\" style=\"background:rgb({},{},{})\">{}</span></div>", c.0, c.1, c.2, esc(n));
                }
                let _ = write!(h, "<div class=\"path\">{}{}</div>", esc(&it.path), if it.deleted { " <span class=\"warn\">[deleted]</span>" } else { "" });
                if !it.comment.trim().is_empty() {
                    let _ = write!(h, "<div class=\"cmt\">{}</div>", esc(&it.comment));
                }
                if let Some((label, text)) = &it.excerpt {
                    let _ = write!(h, "<div class=\"meta\">{}</div><pre class=\"excerpt\">{}</pre>", esc(label), esc(text));
                }
                h.push_str("<table class=\"kv\">");
                for (k, v, m) in &it.facts {
                    let _ = write!(h, "<tr><td>{}</td><td{}>{}</td></tr>", esc(k), if *m { " class=\"mono\"" } else { "" }, esc(v));
                }
                h.push_str("</table>");
                if !it.metadata.is_empty() {
                    let _ = write!(h, "<details><summary>Metadata ({} items)</summary><table>", it.metadata.len());
                    for (g, k, v) in &it.metadata {
                        let _ = write!(h, "<tr><td>{}</td><td>{}</td><td>{}</td></tr>", esc(g), esc(k), esc(v));
                    }
                    h.push_str("</table></details>");
                }
                h.push_str("</div></div>");
            }
            Block::Footer(t) => foot = t.clone(),
        }
    }
    if !foot.is_empty() {
        let _ = write!(h, "<div class=\"foot\">{}</div>", esc(&foot));
    }
    h.push_str("</body></html>");
    h
}

// ------------------------------------------------------------------------------------------------ DOCX

/// Width and height of a JPEG from its start-of-frame marker.
pub fn jpeg_size(d: &[u8]) -> Option<(u32, u32)> {
    if d.get(0..2) != Some(&[0xFF, 0xD8]) {
        return None;
    }
    let mut i = 2;
    while i + 9 < d.len() {
        if d[i] != 0xFF {
            i += 1;
            continue;
        }
        let m = d[i + 1];
        if m == 0xFF {
            i += 1;
            continue;
        }
        if (0xC0..=0xCF).contains(&m) && !matches!(m, 0xC4 | 0xC8 | 0xCC) {
            let h = u16::from_be_bytes([d[i + 5], d[i + 6]]) as u32;
            let w = u16::from_be_bytes([d[i + 7], d[i + 8]]) as u32;
            return (w > 0 && h > 0).then_some((w, h));
        }
        if m == 0xD8 || (0xD0..=0xD7).contains(&m) || m == 0x01 {
            i += 2;
            continue;
        }
        let len = u16::from_be_bytes([d[i + 2], d[i + 3]]) as usize;
        i += 2 + len;
    }
    None
}

/// Text for a Word run: line breaks and tabs become elements, characters XML cannot hold are dropped.
fn run_text(t: &str) -> String {
    let mut o = String::new();
    let mut buf = String::new();
    let flush = |buf: &mut String, o: &mut String| {
        if !buf.is_empty() {
            let _ = write!(o, "<w:t xml:space=\"preserve\">{}</w:t>", esc(buf));
            buf.clear();
        }
    };
    for c in t.chars() {
        match c {
            '\n' => {
                flush(&mut buf, &mut o);
                o.push_str("<w:br/>");
            }
            '\t' => {
                flush(&mut buf, &mut o);
                o.push_str("<w:tab/>");
            }
            '\r' => {}
            c if (c as u32) < 32 || c == '\u{FFFE}' || c == '\u{FFFF}' => buf.push(' '),
            c => buf.push(c),
        }
    }
    flush(&mut buf, &mut o);
    o
}

struct Run<'a> {
    text: &'a str,
    bold: bool,
    color: Option<&'a str>,
    mono: bool,
    size: Option<u32>,
    fill: Option<String>,
}

fn run(r: &Run) -> String {
    let mut p = String::new();
    if r.mono {
        p.push_str("<w:rFonts w:ascii=\"Consolas\" w:hAnsi=\"Consolas\" w:cs=\"Consolas\"/>");
    }
    if r.bold {
        p.push_str("<w:b/>");
    }
    if let Some(c) = r.color {
        let _ = write!(p, "<w:color w:val=\"{c}\"/>");
    }
    if let Some(s) = r.size {
        let _ = write!(p, "<w:sz w:val=\"{s}\"/>");
    }
    if let Some(f) = &r.fill {
        let _ = write!(p, "<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"{f}\"/>");
    }
    format!("<w:r><w:rPr>{p}</w:rPr>{}</w:r>", run_text(r.text))
}

fn spans_runs(spans: &[Span], size: Option<u32>) -> String {
    spans
        .iter()
        .map(|Span(st, t)| {
            run(&Run {
                text: t,
                bold: matches!(st, Style::Good | Style::Warn),
                color: match st {
                    Style::Good => Some("1F7A3A"),
                    Style::Warn => Some("A4331C"),
                    _ => None,
                },
                mono: *st == Style::Mono,
                size: if *st == Style::Mono { Some(size.unwrap_or(22).saturating_sub(2)) } else { size },
                fill: None,
            })
        })
        .collect()
}

fn para(style: Option<&str>, inner: &str) -> String {
    match style {
        Some(s) => format!("<w:p><w:pPr><w:pStyle w:val=\"{s}\"/></w:pPr>{inner}</w:p>"),
        None => format!("<w:p>{inner}</w:p>"),
    }
}

fn plain_run(t: &str) -> String {
    run(&Run { text: t, bold: false, color: None, mono: false, size: None, fill: None })
}

fn cell(width: u32, inner: &str, shade: Option<&str>) -> String {
    let shd = shade.map(|s| format!("<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"{s}\"/>")).unwrap_or_default();
    // A cell must end with a paragraph.
    let inner = if inner.is_empty() || !inner.ends_with("</w:p>") { format!("{inner}<w:p/>") } else { inner.to_string() };
    format!("<w:tc><w:tcPr><w:tcW w:w=\"{width}\" w:type=\"dxa\"/>{shd}</w:tcPr>{inner}</w:tc>")
}

const TBL_BORDERS: &str = "<w:tblBorders><w:top w:val=\"single\" w:sz=\"4\" w:color=\"CDD3DF\"/><w:left w:val=\"single\" w:sz=\"4\" w:color=\"CDD3DF\"/><w:bottom w:val=\"single\" w:sz=\"4\" w:color=\"CDD3DF\"/><w:right w:val=\"single\" w:sz=\"4\" w:color=\"CDD3DF\"/><w:insideH w:val=\"single\" w:sz=\"4\" w:color=\"CDD3DF\"/><w:insideV w:val=\"single\" w:sz=\"4\" w:color=\"CDD3DF\"/></w:tblBorders>";

/// Usable text width of the page in twentieths of a point (letter, 0.8 inch margins).
const PAGE_W: u32 = 9360;

fn table_xml(head: &[String], rows: &[Vec<String>]) -> String {
    let n = head.len().max(1) as u32;
    let w = PAGE_W / n;
    let mut t = format!("<w:tbl><w:tblPr><w:tblW w:w=\"{PAGE_W}\" w:type=\"dxa\"/>{TBL_BORDERS}<w:tblLayout w:type=\"fixed\"/><w:tblCellMar><w:left w:w=\"70\" w:type=\"dxa\"/><w:right w:w=\"70\" w:type=\"dxa\"/></w:tblCellMar></w:tblPr><w:tblGrid>");
    for _ in 0..n {
        let _ = write!(t, "<w:gridCol w:w=\"{w}\"/>");
    }
    t.push_str("</w:tblGrid><w:tr><w:trPr><w:tblHeader/></w:trPr>");
    for c in head {
        t.push_str(&cell(w, &para(None, &run(&Run { text: c, bold: true, color: None, mono: false, size: Some(18), fill: None })), Some("EEF1F7")));
    }
    t.push_str("</w:tr>");
    for r in rows {
        t.push_str("<w:tr><w:trPr><w:cantSplit/></w:trPr>");
        for i in 0..n as usize {
            let c = r.get(i).map(String::as_str).unwrap_or("");
            t.push_str(&cell(w, &para(None, &run(&Run { text: c, bold: false, color: None, mono: false, size: Some(18), fill: None })), None));
        }
        t.push_str("</w:tr>");
    }
    t.push_str("</w:tbl>");
    // Word wants a paragraph between two tables.
    t.push_str("<w:p><w:pPr><w:spacing w:after=\"60\"/></w:pPr></w:p>");
    t
}

fn facts_xml(rows: &[(String, Vec<Span>)]) -> String {
    let mut t = format!("<w:tbl><w:tblPr><w:tblW w:w=\"{PAGE_W}\" w:type=\"dxa\"/><w:tblLayout w:type=\"fixed\"/></w:tblPr><w:tblGrid><w:gridCol w:w=\"2200\"/><w:gridCol w:w=\"{}\"/></w:tblGrid>", PAGE_W - 2200);
    for (k, v) in rows {
        t.push_str("<w:tr><w:trPr><w:cantSplit/></w:trPr>");
        t.push_str(&cell(2200, &para(None, &run(&Run { text: k, bold: false, color: Some("556666"), mono: false, size: Some(20), fill: None })), None));
        t.push_str(&cell(PAGE_W - 2200, &para(None, &spans_runs(v, Some(20))), None));
        t.push_str("</w:tr>");
    }
    t.push_str("</w:tbl><w:p><w:pPr><w:spacing w:after=\"60\"/></w:pPr></w:p>");
    t
}

struct Media {
    name: String,
    data: Vec<u8>,
}

fn drawing(rid: &str, id: u32, w_px: u32, h_px: u32) -> String {
    // 96 dpi: 9525 EMU per pixel; shown at most 1.4 inch wide.
    let (mut w, mut h) = (w_px as f64 * 9525.0, h_px as f64 * 9525.0);
    let max = 1.4 * 914_400.0;
    let k = (max / w).min(max / h).min(1.0);
    w *= k;
    h *= k;
    let (w, h) = (w as u64, h as u64);
    format!(
        "<w:r><w:drawing><wp:inline distT=\"0\" distB=\"0\" distL=\"0\" distR=\"0\"><wp:extent cx=\"{w}\" cy=\"{h}\"/><wp:docPr id=\"{id}\" name=\"Picture {id}\"/><wp:cNvGraphicFramePr/><a:graphic xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\"><a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/picture\"><pic:pic xmlns:pic=\"http://schemas.openxmlformats.org/drawingml/2006/picture\"><pic:nvPicPr><pic:cNvPr id=\"{id}\" name=\"image{id}.jpg\"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed=\"{rid}\"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"{w}\" cy=\"{h}\"/></a:xfrm><a:prstGeom prst=\"rect\"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>"
    )
}

fn item_xml(it: &Item, media: &mut Vec<Media>) -> String {
    let mut body = String::new();
    if let Some((n, c)) = &it.flag {
        let fill = format!("{:02X}{:02X}{:02X}", c.0, c.1, c.2);
        body.push_str(&para(None, &run(&Run { text: &format!(" {n} "), bold: true, color: Some("FFFFFF"), mono: false, size: Some(20), fill: Some(fill) })));
    }
    let mut path_runs = run(&Run { text: &it.path, bold: true, color: None, mono: false, size: None, fill: None });
    if it.deleted {
        path_runs.push_str(&run(&Run { text: " [deleted]", bold: true, color: Some("A4331C"), mono: false, size: None, fill: None }));
    }
    body.push_str(&para(None, &path_runs));
    if !it.comment.trim().is_empty() {
        body.push_str(&para(None, &plain_run(&it.comment)));
    }
    if let Some((label, text)) = &it.excerpt {
        body.push_str(&para(None, &run(&Run { text: label, bold: false, color: Some("556666"), mono: false, size: Some(20), fill: None })));
        body.push_str(&para(None, &run(&Run { text, bold: false, color: None, mono: true, size: Some(18), fill: Some("F3F4F7".into()) })));
    }
    for (k, v, m) in &it.facts {
        let mut inner = run(&Run { text: &format!("{k}: "), bold: false, color: Some("556666"), mono: false, size: Some(20), fill: None });
        inner.push_str(&run(&Run { text: v, bold: false, color: None, mono: *m, size: Some(if *m { 18 } else { 20 }), fill: None }));
        body.push_str(&para(None, &inner));
    }
    if !it.metadata.is_empty() {
        body.push_str(&para(None, &run(&Run { text: &format!("Metadata ({} items)", it.metadata.len()), bold: true, color: Some("31497A"), mono: false, size: Some(18), fill: None })));
        for (g, k, v) in &it.metadata {
            body.push_str(&para(None, &run(&Run { text: &format!("{g} / {k}: {v}"), bold: false, color: Some("445566"), mono: false, size: Some(16), fill: None })));
        }
    }
    let pic = it.jpeg.as_ref().and_then(|j| jpeg_size(j).map(|(w, h)| (j, w, h)));
    let mut t = format!("<w:tbl><w:tblPr><w:tblW w:w=\"{PAGE_W}\" w:type=\"dxa\"/>{TBL_BORDERS}<w:tblLayout w:type=\"fixed\"/><w:tblCellMar><w:top w:w=\"60\" w:type=\"dxa\"/><w:left w:w=\"100\" w:type=\"dxa\"/><w:bottom w:w=\"60\" w:type=\"dxa\"/><w:right w:w=\"100\" w:type=\"dxa\"/></w:tblCellMar></w:tblPr>");
    if let Some((j, w, h)) = pic {
        let n = media.len() + 1;
        media.push(Media { name: format!("image{n}.jpg"), data: j.clone() });
        let _ = write!(t, "<w:tblGrid><w:gridCol w:w=\"2200\"/><w:gridCol w:w=\"{}\"/></w:tblGrid><w:tr><w:trPr><w:cantSplit/></w:trPr>", PAGE_W - 2200);
        t.push_str(&cell(2200, &para(None, &drawing(&format!("rIdImg{n}"), n as u32, w, h)), None));
        t.push_str(&cell(PAGE_W - 2200, &body, None));
    } else {
        let _ = write!(t, "<w:tblGrid><w:gridCol w:w=\"{PAGE_W}\"/></w:tblGrid><w:tr><w:trPr><w:cantSplit/></w:trPr>");
        t.push_str(&cell(PAGE_W, &body, None));
    }
    t.push_str("</w:tr></w:tbl><w:p><w:pPr><w:spacing w:after=\"60\"/></w:pPr></w:p>");
    t
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(data);
    c.sum()
}

/// A ZIP file with every entry stored (no compression): enough for a docx, and nothing can go wrong in it.
fn zip_store(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let off = out.len() as u32;
        let crc = crc32(data);
        let n = name.as_bytes();
        let mut local = Vec::new();
        local.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        local.extend_from_slice(&[20, 0, 0, 8, 0, 0, 0, 0, 0x21, 0]); // version, flags (UTF-8), stored, time 0, date 1980-01-01
        local.extend_from_slice(&crc.to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(n.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(n);
        out.extend_from_slice(&local);
        out.extend_from_slice(data);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&[20, 0, 20, 0, 0, 8, 0, 0, 0, 0, 0x21, 0]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(n.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]); // extra, comment, disk, internal attrs
        central.extend_from_slice(&off.to_le_bytes());
        central.extend_from_slice(n);
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

const STYLES: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><w:styles xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">\
<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii=\"Calibri\" w:hAnsi=\"Calibri\" w:cs=\"Calibri\"/><w:sz w:val=\"22\"/><w:szCs w:val=\"22\"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after=\"80\" w:line=\"264\" w:lineRule=\"auto\"/></w:pPr></w:pPrDefault></w:docDefaults>\
<w:style w:type=\"paragraph\" w:default=\"1\" w:styleId=\"Normal\"><w:name w:val=\"Normal\"/></w:style>\
<w:style w:type=\"paragraph\" w:styleId=\"Title\"><w:name w:val=\"Title\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr><w:spacing w:after=\"60\"/></w:pPr><w:rPr><w:b/><w:sz w:val=\"52\"/></w:rPr></w:style>\
<w:style w:type=\"paragraph\" w:styleId=\"Heading1\"><w:name w:val=\"heading 1\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr><w:keepNext/><w:pBdr><w:bottom w:val=\"single\" w:sz=\"12\" w:space=\"2\" w:color=\"31497A\"/></w:pBdr><w:spacing w:before=\"360\" w:after=\"120\"/><w:outlineLvl w:val=\"0\"/></w:pPr><w:rPr><w:b/><w:color w:val=\"31497A\"/><w:sz w:val=\"36\"/></w:rPr></w:style>\
<w:style w:type=\"paragraph\" w:styleId=\"Heading2\"><w:name w:val=\"heading 2\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before=\"240\" w:after=\"80\"/><w:outlineLvl w:val=\"1\"/></w:pPr><w:rPr><w:b/><w:sz w:val=\"28\"/></w:rPr></w:style>\
<w:style w:type=\"paragraph\" w:styleId=\"Meta\"><w:name w:val=\"Meta\"/><w:basedOn w:val=\"Normal\"/><w:rPr><w:color w:val=\"556666\"/><w:sz w:val=\"20\"/></w:rPr></w:style>\
<w:style w:type=\"paragraph\" w:styleId=\"Footer\"><w:name w:val=\"footer\"/><w:basedOn w:val=\"Normal\"/><w:pPr><w:pBdr><w:top w:val=\"single\" w:sz=\"4\" w:space=\"4\" w:color=\"CDD3DF\"/></w:pBdr><w:spacing w:before=\"480\"/></w:pPr><w:rPr><w:color w:val=\"556666\"/><w:sz w:val=\"18\"/></w:rPr></w:style>\
</w:styles>";

/// The report as the bytes of a .docx file.
pub fn render_docx(doc: &Doc) -> Vec<u8> {
    let mut media: Vec<Media> = Vec::new();
    let mut body = String::new();
    for b in &doc.blocks {
        match b {
            Block::Title(t) => body.push_str(&para(Some("Title"), &plain_run(t))),
            Block::Meta(s) => body.push_str(&para(Some("Meta"), &spans_runs(s, None))),
            Block::Para(s) => body.push_str(&para(None, &spans_runs(s, None))),
            Block::Notes(t) => body.push_str(&para(None, &plain_run(t))),
            Block::H2(t) => body.push_str(&para(Some("Heading1"), &plain_run(t))),
            Block::H3(t, rest) => {
                let mut inner = plain_run(t);
                if !rest.is_empty() {
                    inner.push_str(&run(&Run { text: &format!(" {rest}"), bold: false, color: Some("556666"), mono: false, size: Some(20), fill: None }));
                }
                body.push_str(&para(Some("Heading2"), &inner));
            }
            Block::Facts(rows) => body.push_str(&facts_xml(rows)),
            Block::Table(head, rows) => body.push_str(&table_xml(head, rows)),
            Block::Item(it) => body.push_str(&item_xml(it, &mut media)),
            Block::Footer(t) => body.push_str(&para(Some("Footer"), &plain_run(t))),
        }
    }
    let document = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\" xmlns:wp=\"http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing\"><w:body>{body}<w:sectPr><w:pgSz w:w=\"12240\" w:h=\"15840\"/><w:pgMar w:top=\"1152\" w:right=\"1440\" w:bottom=\"1152\" w:left=\"1440\" w:header=\"720\" w:footer=\"720\" w:gutter=\"0\"/></w:sectPr></w:body></w:document>"
    );
    let mut rels = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rIdStyles\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>");
    for (i, m) in media.iter().enumerate() {
        let _ = write!(rels, "<Relationship Id=\"rIdImg{}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/image\" Target=\"media/{}\"/>", i + 1, m.name);
    }
    rels.push_str("</Relationships>");
    let content_types = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Default Extension=\"jpg\" ContentType=\"image/jpeg\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/><Override PartName=\"/word/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml\"/><Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/></Types>";
    let root_rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/></Relationships>";
    let core = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmlns:dcterms=\"http://purl.org/dc/terms/\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"><dc:title>{}</dc:title><dc:creator>hfs {}</dc:creator></cp:coreProperties>",
        esc(&doc.title),
        env!("CARGO_PKG_VERSION")
    );
    let mut files: Vec<(String, Vec<u8>)> = vec![
        ("[Content_Types].xml".into(), content_types.as_bytes().to_vec()),
        ("_rels/.rels".into(), root_rels.as_bytes().to_vec()),
        ("docProps/core.xml".into(), core.into_bytes()),
        ("word/document.xml".into(), document.into_bytes()),
        ("word/styles.xml".into(), STYLES.as_bytes().to_vec()),
        ("word/_rels/document.xml.rels".into(), rels.into_bytes()),
    ];
    for m in media {
        files.push((format!("word/media/{}", m.name), m.data));
    }
    zip_store(&files)
}

// ------------------------------------------------------------------------------------------------ PDF

/// The browser to print with: Edge or Chrome, wherever Windows keeps them (or `$HFS_BROWSER`).
pub fn find_browser() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("HFS_BROWSER").map(PathBuf::from).filter(|p| p.is_file()) {
        return Some(p);
    }
    let mut roots: Vec<PathBuf> = ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"].iter().filter_map(|v| std::env::var_os(v)).map(PathBuf::from).collect();
    roots.extend([PathBuf::from("C:/Program Files (x86)"), PathBuf::from("C:/Program Files")]);
    let rels = ["Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe", "BraveSoftware/Brave-Browser/Application/brave.exe"];
    roots.iter().flat_map(|r| rels.iter().map(move |x| r.join(x))).find(|p| p.is_file())
}

/// Print an HTML file to a PDF with the installed browser. `dest` must not exist; the browser's own profile is a
/// throw-away folder so nothing of the examiner's browsing is touched.
pub fn html_to_pdf(html: &Path, dest: &Path) -> Result<()> {
    let browsers = find_browsers();
    if browsers.is_empty() {
        return other("no Edge or Chrome was found to print the PDF with (the HTML and DOCX reports do not need one)".to_string());
    }
    if dest.exists() {
        return other(format!("{} already exists; the report does not overwrite files", dest.display()));
    }
    let tmp = std::env::temp_dir().join(format!("hfs_pdf_{}_{}", std::process::id(), crate::now_utc().replace([':', ' ', '-'], "")));
    std::fs::create_dir_all(&tmp)?;
    let url = file_url(&std::path::absolute(html)?);
    // Try each browser with several launch styles; the first one that leaves a PDF wins. Every failure is kept
    // (exit code and the browser's own stderr) so the final message says what really happened.
    let styles: [&[&str]; 3] = [
        &["--headless=new", "--disable-gpu", "--no-first-run", "--no-pdf-header-footer"],
        &["--headless", "--disable-gpu", "--no-first-run", "--no-pdf-header-footer"],
        &["--headless=new", "--disable-gpu", "--no-first-run", "--no-pdf-header-footer", "--no-sandbox", "--disable-extensions", "--disable-features=RendererCodeIntegrity", "--allow-file-access-from-files"],
    ];
    let mut failures: Vec<String> = Vec::new();
    let mut found: Option<PathBuf> = None;
    'outer: for browser in &browsers {
        let name = browser.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        for (si, style) in styles.iter().enumerate() {
            let work = tmp.join(format!("run{}_{si}", failures.len()));
            let _ = std::fs::create_dir_all(&work);
            let pdf = work.join("report.pdf");
            let mut cmd = std::process::Command::new(browser);
            cmd.args(*style)
                .arg(format!("--user-data-dir={}", work.join("profile").display()))
                .arg(format!("--print-to-pdf={}", pdf.display()))
                .arg(&url)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
            }
            match cmd.output() {
                Ok(o) => {
                    // The PDF can appear a moment after the process returns.
                    // (Edge's launcher can exit at once while the real work finishes later.)
                    for _ in 0..80 {
                        if pdf.is_file() && std::fs::metadata(&pdf).map(|m| m.len() > 0).unwrap_or(false) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(250));
                    }
                    if pdf.is_file() && std::fs::metadata(&pdf).map(|m| m.len() > 0).unwrap_or(false) {
                        found = Some(pdf);
                        break 'outer;
                    }
                    let err = String::from_utf8_lossy(&o.stderr);
                    let tail: Vec<&str> = err.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
                    let tail = tail[tail.len().saturating_sub(4)..].join(" | ");
                    failures.push(format!("{name} style {} exit {}: {}", si + 1, o.status.code().map(|c| c.to_string()).unwrap_or("none".into()), if tail.is_empty() { "no error text, no PDF written".into() } else { tail }));
                }
                Err(e) => failures.push(format!("{name} style {}: could not start ({e})", si + 1)),
            }
        }
    }
    let r = match found {
        Some(p) => std::fs::copy(&p, dest).map(|_| ()).map_err(Into::into),
        None => other(format!("no browser produced a PDF. Tried: {}. Command: {} <{}> --print-to-pdf=... {url}", failures.join("; "), browsers[0].display(), styles[0].join(" "))),
    };
    let _ = std::fs::remove_dir_all(&tmp);
    r
}

/// Every installed browser that can print, in order of preference.
fn find_browsers() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    if let Some(p) = find_browser() {
        v.push(p);
    }
    let mut roots: Vec<PathBuf> = ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"].iter().filter_map(|k| std::env::var_os(k)).map(PathBuf::from).collect();
    roots.extend([PathBuf::from("C:/Program Files (x86)"), PathBuf::from("C:/Program Files")]);
    for rel in ["Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe", "BraveSoftware/Brave-Browser/Application/brave.exe"] {
        for r in &roots {
            let p = r.join(rel);
            if p.is_file() && !v.iter().any(|x| x == &p) {
                v.push(p);
            }
        }
    }
    v
}

/// A `file:///` URL for a Windows path, percent-encoding everything but unreserved characters and `/` `:`.
fn file_url(p: &Path) -> String {
    let mut s = String::from("file:///");
    for b in p.to_string_lossy().replace('\\', "/").trim_start_matches("//?/").bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/:".contains(&b) {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Doc {
        Doc {
            title: "T & <x>".into(),
            blocks: vec![
                Block::Title("T & <x>".into()),
                Block::Meta(vec![plain("m")]),
                Block::H2("Evidence".into()),
                Block::Facts(vec![("Size".into(), vec![plain("1 KB")]), ("MD5".into(), vec![mono("abc")])]),
                Block::Table(vec!["A".into(), "B".into()], vec![vec!["1".into(), "two\nlines".into()]]),
                Block::Item(Item { path: "C:/a.txt".into(), flag: Some(("Follow up".into(), (200, 50, 50))), excerpt: Some(("Selected".into(), "x\ty".into())), facts: vec![("MD5".into(), "00".into(), true)], metadata: vec![("g".into(), "k".into(), "v".into())], ..Default::default() }),
                Block::Footer("end".into()),
            ],
        }
    }

    #[test]
    fn file_url_encodes_reserved_characters() {
        assert_eq!(file_url(Path::new("J:\\A B\\c #1 %x\\r é.html")), "file:///J:/A%20B/c%20%231%20%25x/r%20%C3%A9.html");
    }

    #[test]
    fn jpeg_dimensions_are_read_from_the_frame_header() {
        let j = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0, 0, 0xFF, 0xC0, 0x00, 0x0B, 8, 0x00, 0x40, 0x00, 0x80, 1, 1, 0x11, 0];
        assert_eq!(jpeg_size(&j), Some((128, 64)));
        assert_eq!(jpeg_size(b"nope"), None);
    }

    #[test]
    fn docx_is_a_zip_with_the_parts_and_escaped_text() {
        let bytes = render_docx(&sample());
        let entries = hfs_analyze::archive::zip_entries(&bytes).expect("a readable zip");
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        for n in ["[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/styles.xml", "word/_rels/document.xml.rels"] {
            assert!(names.contains(&n), "{n} missing");
        }
        let doc = entries.iter().find(|e| e.name == "word/document.xml").unwrap();
        let xml = String::from_utf8(hfs_analyze::archive::zip_read(&bytes, doc, 1 << 20).unwrap()).unwrap();
        assert!(xml.contains("T &amp; &lt;x&gt;"));
        assert!(xml.contains("<w:br/>") && xml.contains("<w:tab/>"));
        assert!(xml.matches("<w:tbl>").count() == xml.matches("</w:tbl>").count());
    }

    #[test]
    fn html_keeps_the_structure() {
        let h = render_html(&sample());
        assert!(h.contains("<h1>T &amp; &lt;x&gt;</h1>") && h.contains("<h2>Evidence</h2>") && h.contains("class=\"flag\"") && h.contains("class=\"foot\">end"));
    }
}

#[cfg(test)]
mod word_check {
    use super::*;

    /// Manual check: `HFS_TEST_JPEG=a.jpg HFS_TEST_DOCX=out.docx cargo test -p hfs-case word_check -- --ignored`, then open the file in Word.
    #[test]
    #[ignore]
    fn write_a_docx_with_a_picture() {
        let (Some(j), Some(out)) = (std::env::var_os("HFS_TEST_JPEG"), std::env::var_os("HFS_TEST_DOCX")) else { return };
        let jpeg = std::fs::read(j).unwrap();
        let doc = Doc { title: "Picture".into(), blocks: vec![Block::Title("Picture".into()), Block::Item(Item { jpeg: Some(jpeg), path: "C:/x/pic.jpg".into(), flag: Some(("Interesting".into(), (30, 120, 200))), facts: vec![("MD5".into(), "abc".into(), true)], ..Default::default() })] };
        std::fs::write(out, render_docx(&doc)).unwrap();
    }
}
