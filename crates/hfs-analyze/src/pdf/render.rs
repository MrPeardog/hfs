//! A PDF page as a picture: the page's content streams (and form XObjects) are interpreted into a display list of
//! positioned text, filled and stroked paths and images, in points with the origin at the top left of the page (page
//! rotation applied). Nothing is run and nothing is fetched: it is the same object reader the text extraction uses.
//!
//! Text is placed glyph by glyph from the font's own widths, so lines sit where the file puts them; the viewer draws
//! each glyph with a system face of the same kind (serif, sans, mono, bold, italic) because embedded font programs are
//! not interpreted. Not drawn: clipping paths, dash patterns, gradients and tiling patterns, JPEG 2000 / CCITT / JBIG2
//! pictures (a grey box stands in), annotations and form-field appearances, Type 3 glyph procedures.

use super::*;
use std::rc::Rc;
use std::sync::Arc;

type M = [f64; 6];
const ID: M = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];
const MAX_ITEMS: usize = 200_000;
const MAX_PIXELS: usize = 4_000_000;

#[derive(Debug, Clone, PartialEq)]
pub enum ImgData {
    /// A JPEG as stored; `alpha` is an optional soft mask (width, height, one byte per pixel).
    Jpeg { bytes: Vec<u8>, alpha: Option<(u32, u32, Vec<u8>)> },
    Rgba { w: u32, h: u32, px: Vec<u8> },
    /// A picture that is not decoded here; the reason is shown on a grey box.
    Missing(&'static str),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Img {
    pub id: u64,
    pub data: ImgData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FontKind {
    #[default]
    Sans,
    Serif,
    Mono,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Glyph {
    pub s: String,
    /// The left end of the glyph on its baseline, in points from the top left of the page.
    pub x: f32,
    pub y: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    /// Filled areas (each polygon implicitly closed), RGBA.
    Fill { polys: Vec<Vec<[f32; 2]>>, color: [u8; 4] },
    /// Lines: each (points, closed).
    Stroke { lines: Vec<(Vec<[f32; 2]>, bool)>, color: [u8; 4], width: f32 },
    /// One run of text. `size` is the font size in points on the page; `angle` the direction of the baseline in
    /// radians (clockwise on screen).
    Text { glyphs: Vec<Glyph>, size: f32, angle: f32, kind: FontKind, bold: bool, italic: bool, color: [u8; 4] },
    /// A picture on the parallelogram whose corners are the images of the unit square's (0,0), (1,0), (1,1), (0,1);
    /// the picture's bottom-left is (0,0).
    Image { corners: [[f32; 2]; 4], img: Arc<Img> },
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct PageView {
    pub width: f32,
    pub height: f32,
    pub items: Vec<Item>,
    pub notes: Vec<String>,
}

fn mul(m: &M, n: &M) -> M {
    [
        m[0] * n[0] + m[1] * n[2],
        m[0] * n[1] + m[1] * n[3],
        m[2] * n[0] + m[3] * n[2],
        m[2] * n[1] + m[3] * n[3],
        m[4] * n[0] + m[5] * n[2] + n[4],
        m[4] * n[1] + m[5] * n[3] + n[5],
    ]
}

fn apply(m: &M, x: f64, y: f64) -> [f32; 2] {
    [(m[0] * x + m[2] * y + m[4]) as f32, (m[1] * x + m[3] * y + m[5]) as f32]
}

fn num(o: &Obj) -> f64 {
    o.num().unwrap_or(0.0)
}

// ---------------------------------------------------------------- pages

struct PageInfo {
    dict: Dict,
    res: Dict,
    media: [f64; 4],
    rotate: i64,
}

#[derive(Clone, Default)]
struct Inh {
    res: Dict,
    media: Option<[f64; 4]>,
    rotate: i64,
}

fn rect_of(pdf: &Pdf, o: &Obj) -> Option<[f64; 4]> {
    let Obj::Array(a) = pdf.resolve(o) else { return None };
    if a.len() < 4 {
        return None;
    }
    let v: Vec<f64> = a.iter().take(4).map(|x| num(&pdf.resolve(x))).collect();
    let r = [v[0].min(v[2]), v[1].min(v[3]), v[0].max(v[2]), v[1].max(v[3])];
    (r[2] - r[0] > 1.0 && r[3] - r[1] > 1.0).then_some(r)
}

fn walk(pdf: &Pdf, node: &Obj, inh: &Inh, out: &mut Vec<PageInfo>, seen: &mut HashSet<u32>, depth: usize) {
    if depth > 40 {
        return;
    }
    if let Obj::Ref(r) = node {
        if !seen.insert(*r) {
            return;
        }
    }
    let Some(d) = pdf.resolve(node).dict().cloned() else { return };
    let mut here = inh.clone();
    if let Some(r) = pdf.dict_get(&d, "Resources").dict() {
        here.res = r.clone();
    }
    if let Some(b) = d.get("CropBox").and_then(|c| rect_of(pdf, c)).or_else(|| d.get("MediaBox").and_then(|c| rect_of(pdf, c))) {
        here.media = Some(b);
    }
    if let Obj::Int(r) = pdf.dict_get(&d, "Rotate") {
        here.rotate = r;
    }
    match pdf.dict_get(&d, "Kids") {
        Obj::Array(kids) => {
            for k in kids {
                walk(pdf, &k, &here, out, seen, depth + 1);
            }
        }
        _ => out.push(PageInfo { dict: d, res: here.res, media: here.media.unwrap_or([0.0, 0.0, 612.0, 792.0]), rotate: here.rotate }),
    }
}

/// Every page in order; None when the file is encrypted or not a PDF.
fn collect(pdf: &Pdf, data: &[u8]) -> Option<Vec<PageInfo>> {
    if find(data, b"%PDF", 0).is_none_or(|p| p > 1024) || pdf.offsets.is_empty() {
        return None;
    }
    let mut nums: Vec<u32> = pdf.offsets.keys().copied().collect();
    nums.sort_unstable();
    let (root, _, encrypted) = trailer_info(pdf, data, &nums);
    if encrypted {
        return None;
    }
    let mut out = Vec::new();
    if let Some(rd) = root.as_ref().and_then(|r| pdf.resolve(r).dict().cloned()) {
        if let Some(pt) = rd.get("Pages") {
            walk(pdf, pt, &Inh::default(), &mut out, &mut HashSet::new(), 0);
        }
    }
    if out.is_empty() {
        for &n in &nums {
            if let Some(Obj::Dict(d)) = pdf.get(n) {
                if d.get("Type").and_then(Obj::name) == Some("Page") {
                    let res = pdf.dict_get(&d, "Resources").dict().cloned().unwrap_or_default();
                    let media = d.get("MediaBox").and_then(|c| rect_of(pdf, c)).unwrap_or([0.0, 0.0, 612.0, 792.0]);
                    let rotate = if let Obj::Int(r) = pdf.dict_get(&d, "Rotate") { r } else { 0 };
                    out.push(PageInfo { dict: d, res, media, rotate });
                }
            }
        }
    }
    Some(out)
}

/// The number of pages a PDF has (0 for a file that is encrypted or not readable).
pub fn page_count(data: &[u8]) -> usize {
    let pdf = Pdf::open(data);
    collect(&pdf, data).map_or(0, |p| p.len())
}

/// One page (0-based) drawn as a display list.
pub fn render_page(data: &[u8], index: usize) -> Option<PageView> {
    let pdf = Pdf::open(data);
    let pages = collect(&pdf, data)?;
    let p = pages.get(index)?;
    let [x0, y0, x1, y1] = p.media;
    let rot = ((p.rotate % 360) + 360) % 360;
    let (m0, w, h): (M, f64, f64) = match rot {
        90 => ([0.0, 1.0, 1.0, 0.0, -y0, -x0], y1 - y0, x1 - x0),
        180 => ([-1.0, 0.0, 0.0, 1.0, x1, -y0], x1 - x0, y1 - y0),
        270 => ([0.0, -1.0, -1.0, 0.0, y1, x1], y1 - y0, x1 - x0),
        _ => ([1.0, 0.0, 0.0, -1.0, -x0, y1], x1 - x0, y1 - y0),
    };
    let contents: Vec<Obj> = match pdf.dict_get(&p.dict, "Contents") {
        Obj::Array(a) => a,
        Obj::Null => Vec::new(),
        _ => vec![p.dict.get("Contents").cloned().unwrap_or(Obj::Null)],
    };
    let mut content = Vec::new();
    for c in contents {
        if let Obj::Ref(r) = c {
            if let Some(b) = pdf.stream_bytes(r) {
                content.extend_from_slice(&b);
                content.push(b'\n');
            }
        }
    }
    let mut r = R { pdf: &pdf, page_res: p.res.clone(), fonts: HashMap::new(), images: HashMap::new(), items: Vec::new(), notes: Vec::new(), visited: HashSet::new(), next_id: 1, ops: 0, full: false };
    let gs = Gs { ctm: m0, fill: [0, 0, 0, 255], stroke: [0, 0, 0, 255], lw: 1.0, fill_cs: Cs::Gray, stroke_cs: Cs::Gray, alpha_f: 1.0, alpha_s: 1.0 };
    r.run(&content, &p.res.clone(), gs, 0);
    let mut notes = r.notes;
    notes.extend(pdf.notes.borrow().iter().cloned());
    notes.sort();
    notes.dedup();
    Some(PageView { width: w as f32, height: h as f32, items: r.items, notes })
}

// ---------------------------------------------------------------- fonts

struct RFont {
    base: Font,
    /// One-byte code -> width in 1/1000 em (negative: not given).
    widths: Vec<f32>,
    cid_w: HashMap<u32, f32>,
    dw: f32,
    kind: FontKind,
    bold: bool,
    italic: bool,
}

/// The width of a character in a typical face, in 1/1000 em, for fonts that do not list widths.
fn guess_width(c: char, kind: FontKind) -> f64 {
    if kind == FontKind::Mono {
        return 600.0;
    }
    let serif = kind == FontKind::Serif;
    match c {
        ' ' => if serif { 250.0 } else { 278.0 },
        'i' | 'j' | 'l' | '\'' | '|' => 250.0,
        '.' | ',' | ':' | ';' | '!' => 278.0,
        'f' | 't' | 'I' | '(' | ')' | '[' | ']' | '-' => 300.0,
        'r' | 's' | 'c' | 'z' | 'J' => 400.0,
        'm' => 800.0,
        'w' | 'M' | 'W' => if c == 'W' { 940.0 } else { 780.0 },
        '0'..='9' => if serif { 500.0 } else { 556.0 },
        'A'..='Z' => if serif { 670.0 } else { 680.0 },
        'a'..='z' => if serif { 470.0 } else { 540.0 },
        _ => 550.0,
    }
}

impl RFont {
    fn glyph(&self, code: u32) -> (f64, String) {
        let text = if self.base.wide {
            self.base.to_unicode.get(&code).cloned().unwrap_or_default()
        } else if let Some(t) = self.base.to_unicode.get(&code) {
            t.clone()
        } else {
            self.base.simple.get(code as usize).copied().flatten().map(String::from).unwrap_or_default()
        };
        let w = if self.base.wide {
            self.cid_w.get(&code).copied().unwrap_or(self.dw) as f64
        } else {
            match self.widths.get(code as usize) {
                Some(&w) if w >= 0.0 => w as f64,
                _ => guess_width(text.chars().next().unwrap_or('n'), self.kind),
            }
        };
        (w, text)
    }
}

impl Pdf<'_> {
    fn rfont(&self, obj: &Obj) -> RFont {
        let base = self.font(obj);
        let fd = self.resolve(obj).dict().cloned().unwrap_or_default();
        let mut desc_src = fd.clone();
        let mut f = RFont { base, widths: Vec::new(), cid_w: HashMap::new(), dw: 1000.0, kind: FontKind::Sans, bold: false, italic: false };
        if f.base.wide {
            if let Obj::Array(a) = self.dict_get(&fd, "DescendantFonts") {
                if let Some(df) = a.first().and_then(|d| self.resolve(d).dict().cloned()) {
                    f.dw = self.dict_get(&df, "DW").num().unwrap_or(1000.0) as f32;
                    if let Obj::Array(w) = self.dict_get(&df, "W") {
                        let w: Vec<Obj> = w.iter().map(|o| self.resolve(o)).collect();
                        let mut i = 0;
                        while i < w.len() {
                            let Some(c0) = w[i].int() else { break };
                            match w.get(i + 1) {
                                Some(Obj::Array(list)) => {
                                    for (k, wv) in list.iter().enumerate() {
                                        f.cid_w.insert(c0 as u32 + k as u32, num(&self.resolve(wv)) as f32);
                                    }
                                    i += 2;
                                }
                                Some(c1) => {
                                    let (c1, wv) = (c1.int().unwrap_or(c0), w.get(i + 2).map(num).unwrap_or(1000.0) as f32);
                                    for c in c0..=c1.min(c0 + 70_000) {
                                        f.cid_w.insert(c as u32, wv);
                                    }
                                    i += 3;
                                }
                                None => break,
                            }
                        }
                    }
                    desc_src = df;
                }
            }
        } else {
            let first = self.dict_get(&fd, "FirstChar").int().unwrap_or(0).max(0) as usize;
            let scale = if self.dict_get(&fd, "Subtype").name() == Some("Type3") {
                if let Obj::Array(m) = self.dict_get(&fd, "FontMatrix") { m.first().map(|x| num(&self.resolve(x)) * 1000.0).unwrap_or(1.0) } else { 1.0 }
            } else {
                1.0
            };
            f.widths = vec![-1.0; 256];
            if let Obj::Array(ws) = self.dict_get(&fd, "Widths") {
                for (k, w) in ws.iter().enumerate() {
                    if let Some(slot) = f.widths.get_mut(first + k) {
                        *slot = (num(&self.resolve(w)) * scale) as f32;
                    }
                }
            }
        }
        // Style from the name and the descriptor.
        let name = self.dict_get(&fd, "BaseFont").name().unwrap_or("").to_string();
        let name = name.rsplit('+').next().unwrap_or("").to_lowercase();
        let (mut flags, mut weight, mut ital) = (0i64, 0.0f64, 0.0f64);
        if let Some(d) = self.dict_get(&desc_src, "FontDescriptor").dict() {
            flags = self.dict_get(d, "Flags").int().unwrap_or(0);
            weight = self.dict_get(d, "FontWeight").num().unwrap_or(0.0);
            ital = self.dict_get(d, "ItalicAngle").num().unwrap_or(0.0);
        }
        f.bold = name.contains("bold") || name.contains("black") || name.contains("heavy") || name.contains("-bd") || weight >= 700.0 || flags & 0x40000 != 0;
        f.italic = name.contains("italic") || name.contains("oblique") || name.contains("-it") || ital != 0.0 || flags & 64 != 0;
        let has = |ws: &[&str]| ws.iter().any(|w| name.contains(w));
        f.kind = if has(&["courier", "mono", "consolas", "console", "typewriter", "lucidasans-type"]) || flags & 1 != 0 {
            FontKind::Mono
        } else if has(&["sans", "arial", "helvetica", "calibri", "verdana", "tahoma", "segoe", "gothic", "myriad", "frutiger", "univers", "trebuchet"]) {
            FontKind::Sans
        } else if has(&["times", "serif", "georgia", "garamond", "palatino", "cambria", "minion", "roman", "century", "bodoni", "cmr", "book", "baskerville", "caslon", "charter"]) || flags & 2 != 0 {
            FontKind::Serif
        } else {
            FontKind::Sans
        };
        f
    }
}

// ---------------------------------------------------------------- colours

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cs {
    Gray,
    Rgb,
    Cmyk,
    /// One tint value, 1 = full ink (Separation).
    Tint,
    Other,
}

fn u8c(v: f64) -> u8 {
    (v.clamp(0.0, 1.0) * 255.0).round() as u8
}

fn colour(cs: Cs, o: &[f64], alpha: f64) -> Option<[u8; 4]> {
    let a = u8c(alpha);
    match (cs, o.len()) {
        (Cs::Tint, 1) => {
            let g = u8c(1.0 - o[0]);
            Some([g, g, g, a])
        }
        (_, 1) => Some([u8c(o[0]), u8c(o[0]), u8c(o[0]), a]),
        (_, 3) => Some([u8c(o[0]), u8c(o[1]), u8c(o[2]), a]),
        (_, 4) => {
            let k = 1.0 - o[3].clamp(0.0, 1.0);
            Some([u8c((1.0 - o[0].clamp(0.0, 1.0)) * k), u8c((1.0 - o[1].clamp(0.0, 1.0)) * k), u8c((1.0 - o[2].clamp(0.0, 1.0)) * k), a])
        }
        _ => None,
    }
}

#[derive(Debug, Clone)]
enum ICs {
    Gray,
    Rgb,
    Cmyk,
    Tint,
    Indexed { base: Box<ICs>, hival: usize, table: Vec<u8> },
}

impl ICs {
    fn comps(&self) -> usize {
        match self {
            ICs::Gray | ICs::Tint | ICs::Indexed { .. } => 1,
            ICs::Rgb => 3,
            ICs::Cmyk => 4,
        }
    }
    /// One pixel from its components (0..=255 each; for Indexed the raw index).
    fn rgb(&self, c: &[u32; 4]) -> [u8; 3] {
        match self {
            ICs::Gray => [c[0] as u8; 3],
            ICs::Tint => [255 - c[0] as u8; 3],
            ICs::Rgb => [c[0] as u8, c[1] as u8, c[2] as u8],
            ICs::Cmyk => {
                let k = 255 - c[3] as u32;
                [((255 - c[0]) * k / 255) as u8, ((255 - c[1]) * k / 255) as u8, ((255 - c[2]) * k / 255) as u8]
            }
            ICs::Indexed { base, hival, table } => {
                let i = (c[0] as usize).min(*hival);
                let n = base.comps();
                let mut comps = [0u32; 4];
                for (k, slot) in comps.iter_mut().enumerate().take(n) {
                    *slot = table.get(i * n + k).copied().unwrap_or(0) as u32;
                }
                base.rgb(&comps)
            }
        }
    }
}

fn cs_kind(pdf: &Pdf, o: &Obj, res: &Dict, depth: usize) -> Cs {
    if depth > 4 {
        return Cs::Other;
    }
    match pdf.resolve(o) {
        Obj::Name(n) => match n.as_str() {
            "DeviceGray" | "G" | "CalGray" => Cs::Gray,
            "DeviceRGB" | "RGB" | "CalRGB" => Cs::Rgb,
            "DeviceCMYK" | "CMYK" => Cs::Cmyk,
            other => match pdf.dict_get(res, "ColorSpace").dict().and_then(|d| d.get(other)) {
                Some(x) => cs_kind(pdf, x, res, depth + 1),
                None => Cs::Other,
            },
        },
        Obj::Array(a) => match a.first().map(|x| pdf.resolve(x)).as_ref().and_then(Obj::name) {
            Some("CalGray") => Cs::Gray,
            Some("CalRGB") | Some("Lab") => Cs::Rgb,
            Some("ICCBased") => match a.get(1).map(|s| pdf.resolve(s)) {
                Some(Obj::Stream(d, ..)) => match pdf.dict_get(&d, "N").int() {
                    Some(1) => Cs::Gray,
                    Some(3) => Cs::Rgb,
                    Some(4) => Cs::Cmyk,
                    _ => Cs::Other,
                },
                _ => Cs::Other,
            },
            Some("Separation") => Cs::Tint,
            _ => Cs::Other,
        },
        _ => Cs::Other,
    }
}

// ---------------------------------------------------------------- the interpreter

#[derive(Clone)]
struct Gs {
    ctm: M,
    fill: [u8; 4],
    stroke: [u8; 4],
    lw: f64,
    fill_cs: Cs,
    stroke_cs: Cs,
    alpha_f: f64,
    alpha_s: f64,
}

struct Ts {
    font: Option<Rc<RFont>>,
    size: f64,
    tc: f64,
    tw: f64,
    th: f64,
    tl: f64,
    rise: f64,
    mode: i64,
    tm: M,
    tlm: M,
}

struct Run {
    glyphs: Vec<Glyph>,
    size: f32,
    angle: f32,
}

type Path = Vec<(Vec<[f32; 2]>, bool)>;

struct R<'p, 'a> {
    pdf: &'p Pdf<'a>,
    page_res: Dict,
    fonts: HashMap<u32, Rc<RFont>>,
    images: HashMap<u32, Arc<Img>>,
    items: Vec<Item>,
    notes: Vec<String>,
    visited: HashSet<u32>,
    next_id: u64,
    ops: usize,
    full: bool,
}

fn flatten(p0: [f32; 2], p1: [f32; 2], p2: [f32; 2], p3: [f32; 2], out: &mut Vec<[f32; 2]>) {
    for i in 1..=10 {
        let t = i as f32 / 10.0;
        let u = 1.0 - t;
        let (a, b, c, d) = (u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t);
        out.push([a * p0[0] + b * p1[0] + c * p2[0] + d * p3[0], a * p0[1] + b * p1[1] + c * p2[1] + d * p3[1]]);
    }
}

impl<'p, 'a> R<'p, 'a> {
    fn note(&mut self, s: &str) {
        if !self.notes.iter().any(|n| n == s) {
            self.notes.push(s.to_string());
        }
    }

    fn push(&mut self, it: Item) {
        if self.items.len() >= MAX_ITEMS {
            if !self.full {
                self.full = true;
                self.note("this page is too complex: drawing stopped after 200,000 items");
            }
            return;
        }
        self.items.push(it);
    }

    fn font_for(&mut self, name: &str, res: &Dict) -> Option<Rc<RFont>> {
        let fo = self.pdf.dict_get(res, "Font").dict().and_then(|d| d.get(name).cloned()).or_else(|| self.pdf.dict_get(&self.page_res.clone(), "Font").dict().and_then(|d| d.get(name).cloned()))?;
        if let Obj::Ref(r) = fo {
            if let Some(f) = self.fonts.get(&r) {
                return Some(f.clone());
            }
            let f = Rc::new(self.pdf.rfont(&fo));
            self.fonts.insert(r, f.clone());
            return Some(f);
        }
        Some(Rc::new(self.pdf.rfont(&fo)))
    }

    fn show(&mut self, ts: &mut Ts, gs: &Gs, s: &[u8], run: &mut Run) {
        let Some(font) = ts.font.clone() else { return };
        let wide = font.base.wide;
        let step = if wide { 2 } else { 1 };
        let mut i = 0;
        while i < s.len() {
            let code = if wide && i + 1 < s.len() { ((s[i] as u32) << 8) | s[i + 1] as u32 } else { s[i] as u32 };
            i += step;
            let (w, text) = font.glyph(code);
            let trm = mul(&[ts.size * ts.th, 0.0, 0.0, ts.size, 0.0, ts.rise], &mul(&ts.tm, &gs.ctm));
            if !text.trim().is_empty() && ts.mode != 3 {
                if run.glyphs.is_empty() {
                    run.size = trm[2].hypot(trm[3]) as f32;
                    run.angle = trm[1].atan2(trm[0]) as f32;
                }
                let [x, y] = apply(&trm, 0.0, 0.0);
                run.glyphs.push(Glyph { s: text, x, y });
            } else if text.is_empty() && !wide && ts.mode != 3 && code > 32 {
                self.note("some text uses a font whose characters could not be worked out and is left out");
            } else if text.is_empty() && wide && ts.mode != 3 {
                self.note("some text uses a font whose characters could not be worked out and is left out");
            }
            let tx = (w / 1000.0 * ts.size + ts.tc + if !wide && code == 32 { ts.tw } else { 0.0 }) * ts.th;
            ts.tm = mul(&[1.0, 0.0, 0.0, 1.0, tx, 0.0], &ts.tm);
        }
    }

    fn flush_run(&mut self, run: Run, ts: &Ts, gs: &Gs) {
        if run.glyphs.is_empty() {
            return;
        }
        let f = ts.font.clone().unwrap_or_else(|| Rc::new(RFont { base: Font::default(), widths: Vec::new(), cid_w: HashMap::new(), dw: 1000.0, kind: FontKind::Sans, bold: false, italic: false }));
        self.push(Item::Text { glyphs: run.glyphs, size: run.size, angle: run.angle, kind: f.kind, bold: f.bold, italic: f.italic, color: gs.fill });
    }

    fn paint(&mut self, path: &Path, gs: &Gs, fill: bool, stroke: bool) {
        if fill {
            let polys: Vec<Vec<[f32; 2]>> = path.iter().filter(|(p, _)| p.len() >= 3).map(|(p, _)| p.clone()).collect();
            if !polys.is_empty() {
                self.push(Item::Fill { polys, color: gs.fill });
            }
        }
        if stroke && !path.is_empty() {
            let scale = (gs.ctm[0] * gs.ctm[3] - gs.ctm[1] * gs.ctm[2]).abs().sqrt();
            let width = ((gs.lw * scale) as f32).max(0.4);
            self.push(Item::Stroke { lines: path.clone(), color: gs.stroke, width });
        }
    }

    fn run(&mut self, content: &[u8], resources: &Dict, gs0: Gs, depth: usize) {
        let mut lx = Lexer::new(content, 0);
        let mut stack: Vec<Obj> = Vec::new();
        let mut gs = gs0;
        let mut gstack: Vec<Gs> = Vec::new();
        let mut ts = Ts { font: None, size: 12.0, tc: 0.0, tw: 0.0, th: 1.0, tl: 0.0, rise: 0.0, mode: 0, tm: ID, tlm: ID };
        let mut path: Path = Vec::new();
        let mut cur: Vec<[f32; 2]> = Vec::new();
        let mut closed = false;
        macro_rules! end_sub {
            () => {
                if !cur.is_empty() {
                    path.push((std::mem::take(&mut cur), closed));
                }
                closed = false;
            };
        }
        loop {
            self.ops += 1;
            if self.ops > 3_000_000 {
                self.note("this page is too complex: interpretation stopped");
                break;
            }
            match lx.object_or_word() {
                Tok::Eof => break,
                Tok::Obj(o) => {
                    stack.push(o);
                    if stack.len() > 64 {
                        stack.remove(0);
                    }
                }
                Tok::ArrayEnd | Tok::DictEnd => {}
                Tok::Word(op) => {
                    let n = stack.len();
                    let a = |back: usize| -> f64 { if n >= back { num(&stack[n - back]) } else { 0.0 } };
                    let nums: Vec<f64> = stack.iter().rev().take_while(|o| o.num().is_some()).map(num).collect::<Vec<_>>().into_iter().rev().collect();
                    match op.as_str() {
                        "q" => gstack.push(gs.clone()),
                        "Q" => {
                            if let Some(g) = gstack.pop() {
                                gs = g;
                            }
                        }
                        "cm" if n >= 6 => gs.ctm = mul(&[a(6), a(5), a(4), a(3), a(2), a(1)], &gs.ctm),
                        "w" => gs.lw = a(1),
                        "g" => {
                            gs.fill_cs = Cs::Gray;
                            gs.fill = colour(Cs::Gray, &[a(1)], gs.alpha_f).unwrap_or(gs.fill);
                        }
                        "G" => {
                            gs.stroke_cs = Cs::Gray;
                            gs.stroke = colour(Cs::Gray, &[a(1)], gs.alpha_s).unwrap_or(gs.stroke);
                        }
                        "rg" => {
                            gs.fill_cs = Cs::Rgb;
                            gs.fill = colour(Cs::Rgb, &[a(3), a(2), a(1)], gs.alpha_f).unwrap_or(gs.fill);
                        }
                        "RG" => {
                            gs.stroke_cs = Cs::Rgb;
                            gs.stroke = colour(Cs::Rgb, &[a(3), a(2), a(1)], gs.alpha_s).unwrap_or(gs.stroke);
                        }
                        "k" => {
                            gs.fill_cs = Cs::Cmyk;
                            gs.fill = colour(Cs::Cmyk, &[a(4), a(3), a(2), a(1)], gs.alpha_f).unwrap_or(gs.fill);
                        }
                        "K" => {
                            gs.stroke_cs = Cs::Cmyk;
                            gs.stroke = colour(Cs::Cmyk, &[a(4), a(3), a(2), a(1)], gs.alpha_s).unwrap_or(gs.stroke);
                        }
                        "cs" | "CS" => {
                            let k = stack.last().map(|o| cs_kind(self.pdf, o, resources, 0)).unwrap_or(Cs::Other);
                            if op == "cs" {
                                gs.fill_cs = k;
                                gs.fill = [0, 0, 0, u8c(gs.alpha_f)];
                            } else {
                                gs.stroke_cs = k;
                                gs.stroke = [0, 0, 0, u8c(gs.alpha_s)];
                            }
                        }
                        "sc" | "scn" | "SC" | "SCN" => {
                            let fillop = op.starts_with('s');
                            let (cs, al) = if fillop { (gs.fill_cs, gs.alpha_f) } else { (gs.stroke_cs, gs.alpha_s) };
                            let c = if matches!(stack.last(), Some(Obj::Name(_))) {
                                self.note("tiling patterns and gradients are not drawn (a grey stands in)");
                                Some([160, 160, 160, u8c(al)])
                            } else {
                                colour(cs, &nums, al)
                            };
                            if let Some(c) = c {
                                if fillop { gs.fill = c } else { gs.stroke = c }
                            }
                        }
                        "gs" => {
                            if let Some(Obj::Name(nm)) = stack.last() {
                                let egs = self.pdf.dict_get(resources, "ExtGState").dict().and_then(|d| d.get(nm.as_str()).cloned()).map(|o| self.pdf.resolve(&o));
                                if let Some(d) = egs.as_ref().and_then(Obj::dict) {
                                    if let Some(v) = self.pdf.dict_get(d, "ca").num() {
                                        gs.alpha_f = v;
                                        gs.fill[3] = u8c(v);
                                    }
                                    if let Some(v) = self.pdf.dict_get(d, "CA").num() {
                                        gs.alpha_s = v;
                                        gs.stroke[3] = u8c(v);
                                    }
                                }
                            }
                        }
                        // ---- paths
                        "m" if n >= 2 => {
                            end_sub!();
                            cur.push(apply(&gs.ctm, a(2), a(1)));
                        }
                        "l" if n >= 2 => {
                            if cur.is_empty() {
                                cur.push(apply(&gs.ctm, a(2), a(1)));
                            } else {
                                cur.push(apply(&gs.ctm, a(2), a(1)));
                            }
                        }
                        "c" | "v" | "y" if n >= 4 => {
                            let p0 = cur.last().copied().unwrap_or([0.0, 0.0]);
                            let (p1, p2, p3) = match op.as_str() {
                                "c" if n >= 6 => (apply(&gs.ctm, a(6), a(5)), apply(&gs.ctm, a(4), a(3)), apply(&gs.ctm, a(2), a(1))),
                                "v" => (p0, apply(&gs.ctm, a(4), a(3)), apply(&gs.ctm, a(2), a(1))),
                                "y" => {
                                    let e = apply(&gs.ctm, a(2), a(1));
                                    (apply(&gs.ctm, a(4), a(3)), e, e)
                                }
                                _ => (p0, p0, p0),
                            };
                            if cur.is_empty() {
                                cur.push(p0);
                            }
                            flatten(p0, p1, p2, p3, &mut cur);
                        }
                        "h" => closed = true,
                        "re" if n >= 4 => {
                            end_sub!();
                            let (x, y, w, h) = (a(4), a(3), a(2), a(1));
                            path.push((vec![apply(&gs.ctm, x, y), apply(&gs.ctm, x + w, y), apply(&gs.ctm, x + w, y + h), apply(&gs.ctm, x, y + h)], true));
                        }
                        "f" | "F" | "f*" => {
                            end_sub!();
                            let p = std::mem::take(&mut path);
                            self.paint(&p, &gs, true, false);
                        }
                        "S" => {
                            end_sub!();
                            let p = std::mem::take(&mut path);
                            self.paint(&p, &gs, false, true);
                        }
                        "s" => {
                            closed = true;
                            end_sub!();
                            let p = std::mem::take(&mut path);
                            self.paint(&p, &gs, false, true);
                        }
                        "B" | "B*" | "b" | "b*" => {
                            if op.starts_with('b') {
                                closed = true;
                            }
                            end_sub!();
                            let p = std::mem::take(&mut path);
                            self.paint(&p, &gs, true, true);
                        }
                        "n" => {
                            cur.clear();
                            closed = false;
                            path.clear();
                        }
                        "sh" => self.note("tiling patterns and gradients are not drawn (a grey stands in)"),
                        // ---- text
                        "BT" => {
                            ts.tm = ID;
                            ts.tlm = ID;
                        }
                        "Tf" if n >= 2 => {
                            ts.size = a(1);
                            if let Obj::Name(nm) = &stack[n - 2] {
                                let nm = nm.clone();
                                ts.font = self.font_for(&nm, resources);
                            }
                        }
                        "Tc" => ts.tc = a(1),
                        "Tw" => ts.tw = a(1),
                        "Tz" => ts.th = a(1) / 100.0,
                        "TL" => ts.tl = a(1),
                        "Ts" => ts.rise = a(1),
                        "Tr" => ts.mode = a(1) as i64,
                        "Td" | "TD" if n >= 2 => {
                            if op == "TD" {
                                ts.tl = -a(1);
                            }
                            ts.tlm = mul(&[1.0, 0.0, 0.0, 1.0, a(2), a(1)], &ts.tlm);
                            ts.tm = ts.tlm;
                        }
                        "Tm" if n >= 6 => {
                            ts.tlm = [a(6), a(5), a(4), a(3), a(2), a(1)];
                            ts.tm = ts.tlm;
                        }
                        "T*" => {
                            ts.tlm = mul(&[1.0, 0.0, 0.0, 1.0, 0.0, -ts.tl], &ts.tlm);
                            ts.tm = ts.tlm;
                        }
                        "Tj" | "'" | "\"" => {
                            if op != "Tj" {
                                if op == "\"" && n >= 3 {
                                    ts.tw = a(3);
                                    ts.tc = a(2);
                                }
                                ts.tlm = mul(&[1.0, 0.0, 0.0, 1.0, 0.0, -ts.tl], &ts.tlm);
                                ts.tm = ts.tlm;
                            }
                            if let Some(Obj::Str(s)) = stack.last() {
                                let s = s.clone();
                                let mut run = Run { glyphs: Vec::new(), size: 0.0, angle: 0.0 };
                                self.show(&mut ts, &gs, &s, &mut run);
                                self.flush_run(run, &ts, &gs);
                            }
                        }
                        "TJ" => {
                            if let Some(Obj::Array(items)) = stack.last() {
                                let items = items.clone();
                                let mut run = Run { glyphs: Vec::new(), size: 0.0, angle: 0.0 };
                                for it in &items {
                                    match it {
                                        Obj::Str(s) => self.show(&mut ts, &gs, s, &mut run),
                                        o => {
                                            if let Some(v) = o.num() {
                                                ts.tm = mul(&[1.0, 0.0, 0.0, 1.0, -v / 1000.0 * ts.size * ts.th, 0.0], &ts.tm);
                                            }
                                        }
                                    }
                                }
                                self.flush_run(run, &ts, &gs);
                            }
                        }
                        // ---- pictures and forms
                        "Do" => {
                            if let (Some(Obj::Name(nm)), true) = (stack.last().cloned(), depth < 8) {
                                self.do_xobject(&nm, resources, &gs, depth);
                            }
                        }
                        "BI" => self.inline_image(content, &mut lx, resources, &gs),
                        _ => {}
                    }
                    stack.clear();
                }
            }
        }
    }

    fn do_xobject(&mut self, name: &str, resources: &Dict, gs: &Gs, depth: usize) {
        let xo = self.pdf.dict_get(resources, "XObject").dict().and_then(|d| d.get(name).cloned()).or_else(|| self.pdf.dict_get(&self.page_res.clone(), "XObject").dict().and_then(|d| d.get(name).cloned()));
        let Some(Obj::Ref(r)) = xo else { return };
        let Some(Obj::Stream(d, s, l)) = self.pdf.get(r) else { return };
        match self.pdf.dict_get(&d, "Subtype").name() {
            Some("Form") => {
                if !self.visited.insert(r) {
                    return;
                }
                if let Some(data) = self.pdf.stream_bytes(r) {
                    let res = self.pdf.dict_get(&d, "Resources").dict().cloned().unwrap_or_else(|| resources.clone());
                    let mut g = gs.clone();
                    if let Obj::Array(m) = self.pdf.dict_get(&d, "Matrix") {
                        if m.len() == 6 {
                            let v: Vec<f64> = m.iter().map(|x| num(&self.pdf.resolve(x))).collect();
                            g.ctm = mul(&[v[0], v[1], v[2], v[3], v[4], v[5]], &g.ctm);
                        }
                    }
                    self.run(&data, &res, g, depth + 1);
                }
                self.visited.remove(&r);
            }
            Some("Image") => {
                let img = if let Some(i) = self.images.get(&r) {
                    Some(i.clone())
                } else {
                    let id = self.next_id;
                    self.next_id += 1;
                    let raw = self.pdf.d[s..s + l].to_vec();
                    let i = self.image(&d, &raw, resources, gs.fill, id);
                    if let Some(i) = &i {
                        self.images.insert(r, i.clone());
                    }
                    i
                };
                if let Some(img) = img {
                    self.place(img, gs);
                }
            }
            _ => {}
        }
    }

    fn place(&mut self, img: Arc<Img>, gs: &Gs) {
        let c = [apply(&gs.ctm, 0.0, 0.0), apply(&gs.ctm, 1.0, 0.0), apply(&gs.ctm, 1.0, 1.0), apply(&gs.ctm, 0.0, 1.0)];
        self.push(Item::Image { corners: c, img });
    }

    fn inline_image(&mut self, content: &[u8], lx: &mut Lexer, resources: &Dict, gs: &Gs) {
        let mut d = Dict::new();
        loop {
            match lx.object_or_word() {
                Tok::Obj(Obj::Name(k)) => {
                    let full = match k.as_str() {
                        "BPC" => "BitsPerComponent",
                        "CS" => "ColorSpace",
                        "D" => "Decode",
                        "DP" => "DecodeParms",
                        "F" => "Filter",
                        "H" => "Height",
                        "IM" => "ImageMask",
                        "W" => "Width",
                        o => o,
                    }
                    .to_string();
                    if let Ok(v) = lx.value() {
                        d.insert(full, v);
                    }
                }
                Tok::Word(w) if w == "ID" => break,
                Tok::Eof => return,
                _ => {}
            }
        }
        let start = (lx.p + 1).min(content.len());
        let filtered = d.contains_key("Filter");
        let end = if !filtered {
            let w = d.get("Width").map(num).unwrap_or(0.0) as usize;
            let h = d.get("Height").map(num).unwrap_or(0.0) as usize;
            let bpc = if matches!(d.get("ImageMask"), Some(Obj::Bool(true))) { 1 } else { d.get("BitsPerComponent").map(num).unwrap_or(8.0) as usize };
            let nc = d.get("ColorSpace").map(|c| cs_kind(self.pdf, c, resources, 0)).map(|c| match c { Cs::Rgb => 3, Cs::Cmyk => 4, _ => 1 }).unwrap_or(1);
            Some((start + (w * nc * bpc).div_ceil(8) * h).min(content.len()))
        } else {
            None
        };
        let mut data_end = content.len();
        let mut after = content.len();
        let mut q = end.unwrap_or(start);
        while let Some(e) = find(content, b"EI", q) {
            let (before, aft) = (content.get(e.wrapping_sub(1)).copied().unwrap_or(b' '), content.get(e + 2).copied().unwrap_or(b' '));
            if is_ws(before) && (is_ws(aft) || e + 2 >= content.len()) {
                data_end = if end.is_some() { end.unwrap() } else { e - 1 };
                after = e + 2;
                break;
            }
            q = e + 2;
        }
        lx.p = after;
        let raw = content[start..data_end.max(start)].to_vec();
        let id = self.next_id;
        self.next_id += 1;
        if let Some(img) = self.image(&d, &raw, resources, gs.fill, id) {
            self.place(img, gs);
        }
    }

    // ---- images

    fn ics(&self, o: &Obj, res: &Dict, depth: usize) -> Option<ICs> {
        if depth > 4 {
            return None;
        }
        match self.pdf.resolve(o) {
            Obj::Name(n) => match n.as_str() {
                "DeviceGray" | "G" | "CalGray" => Some(ICs::Gray),
                "DeviceRGB" | "RGB" | "CalRGB" => Some(ICs::Rgb),
                "DeviceCMYK" | "CMYK" => Some(ICs::Cmyk),
                other => self.ics(self.pdf.dict_get(res, "ColorSpace").dict()?.get(other)?, res, depth + 1),
            },
            Obj::Array(a) => match self.pdf.resolve(a.first()?).name()? {
                "CalGray" => Some(ICs::Gray),
                "CalRGB" | "Lab" => Some(ICs::Rgb),
                "ICCBased" => match self.pdf.resolve(a.get(1)?) {
                    Obj::Stream(d, ..) => match self.pdf.dict_get(&d, "N").int()? {
                        1 => Some(ICs::Gray),
                        3 => Some(ICs::Rgb),
                        4 => Some(ICs::Cmyk),
                        _ => None,
                    },
                    _ => None,
                },
                "Separation" => Some(ICs::Tint),
                "Indexed" | "I" => {
                    let base = self.ics(a.get(1)?, res, depth + 1)?;
                    let hival = self.pdf.resolve(a.get(2)?).int()?.clamp(0, 255) as usize;
                    let table = match a.get(3)? {
                        Obj::Ref(r) => match self.pdf.get(*r)? {
                            Obj::Stream(..) => self.pdf.stream_bytes(*r)?,
                            Obj::Str(s) => s,
                            _ => return None,
                        },
                        Obj::Str(s) => s.clone(),
                        _ => return None,
                    };
                    Some(ICs::Indexed { base: Box::new(base), hival, table })
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn filters(&self, d: &Dict) -> Vec<String> {
        match self.pdf.dict_get(d, "Filter") {
            Obj::Name(n) => vec![n],
            Obj::Array(a) => a.iter().filter_map(|f| self.pdf.resolve(f).name().map(str::to_string)).collect(),
            _ => Vec::new(),
        }
    }

    fn image(&mut self, d: &Dict, raw: &[u8], res: &Dict, fill: [u8; 4], id: u64) -> Option<Arc<Img>> {
        let w = self.pdf.dict_get(d, "Width").int()?.max(0) as usize;
        let h = self.pdf.dict_get(d, "Height").int()?.max(0) as usize;
        if w == 0 || h == 0 || w * h > 400_000_000 {
            return None;
        }
        let mk = |data: ImgData| Some(Arc::new(Img { id, data }));
        let filters = self.filters(d);
        let last = filters.last().map(String::as_str).unwrap_or("");
        let mask = matches!(self.pdf.dict_get(d, "ImageMask"), Obj::Bool(true));
        if matches!(last, "JPXDecode") {
            self.note("JPEG 2000 pictures are not decoded (a grey box stands in)");
            return mk(ImgData::Missing("JPEG 2000"));
        }
        if matches!(last, "CCITTFaxDecode" | "CCF" | "JBIG2Decode") {
            self.note("CCITT and JBIG2 pictures are not decoded (a grey box stands in)");
            return mk(ImgData::Missing(if last == "JBIG2Decode" { "JBIG2" } else { "CCITT fax" }));
        }
        let alpha = self.soft_mask(d, res, w, h);
        if matches!(last, "DCTDecode" | "DCT") {
            if filters.len() != 1 {
                return mk(ImgData::Missing("filtered JPEG"));
            }
            return mk(ImgData::Jpeg { bytes: raw.to_vec(), alpha });
        }
        let data = self.pdf.decode(d, raw);
        if data.is_empty() {
            return None;
        }
        let bpc = if mask { 1 } else { self.pdf.dict_get(d, "BitsPerComponent").int().unwrap_or(8) as usize };
        if ![1, 2, 4, 8, 16].contains(&bpc) {
            return None;
        }
        let invert = matches!(self.pdf.dict_get(d, "Decode"), Obj::Array(a) if a.first().map(|x| num(&self.pdf.resolve(x))) == Some(1.0));
        let step = if w * h > MAX_PIXELS { ((w * h) as f64 / MAX_PIXELS as f64).sqrt().ceil() as usize } else { 1 };
        let (ow, oh) = (w.div_ceil(step), h.div_ceil(step));
        let mut px = vec![0u8; ow * oh * 4];
        if mask {
            let stride = w.div_ceil(8);
            for (oy, y) in (0..h).step_by(step).enumerate() {
                for (ox, x) in (0..w).step_by(step).enumerate() {
                    let bit = data.get(y * stride + x / 8).map(|b| (b >> (7 - x % 8)) & 1).unwrap_or(1);
                    let paint = (bit == 0) != invert;
                    let o = (oy * ow + ox) * 4;
                    px[o..o + 3].copy_from_slice(&fill[..3]);
                    px[o + 3] = if paint { fill[3] } else { 0 };
                }
            }
            return mk(ImgData::Rgba { w: ow as u32, h: oh as u32, px });
        }
        let cs = self.ics(d.get("ColorSpace")?, res, 0)?;
        let nc = cs.comps();
        let stride = (w * nc * bpc).div_ceil(8);
        let indexed = matches!(cs, ICs::Indexed { .. });
        let maxv = (1u32 << bpc.min(8)) - 1;
        for (oy, y) in (0..h).step_by(step).enumerate() {
            let Some(row) = data.get(y * stride..) else { break };
            for (ox, x) in (0..w).step_by(step).enumerate() {
                let mut c = [0u32; 4];
                for (k, slot) in c.iter_mut().enumerate().take(nc) {
                    let i = x * nc + k;
                    let raw = match bpc {
                        8 => row.get(i).copied().unwrap_or(0) as u32,
                        16 => row.get(2 * i).copied().unwrap_or(0) as u32,
                        b => {
                            let bit = i * b;
                            row.get(bit / 8).map(|v| ((*v as u32) >> (8 - b - bit % 8)) & ((1 << b) - 1)).unwrap_or(0)
                        }
                    };
                    *slot = if indexed || bpc >= 8 { raw } else { raw * 255 / maxv };
                    if invert && !indexed && nc == 1 {
                        *slot = 255 - *slot;
                    }
                }
                let rgb = cs.rgb(&c);
                let o = (oy * ow + ox) * 4;
                px[o..o + 3].copy_from_slice(&rgb);
                px[o + 3] = 255;
            }
        }
        if let Some((aw, ah, a)) = alpha {
            for oy in 0..oh {
                for ox in 0..ow {
                    let (ax, ay) = ((ox * aw as usize / ow).min(aw as usize - 1), (oy * ah as usize / oh).min(ah as usize - 1));
                    px[(oy * ow + ox) * 4 + 3] = a.get(ay * aw as usize + ax).copied().unwrap_or(255);
                }
            }
        }
        mk(ImgData::Rgba { w: ow as u32, h: oh as u32, px })
    }

    /// A /SMask (gray) or a stencil /Mask as one alpha byte per pixel.
    fn soft_mask(&mut self, d: &Dict, res: &Dict, _w: usize, _h: usize) -> Option<(u32, u32, Vec<u8>)> {
        let (key, stencil) = if d.contains_key("SMask") { ("SMask", false) } else if matches!(self.pdf.dict_get(d, "Mask"), Obj::Stream(..)) { ("Mask", true) } else { return None };
        let r = if let Some(Obj::Ref(r)) = d.get(key) { *r } else { return None };
        let Some(Obj::Stream(md, s, l)) = self.pdf.get(r) else { return None };
        let (mw, mh) = (self.pdf.dict_get(&md, "Width").int()?.max(1) as usize, self.pdf.dict_get(&md, "Height").int()?.max(1) as usize);
        if mw * mh > MAX_PIXELS * 2 {
            return None;
        }
        let filters = self.filters(&md);
        if filters.iter().any(|f| matches!(f.as_str(), "DCTDecode" | "DCT" | "JPXDecode" | "CCITTFaxDecode" | "JBIG2Decode")) {
            return None;
        }
        let data = self.pdf.decode(&md, &self.pdf.d[s..s + l]);
        let _ = res;
        let mut out = vec![255u8; mw * mh];
        if stencil {
            let stride = mw.div_ceil(8);
            for y in 0..mh {
                for x in 0..mw {
                    let bit = data.get(y * stride + x / 8).map(|b| (b >> (7 - x % 8)) & 1).unwrap_or(0);
                    out[y * mw + x] = if bit == 0 { 255 } else { 0 };
                }
            }
        } else {
            let bpc = self.pdf.dict_get(&md, "BitsPerComponent").int().unwrap_or(8);
            if bpc == 8 {
                for (o, b) in out.iter_mut().zip(data.iter()) {
                    *o = *b;
                }
            } else if bpc == 1 {
                let stride = mw.div_ceil(8);
                for y in 0..mh {
                    for x in 0..mw {
                        out[y * mw + x] = data.get(y * stride + x / 8).map(|b| if (b >> (7 - x % 8)) & 1 == 1 { 255 } else { 0 }).unwrap_or(255);
                    }
                }
            } else {
                return None;
            }
        }
        Some((mw as u32, mh as u32, out))
    }
}
