//! The "Native" tab of the bottom pane: the selected file drawn the way its own program shows it (formatted text,
//! lists, tables, sheet grids, pictures, PDF pages), built by `hfs_analyze::native` and `hfs_analyze::pdf`. The file is
//! read on a worker thread so a large PDF or workbook never freezes the window. Nothing is opened outside HFS and
//! nothing in the file is run.
//!
//! PDF pages are drawn from a display list (`pdf::render_page`): text glyph by glyph where the file puts it, in a
//! Windows system face of the same kind (Times New Roman / Arial / Courier New with bold and italic) because the
//! embedded font programs are not interpreted; filled and stroked paths; pictures. Pages are made one at a time on a
//! worker thread when they are shown.

use eframe::egui::{self, epaint, text::LayoutJob, Align, Align2, Color32, FontFamily, FontId, Pos2, Rect, RichText, Stroke, TextFormat, TextureHandle, Vec2};
use hfs_analyze::native::{self, Align as PAlign, Block, Grid, Native, NativePdf, NativeResult, Para, Section};
use hfs_analyze::pdf::{self, FontKind, ImgData, Item, PageView};
use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;

const INK: Color32 = Color32::from_rgb(25, 25, 25);
/// Blocks drawn at once from a document section; the rest is a page away.
const PAGE: usize = 400;
const BOLD_FAMILY: &str = "hfs-native-bold";
/// Points to screen pixels at "100 %": 96 dpi.
const PX_PER_PT: f32 = 96.0 / 72.0;
const KEEP_PAGES: usize = 6;

pub type Key = (i64, String, usize);

/// The faces found in the Windows font folder.
#[derive(Default)]
pub struct Faces {
    have: HashSet<String>,
    seg_bold: bool,
}

fn face_name(kind: &str, bold: bool, italic: bool) -> String {
    format!("hfs-nat-{kind}-{}{}", bold as u8, italic as u8)
}

fn latin_ok(text: &str) -> bool {
    text.chars().all(|c| (c as u32) < 0x250 || matches!(c, '\u{2013}' | '\u{2014}' | '\u{2018}'..='\u{201e}' | '\u{2022}' | '\u{2026}' | '\u{20ac}' | '\u{2122}' | '\u{fb01}' | '\u{fb02}'))
}

impl Faces {
    /// The family to draw `text` in, and whether italics still have to be faked.
    fn pick(&self, kind: FontKind, bold: bool, italic: bool, text: &str, exact_sans: bool) -> (FontFamily, bool) {
        let key = match kind {
            FontKind::Mono => "mono",
            FontKind::Serif => "serif",
            FontKind::Sans => "sans",
        };
        if latin_ok(text) {
            let exact = face_name(key, bold, italic);
            if self.have.contains(&exact) && (kind != FontKind::Sans || exact_sans || bold || italic) {
                return (FontFamily::Name(exact.into()), false);
            }
            let upright = face_name(key, bold, false);
            if self.have.contains(&upright) && (kind != FontKind::Sans || exact_sans || bold) {
                return (FontFamily::Name(upright.into()), italic);
            }
            if kind == FontKind::Sans && bold && self.seg_bold {
                return (FontFamily::Name(BOLD_FAMILY.into()), italic);
            }
        }
        (if kind == FontKind::Mono { FontFamily::Monospace } else { FontFamily::Proportional }, italic)
    }
}

enum Slot {
    Loading(Receiver<Option<PageView>>),
    Ready(Arc<PageView>),
    Failed,
}

#[derive(Clone, Copy, PartialEq)]
enum Zoom {
    Fit,
    Pct(u32),
}

struct PdfState {
    page: usize,
    zoom: Zoom,
    text_mode: bool,
    slots: HashMap<usize, Slot>,
    tex: HashMap<(usize, u64), Option<TextureHandle>>,
}

impl Default for PdfState {
    fn default() -> Self {
        PdfState { page: 0, zoom: Zoom::Fit, text_mode: true, slots: HashMap::new(), tex: HashMap::new() }
    }
}

#[derive(Default)]
pub struct NativeView {
    key: Option<Key>,
    rx: Option<Receiver<NativeResult>>,
    result: Option<NativeResult>,
    bytes: Option<Arc<[u8]>>,
    section: usize,
    page: usize,
    font_tried: bool,
    faces: Arc<Faces>,
    pdf: PdfState,
    doc_tex: HashMap<usize, Option<TextureHandle>>,
}

impl NativeView {
    pub fn show(&mut self, ui: &mut egui::Ui, key: Key, name: &str, bytes: &Arc<[u8]>) {
        self.load_fonts(ui.ctx());
        if self.key.as_ref() != Some(&key) {
            self.key = Some(key);
            self.result = None;
            self.section = 0;
            self.page = 0;
            self.pdf = PdfState::default();
            self.doc_tex.clear();
            self.bytes = Some(bytes.clone());
            let (tx, rx) = channel();
            self.rx = Some(rx);
            let (b, n, ctx) = (bytes.clone(), name.to_string(), ui.ctx().clone());
            std::thread::spawn(move || {
                let r = native::render(&n, &b);
                let _ = tx.send(r);
                ctx.request_repaint();
            });
        }
        if let Some(rx) = &self.rx {
            match rx.try_recv() {
                Ok(r) => {
                    self.result = Some(r);
                    self.rx = None;
                }
                Err(TryRecvError::Disconnected) => {
                    self.result = Some(NativeResult::Unsupported);
                    self.rx = None;
                }
                Err(TryRecvError::Empty) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Reading the document...");
                    });
                    ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
                    return;
                }
            }
        }
        let Some(result) = self.result.take() else { return };
        match &result {
            NativeResult::Unsupported => {
                ui.label("There is no native view for this file. It works for Word (.docx, .doc), Excel (.xlsx, .xls), RTF and PDF files; use the Text or Hex tab for anything else.");
            }
            NativeResult::Encrypted => {
                ui.label(RichText::new("This file is password protected or encrypted, so it cannot be shown.").color(Color32::from_rgb(220, 150, 40)));
            }
            NativeResult::Doc(doc) => self.doc(ui, doc),
            NativeResult::Pdf(p) => self.pdf_view(ui, p),
        }
        self.result = Some(result);
    }

    fn load_fonts(&mut self, ctx: &egui::Context) {
        if self.font_tried {
            return;
        }
        self.font_tried = true;
        let dir = std::env::var("WINDIR").map(|w| format!("{w}\\Fonts")).unwrap_or_else(|_| "C:\\Windows\\Fonts".into());
        let mut faces = Faces::default();
        let add = |name: &str, file: &str| -> bool {
            match std::fs::read(format!("{dir}\\{file}")) {
                Ok(data) => {
                    ctx.add_font(egui::FontInsert::new(name, egui::FontData::from_owned(data), vec![egui::epaint::text::InsertFontFamily { family: FontFamily::Name(name.into()), priority: egui::epaint::text::FontPriority::Highest }]));
                    true
                }
                Err(_) => false,
            }
        };
        for f in ["segoeuib.ttf", "arialbd.ttf", "calibrib.ttf", "verdanab.ttf"] {
            if add(BOLD_FAMILY, f) {
                faces.seg_bold = true;
                break;
            }
        }
        // (kind, [regular, bold, italic, bold italic])
        let sets: [(&str, [&str; 4]); 3] = [("serif", ["times.ttf", "timesbd.ttf", "timesi.ttf", "timesbi.ttf"]), ("sans", ["arial.ttf", "arialbd.ttf", "ariali.ttf", "arialbi.ttf"]), ("mono", ["cour.ttf", "courbd.ttf", "couri.ttf", "courbi.ttf"])];
        for (kind, files) in sets {
            for (i, file) in files.iter().enumerate() {
                let (bold, italic) = (i & 1 == 1, i & 2 == 2);
                let name = face_name(kind, bold, italic);
                if add(&name, file) {
                    faces.have.insert(name);
                }
            }
        }
        self.faces = Arc::new(faces);
    }

    fn notes(ui: &mut egui::Ui, notes: &[String]) {
        if !notes.is_empty() {
            egui::CollapsingHeader::new(RichText::new(format!("Notes ({})", notes.len())).weak()).id_salt("native_notes").show(ui, |ui| {
                for n in notes {
                    ui.label(RichText::new(n).weak());
                }
            });
        }
    }

    fn doc(&mut self, ui: &mut egui::Ui, doc: &Native) {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(doc.kind).strong());
            if doc.sections.len() > 1 {
                ui.separator();
                let cur = self.section.min(doc.sections.len() - 1);
                if ui.add_enabled(cur > 0, egui::Button::new("<")).clicked() {
                    self.section = cur - 1;
                    self.page = 0;
                }
                egui::ComboBox::from_id_salt("native_section").width(220.0).selected_text(doc.sections[cur].title.clone()).show_ui(ui, |ui| {
                    for (i, s) in doc.sections.iter().enumerate() {
                        if ui.selectable_label(i == cur, &s.title).clicked() {
                            self.section = i;
                            self.page = 0;
                        }
                    }
                });
                if ui.add_enabled(cur + 1 < doc.sections.len(), egui::Button::new(">")).clicked() {
                    self.section = cur + 1;
                    self.page = 0;
                }
                ui.label(RichText::new(format!("{} of {}", cur + 1, doc.sections.len())).weak());
            }
        });
        Self::notes(ui, &doc.notes);
        ui.separator();
        let Some(sec) = doc.sections.get(self.section.min(doc.sections.len().saturating_sub(1))) else {
            ui.label("The document has no content to show.");
            return;
        };
        if let [Block::Grid(g)] = sec.blocks.as_slice() {
            grid(ui, g, &sec.title);
            return;
        }
        self.blocks(ui, sec, doc.paper);
    }

    fn blocks(&mut self, ui: &mut egui::Ui, sec: &Section, paper: Option<native::Paper>) {
        let pages = sec.blocks.len().div_ceil(PAGE).max(1);
        self.page = self.page.min(pages - 1);
        if pages > 1 {
            ui.horizontal(|ui| {
                if ui.add_enabled(self.page > 0, egui::Button::new("< Earlier")).clicked() {
                    self.page -= 1;
                }
                ui.label(format!("part {} of {} (blocks {}-{} of {})", self.page + 1, pages, self.page * PAGE + 1, ((self.page + 1) * PAGE).min(sec.blocks.len()), sec.blocks.len()));
                if ui.add_enabled(self.page + 1 < pages, egui::Button::new("Later >")).clicked() {
                    self.page += 1;
                }
            });
        }
        let fc = self.faces.clone();
        let base = (self.page * PAGE).min(sec.blocks.len());
        let part = &sec.blocks[base..((self.page + 1) * PAGE).min(sec.blocks.len())];
        let tex = &mut self.doc_tex;
        let salt = ("native_doc", self.page);
        let scroll = if paper.is_some() { egui::ScrollArea::both() } else { egui::ScrollArea::vertical() };
        scroll.auto_shrink([false; 2]).id_salt(salt).show(ui, |ui| {
            let draw = |ui: &mut egui::Ui, tex: &mut HashMap<usize, Option<TextureHandle>>| {
                ui.visuals_mut().override_text_color = Some(INK);
                if part.is_empty() {
                    ui.label("(empty)");
                }
                for (bi, b) in part.iter().enumerate() {
                    match b {
                        Block::Para(p) => para(ui, p, ui.available_width(), &fc),
                        Block::Table(rows) => table(ui, rows, &fc),
                        Block::Grid(g) => grid(ui, g, &sec.title),
                        Block::Image(pic) => picture(ui, pic, tex, base + bi),
                        Block::Rule => {
                            ui.add_space(4.0);
                            ui.separator();
                            ui.label(RichText::new("page break").small().color(Color32::GRAY));
                            ui.add_space(4.0);
                        }
                    }
                }
            };
            match paper {
                // A sheet of the file's own paper size: text runs between its margins.
                Some(p) => {
                    let (w, ml, mr, mt, mb) = (p.w * 1.2, p.left * 1.2, p.right * 1.2, p.top * 1.2, p.bottom * 1.2);
                    let side = ((ui.available_width() - w) / 2.0).max(0.0);
                    ui.horizontal_top(|ui| {
                        ui.add_space(side);
                        egui::Frame::new().fill(Color32::WHITE).stroke(Stroke::new(1.0, Color32::from_gray(170))).inner_margin(egui::Margin { left: ml as i8, right: mr as i8, top: mt as i8, bottom: mb as i8 }).show(ui, |ui| {
                            ui.set_width((w - ml - mr).max(100.0));
                            ui.set_min_height((p.h * 1.2 - mt - mb).max(100.0));
                            draw(ui, tex);
                        });
                    });
                }
                None => {
                    egui::Frame::new().fill(Color32::WHITE).inner_margin(egui::Margin::same(18)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        draw(ui, tex);
                    });
                }
            }
        });
    }

    // ------------------------------------------------------------ PDF

    fn pdf_view(&mut self, ui: &mut egui::Ui, doc: &NativePdf) {
        let pages = doc.pages.max(1);
        self.pdf.page = self.pdf.page.min(pages - 1);
        self.pump_pages(ui.ctx());
        let mut notes = doc.notes.clone();
        if let Some(Slot::Ready(v)) = self.pdf.slots.get(&self.pdf.page) {
            notes.extend(v.notes.iter().cloned());
        }
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("PDF document").strong());
            ui.separator();
            let cur = self.pdf.page;
            if ui.add_enabled(cur > 0, egui::Button::new("<")).clicked() {
                self.pdf.page -= 1;
            }
            let mut shown = cur + 1;
            if ui.add(egui::DragValue::new(&mut shown).range(1..=pages).speed(0.2)).changed() {
                self.pdf.page = shown.clamp(1, pages) - 1;
            }
            ui.label(format!("of {pages}"));
            if ui.add_enabled(cur + 1 < pages, egui::Button::new(">")).clicked() {
                self.pdf.page += 1;
            }
            ui.separator();
            let label = match self.pdf.zoom {
                Zoom::Fit => "Fit width".to_string(),
                Zoom::Pct(p) => format!("{p} %"),
            };
            egui::ComboBox::from_id_salt("native_pdf_zoom").width(90.0).selected_text(label).show_ui(ui, |ui| {
                ui.selectable_value(&mut self.pdf.zoom, Zoom::Fit, "Fit width");
                for p in [50u32, 75, 100, 125, 150, 200, 300] {
                    ui.selectable_value(&mut self.pdf.zoom, Zoom::Pct(p), format!("{p} %"));
                }
            });
            ui.separator();
            ui.selectable_value(&mut self.pdf.text_mode, false, "Page");
            ui.selectable_value(&mut self.pdf.text_mode, true, "Text");
        });
        Self::notes(ui, &notes);
        if !doc.props.is_empty() {
            egui::CollapsingHeader::new(RichText::new("Properties").weak()).id_salt("native_pdf_props").show(ui, |ui| {
                for (k, v) in &doc.props {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(format!("{k}:")).strong());
                        ui.add(egui::Label::new(v).selectable(true));
                    });
                }
            });
        }
        ui.separator();
        let page = self.pdf.page;
        if self.pdf.text_mode {
            let text = doc.texts.get(page).map(String::as_str).unwrap_or("");
            egui::ScrollArea::vertical().auto_shrink([false; 2]).id_salt(("native_pdf_text", page)).show(ui, |ui| {
                egui::Frame::new().fill(Color32::WHITE).inner_margin(egui::Margin::same(18)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.visuals_mut().override_text_color = Some(INK);
                    if text.trim().is_empty() {
                        ui.label("This page has no text (a scan or a picture).");
                    }
                    let fc = self.faces.clone();
                    for l in text.lines() {
                        para(ui, &Para::plain(l), ui.available_width(), &fc);
                    }
                });
            });
            return;
        }
        // Make the page being looked at, and its neighbour, ahead of time.
        self.request_page(ui.ctx(), page);
        if page + 1 < pages {
            self.request_page(ui.ctx(), page + 1);
        }
        let fc = self.faces.clone();
        match self.pdf.slots.get(&page) {
            Some(Slot::Ready(v)) => {
                let v = v.clone();
                let zoom = self.pdf.zoom;
                let tex = &mut self.pdf.tex;
                egui::ScrollArea::both().auto_shrink([false; 2]).id_salt(("native_pdf_page", page)).show(ui, |ui| draw_page(ui, &v, page, zoom, tex, &fc));
            }
            Some(Slot::Failed) => {
                ui.label("This page could not be drawn.");
            }
            _ => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Drawing the page...");
                });
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(80));
            }
        }
    }

    fn request_page(&mut self, ctx: &egui::Context, page: usize) {
        if self.pdf.slots.contains_key(&page) {
            return;
        }
        let Some(bytes) = self.bytes.clone() else { return };
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(pdf::render_page(&bytes, page));
            ctx.request_repaint();
        });
        self.pdf.slots.insert(page, Slot::Loading(rx));
        // Keep only the pages near the current one.
        if self.pdf.slots.len() > KEEP_PAGES {
            let cur = self.pdf.page;
            let far = self.pdf.slots.keys().copied().max_by_key(|p| p.abs_diff(cur));
            if let Some(f) = far.filter(|f| *f != cur && *f != page) {
                self.pdf.slots.remove(&f);
                self.pdf.tex.retain(|(p, _), _| *p != f);
            }
        }
    }

    fn pump_pages(&mut self, ctx: &egui::Context) {
        let mut done = Vec::new();
        for (p, s) in self.pdf.slots.iter() {
            if let Slot::Loading(rx) = s {
                match rx.try_recv() {
                    Ok(v) => done.push((*p, v)),
                    Err(TryRecvError::Disconnected) => done.push((*p, None)),
                    Err(TryRecvError::Empty) => ctx.request_repaint_after(std::time::Duration::from_millis(80)),
                }
            }
        }
        for (p, v) in done {
            self.pdf.slots.insert(p, v.map(|v| Slot::Ready(Arc::new(v))).unwrap_or(Slot::Failed));
        }
    }
}

// ---------------------------------------------------------------- drawing a PDF page

fn col([r, g, b, a]: [u8; 4]) -> Color32 {
    Color32::from_rgba_unmultiplied(r, g, b, a)
}

fn is_axis_rect(p: &[Pos2]) -> Option<Rect> {
    if p.len() != 4 {
        return None;
    }
    let eq = |a: f32, b: f32| (a - b).abs() < 0.01;
    let ok = (eq(p[0].x, p[1].x) && eq(p[1].y, p[2].y) && eq(p[2].x, p[3].x) && eq(p[3].y, p[0].y)) || (eq(p[0].y, p[1].y) && eq(p[1].x, p[2].x) && eq(p[2].y, p[3].y) && eq(p[3].x, p[0].x));
    ok.then(|| Rect::from_points(p))
}

fn in_tri(p: Pos2, a: Pos2, b: Pos2, c: Pos2) -> bool {
    let s = |p1: Pos2, p2: Pos2, p3: Pos2| (p1.x - p3.x) * (p2.y - p3.y) - (p2.x - p3.x) * (p1.y - p3.y);
    let (d1, d2, d3) = (s(p, a, b), s(p, b, c), s(p, c, a));
    !((d1 < 0.0 || d2 < 0.0 || d3 < 0.0) && (d1 > 0.0 || d2 > 0.0 || d3 > 0.0))
}

/// Triangles (indices) of a simple polygon by ear clipping; polygons with holes or crossings come out approximately.
fn triangulate(p: &[Pos2]) -> Vec<[u32; 3]> {
    let n = p.len();
    if n < 3 {
        return Vec::new();
    }
    let fan = |idx: &[usize], out: &mut Vec<[u32; 3]>| {
        for k in 1..idx.len().saturating_sub(1) {
            out.push([idx[0] as u32, idx[k] as u32, idx[k + 1] as u32]);
        }
    };
    let mut idx: Vec<usize> = (0..n).collect();
    let mut out = Vec::new();
    if n > 300 {
        fan(&idx, &mut out);
        return out;
    }
    let area: f32 = (0..n).map(|i| (p[i].x * p[(i + 1) % n].y) - (p[(i + 1) % n].x * p[i].y)).sum();
    let sign = if area >= 0.0 { 1.0 } else { -1.0 };
    while idx.len() > 3 {
        let len = idx.len();
        let mut clipped = false;
        for k in 0..len {
            let (a, b, c) = (idx[(k + len - 1) % len], idx[k], idx[(k + 1) % len]);
            let cross = (p[b].x - p[a].x) * (p[c].y - p[b].y) - (p[b].y - p[a].y) * (p[c].x - p[b].x);
            if cross * sign <= 0.0 {
                continue;
            }
            if idx.iter().any(|&o| o != a && o != b && o != c && in_tri(p[o], p[a], p[b], p[c])) {
                continue;
            }
            out.push([a as u32, b as u32, c as u32]);
            idx.remove(k);
            clipped = true;
            break;
        }
        if !clipped {
            break;
        }
    }
    fan(&idx, &mut out);
    out
}

fn pdf_texture(ctx: &egui::Context, page: usize, img: &pdf::Img, cache: &mut HashMap<(usize, u64), Option<TextureHandle>>) -> Option<TextureHandle> {
    if let Some(t) = cache.get(&(page, img.id)) {
        return t.clone();
    }
    let color = match &img.data {
        ImgData::Rgba { w, h, px } => Some(egui::ColorImage::from_rgba_unmultiplied([*w as usize, *h as usize], px)),
        ImgData::Jpeg { bytes, alpha } => image::load_from_memory(bytes).ok().map(|d| {
            let mut rgba = d.to_rgba8();
            let (w, h) = rgba.dimensions();
            if let Some((aw, ah, a)) = alpha {
                for y in 0..h {
                    for x in 0..w {
                        let (ax, ay) = ((x as usize * *aw as usize / w as usize).min(*aw as usize - 1), (y as usize * *ah as usize / h as usize).min(*ah as usize - 1));
                        rgba.get_pixel_mut(x, y).0[3] = a.get(ay * *aw as usize + ax).copied().unwrap_or(255);
                    }
                }
            }
            egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], rgba.as_raw())
        }),
        ImgData::Missing(_) => None,
    };
    let t = color.map(|c| ctx.load_texture(format!("pdf-{page}-{}", img.id), c, egui::TextureOptions::LINEAR));
    cache.insert((page, img.id), t.clone());
    t
}

fn draw_page(ui: &mut egui::Ui, v: &PageView, page: usize, zoom: Zoom, tex: &mut HashMap<(usize, u64), Option<TextureHandle>>, fc: &Faces) {
    let pad = 12.0;
    let scale = match zoom {
        Zoom::Fit => ((ui.available_width() - 2.0 * pad) / v.width.max(1.0)).clamp(0.2, 6.0),
        Zoom::Pct(p) => p as f32 / 100.0 * PX_PER_PT,
    };
    let size = Vec2::new(v.width * scale, v.height * scale);
    let (outer, _) = ui.allocate_exact_size(Vec2::new(size.x.max(ui.available_width()) + 0.0, size.y + 2.0 * pad), egui::Sense::hover());
    let origin = Pos2::new(outer.min.x + ((outer.width() - size.x) / 2.0).max(pad), outer.min.y + pad);
    let rect = Rect::from_min_size(origin, size);
    let painter = ui.painter_at(ui.clip_rect());
    painter.rect_filled(rect.translate(Vec2::new(3.0, 3.0)), 0.0, Color32::from_black_alpha(50));
    painter.rect_filled(rect, 0.0, Color32::WHITE);
    let page_painter = painter.with_clip_rect(rect.intersect(ui.clip_rect()));
    let vis = page_painter.clip_rect();
    let to = |p: [f32; 2]| Pos2::new(origin.x + p[0] * scale, origin.y + p[1] * scale);
    let ctx = ui.ctx().clone();
    for it in &v.items {
        match it {
            Item::Fill { polys, color } => {
                let c = col(*color);
                for poly in polys {
                    let pts: Vec<Pos2> = {
                        let mut out: Vec<Pos2> = Vec::with_capacity(poly.len());
                        for p in poly {
                            let q = to(*p);
                            if out.last().is_none_or(|l| (l.x - q.x).abs() > 0.01 || (l.y - q.y).abs() > 0.01) {
                                out.push(q);
                            }
                        }
                        if out.len() > 1 && (out[0].x - out[out.len() - 1].x).abs() < 0.01 && (out[0].y - out[out.len() - 1].y).abs() < 0.01 {
                            out.pop();
                        }
                        out
                    };
                    if pts.len() < 3 {
                        continue;
                    }
                    let bb = Rect::from_points(&pts);
                    if !bb.intersects(vis) {
                        continue;
                    }
                    if let Some(r) = is_axis_rect(&pts) {
                        page_painter.rect_filled(r, 0.0, c);
                    } else {
                        let mut mesh = epaint::Mesh::default();
                        for p in &pts {
                            mesh.vertices.push(epaint::Vertex { pos: *p, uv: epaint::WHITE_UV, color: c });
                        }
                        for t in triangulate(&pts) {
                            mesh.indices.extend_from_slice(&t);
                        }
                        page_painter.add(epaint::Shape::mesh(mesh));
                    }
                }
            }
            Item::Stroke { lines, color, width } => {
                let stroke = Stroke::new((*width * scale).max(0.6), col(*color));
                for (pts, closed) in lines {
                    let mut pts: Vec<Pos2> = pts.iter().map(|p| to(*p)).collect();
                    if pts.len() < 2 || !Rect::from_points(&pts).expand(stroke.width).intersects(vis) {
                        continue;
                    }
                    if *closed {
                        pts.push(pts[0]);
                    }
                    page_painter.add(epaint::Shape::line(pts, stroke));
                }
            }
            Item::Text { glyphs, size, angle, kind, bold, italic, color } => {
                let px = (*size * scale).clamp(1.0, 600.0);
                if px < 2.0 {
                    // Too small to read: a grey line stands in for the run.
                    if let (Some(a), Some(b)) = (glyphs.first(), glyphs.last()) {
                        page_painter.line_segment([to([a.x, a.y]), to([b.x, b.y])], Stroke::new(px.max(0.5) * 0.6, Color32::from_gray(150)));
                    }
                    continue;
                }
                let c = col(*color);
                for g in glyphs {
                    let at = to([g.x, g.y]);
                    if at.x < vis.min.x - px * 2.0 || at.x > vis.max.x + px * 2.0 || at.y < vis.min.y - px * 2.0 || at.y > vis.max.y + px * 2.0 {
                        continue;
                    }
                    let (family, synth) = fc.pick(*kind, *bold, *italic, &g.s, true);
                    let font = FontId::new(px, family);
                    let galley = if synth {
                        let mut job = LayoutJob::default();
                        job.append(&g.s, 0.0, TextFormat { font_id: font, color: c, italics: true, ..Default::default() });
                        ui.fonts_mut(|f| f.layout_job(job))
                    } else {
                        ui.fonts_mut(|f| f.layout_no_wrap(g.s.clone(), font, c))
                    };
                    let ascent = galley.rows.first().and_then(|r| r.glyphs.first()).map(|gl| gl.font_ascent).unwrap_or(px * 0.8);
                    if *angle == 0.0 {
                        page_painter.galley(Pos2::new(at.x, at.y - ascent), galley, c);
                    } else {
                        let (s, co) = angle.sin_cos();
                        let top = Pos2::new(at.x + ascent * s, at.y - ascent * co);
                        page_painter.add(epaint::TextShape::new(top, galley, c).with_angle(*angle));
                    }
                }
            }
            Item::Image { corners, img } => {
                let pos: Vec<Pos2> = corners.iter().map(|p| to(*p)).collect();
                if !Rect::from_points(&pos).intersects(vis) {
                    continue;
                }
                match pdf_texture(&ctx, page, img, tex) {
                    Some(t) => {
                        let mut mesh = epaint::Mesh::with_texture(t.id());
                        let uvs = [Pos2::new(0.0, 1.0), Pos2::new(1.0, 1.0), Pos2::new(1.0, 0.0), Pos2::new(0.0, 0.0)];
                        for (p, uv) in pos.iter().zip(uvs) {
                            mesh.vertices.push(epaint::Vertex { pos: *p, uv, color: Color32::WHITE });
                        }
                        mesh.indices.extend_from_slice(&[0, 1, 2, 0, 2, 3]);
                        page_painter.add(epaint::Shape::mesh(mesh));
                    }
                    None => {
                        let r = Rect::from_points(&pos);
                        page_painter.rect_filled(r, 0.0, Color32::from_gray(225));
                        page_painter.rect_stroke(r, 0.0, Stroke::new(1.0, Color32::from_gray(160)), egui::StrokeKind::Inside);
                        let what = match &img.data {
                            ImgData::Missing(w) => format!("{w} picture (not decoded)"),
                            _ => "picture (could not be decoded)".to_string(),
                        };
                        page_painter.text(r.center(), Align2::CENTER_CENTER, what, FontId::proportional(12.0), Color32::from_gray(90));
                    }
                }
            }
        }
    }
    painter.rect_stroke(rect, 0.0, Stroke::new(1.0, Color32::from_gray(150)), egui::StrokeKind::Outside);
}

// ---------------------------------------------------------------- documents

/// Points to screen size: 12 pt body text reads as about 14 px.
fn px(pt: f32) -> f32 {
    pt * 1.2
}

fn rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

fn picture(ui: &mut egui::Ui, pic: &native::Pic, cache: &mut HashMap<usize, Option<TextureHandle>>, idx: usize) {
    let tex = cache
        .entry(idx)
        .or_insert_with(|| {
            let d = image::load_from_memory(&pic.bytes).ok()?;
            let rgba = d.to_rgba8();
            let (w, h) = rgba.dimensions();
            Some(ui.ctx().load_texture(format!("rtf-pic-{idx}"), egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], rgba.as_raw()), egui::TextureOptions::LINEAR))
        })
        .clone();
    match tex {
        Some(t) => {
            let mut size = Vec2::new(px(pic.w), px(pic.h));
            let avail = ui.available_width();
            if size.x > avail {
                size *= avail / size.x;
            }
            ui.add(egui::Image::from_texture(egui::load::SizedTexture::new(t.id(), size)));
        }
        None => {
            ui.label(RichText::new("(picture that could not be decoded)").weak());
        }
    }
    ui.add_space(4.0);
}

fn para_job(p: &Para, width: f32, fc: &Faces) -> LayoutJob {
    let mut job = LayoutJob::default();
    job.wrap.max_width = width.max(40.0);
    job.halign = match p.align {
        PAlign::Center => Align::Center,
        PAlign::Right => Align::RIGHT,
        _ => Align::LEFT,
    };
    let heading_px = [0.0, 26.0, 21.0, 18.0, 16.0, 15.0, 14.0][p.heading.min(6) as usize];
    if p.spans.is_empty() {
        job.append(" ", 0.0, TextFormat { font_id: FontId::proportional(if heading_px > 0.0 { heading_px } else { 14.0 }), color: INK, ..Default::default() });
    }
    for s in &p.spans {
        let st = &s.style;
        let mut size = st.size.map(px).unwrap_or(if heading_px > 0.0 { heading_px } else { 14.0 });
        if st.sup || st.sub {
            size *= 0.7;
        }
        let bold = st.bold || p.heading > 0;
        let color = st.color.map(rgb).unwrap_or(INK);
        let kind = if st.mono {
            FontKind::Mono
        } else if st.serif {
            FontKind::Serif
        } else {
            FontKind::Sans
        };
        let (family, synth_italic) = fc.pick(kind, bold, st.italic, &s.text, false);
        let have_face = !matches!(&family, FontFamily::Proportional | FontFamily::Monospace);
        // Without a bold face, bold text is drawn a shade darker so it still stands out.
        let color = if bold && !have_face && st.color.is_none() { Color32::BLACK } else { color };
        job.append(
            &s.text,
            0.0,
            TextFormat {
                font_id: FontId::new(size, family),
                color,
                background: st.bg.map(rgb).unwrap_or(Color32::TRANSPARENT),
                italics: synth_italic,
                underline: if st.underline { Stroke::new(1.0, color) } else { Stroke::NONE },
                strikethrough: if st.strike { Stroke::new(1.0, color) } else { Stroke::NONE },
                valign: if st.sup { Align::TOP } else if st.sub { Align::BOTTOM } else { Align::Center },
                ..Default::default()
            },
        );
    }
    job
}

fn para(ui: &mut egui::Ui, p: &Para, width: f32, fc: &Faces) {
    let indent = p.indent.min(width * 0.6);
    match &p.bullet {
        Some(b) => {
            ui.horizontal_top(|ui| {
                ui.add_space(indent.max(14.0) - 14.0);
                ui.add_sized([24.0, 16.0], egui::Label::new(RichText::new(b).color(INK)));
                let w = ui.available_width();
                ui.add(egui::Label::new(para_job(p, w, fc)).selectable(true));
            });
        }
        None => {
            ui.horizontal_top(|ui| {
                ui.add_space(indent);
                let w = (width - indent).max(60.0);
                ui.add(egui::Label::new(para_job(p, w, fc)).selectable(true));
            });
        }
    }
    ui.add_space(if p.heading > 0 { 6.0 } else { 2.0 });
}

fn table(ui: &mut egui::Ui, rows: &[Vec<Vec<Para>>], fc: &Faces) {
    let cols = rows.iter().map(Vec::len).max().unwrap_or(1).max(1);
    let cell_w = ((ui.available_width() - 12.0 * cols as f32) / cols as f32).max(80.0);
    egui::Frame::new().stroke(Stroke::new(1.0, Color32::from_gray(190))).inner_margin(egui::Margin::same(2)).show(ui, |ui| {
        egui::Grid::new(ui.next_auto_id()).striped(true).spacing([10.0, 4.0]).show(ui, |ui| {
            for r in rows {
                for c in r {
                    ui.vertical(|ui| {
                        ui.set_max_width(cell_w);
                        for p in c {
                            para(ui, p, cell_w, fc);
                        }
                    });
                }
                ui.end_row();
            }
        });
    });
    ui.add_space(6.0);
}

fn col_name(mut i: usize) -> String {
    let mut s = String::new();
    loop {
        s.insert(0, (b'A' + (i % 26) as u8) as char);
        if i < 26 {
            break;
        }
        i = i / 26 - 1;
    }
    s
}

fn grid(ui: &mut egui::Ui, g: &Grid, title: &str) {
    if g.rows.is_empty() {
        ui.label("This sheet is empty.");
        return;
    }
    // Column widths from the first rows' longest text, in characters.
    let mut widths = vec![4usize; g.cols.max(1)];
    for r in g.rows.iter().take(300) {
        for (i, c) in r.cells.iter().enumerate() {
            widths[i] = widths[i].max(c.text.chars().take(60).count());
        }
    }
    let px_w: Vec<f32> = widths.iter().map(|w| (*w as f32 * 7.2 + 14.0).clamp(46.0, 420.0)).collect();
    let row_h = 20.0;
    let total = g.rows.len() + 1;
    egui::ScrollArea::both().auto_shrink([false; 2]).id_salt(("native_grid", title)).show_rows(ui, row_h, total, |ui, range| {
        ui.spacing_mut().item_spacing = egui::vec2(0.0, 0.0);
        for idx in range {
            ui.horizontal(|ui| {
                if idx == 0 {
                    ui.add_sized([56.0, row_h], egui::Label::new(""));
                    for (i, w) in px_w.iter().enumerate() {
                        let hidden = g.hidden_cols.get(i).copied().unwrap_or(false);
                        let t = if hidden { format!("{} (hidden)", col_name(i)) } else { col_name(i) };
                        ui.add_sized([*w, row_h], egui::Label::new(RichText::new(t).strong().weak()));
                    }
                    return;
                }
                let r = &g.rows[idx - 1];
                let num = if r.hidden { format!("{} hidden", r.num) } else { r.num.to_string() };
                ui.add_sized([56.0, row_h], egui::Label::new(RichText::new(num).weak().small()));
                for (i, w) in px_w.iter().enumerate() {
                    let hidden = r.hidden || g.hidden_cols.get(i).copied().unwrap_or(false);
                    match r.cells.get(i) {
                        Some(c) if !c.text.is_empty() || c.formula.is_some() => {
                            let mut t = RichText::new(&c.text);
                            if hidden {
                                t = t.weak().italics();
                            }
                            let resp = ui.add_sized([*w, row_h], egui::Label::new(t).truncate().selectable(true));
                            let tip = match &c.formula {
                                Some(f) => format!("={f}\n{}", c.text),
                                None => c.text.clone(),
                            };
                            if c.formula.is_some() || c.text.chars().count() > widths[i].min(60) {
                                resp.on_hover_text(tip);
                            }
                        }
                        _ => {
                            ui.add_space(*w);
                        }
                    }
                }
            });
        }
    });
}
