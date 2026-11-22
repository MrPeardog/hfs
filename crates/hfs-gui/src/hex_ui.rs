//! The hex pane: offsets, hex and text columns, click and drag selection, go to offset, find, and a data inspector
//! that shows what the selected bytes could be (see `hex_inspect`).

use eframe::egui::{self, Align2, Color32, FontId, Pos2, Rect, RichText, Sense, Vec2};

use crate::hex_inspect::{find, find_back, hex_string, inspect, parse_pattern};

const SELECT: Color32 = Color32::from_rgba_premultiplied(60, 110, 190, 190);
const FOUND: Color32 = Color32::from_rgba_premultiplied(200, 150, 30, 120);
const GOOD: Color32 = Color32::from_rgb(90, 180, 110);
const WARN: Color32 = Color32::from_rgb(220, 160, 60);

/// Columns of the line: 8 digits of offset, 2 spaces, 16 hex bytes (a gap after the eighth), a space, 16 text characters.
const HEX_COL: usize = 10;
const ASCII_COL: usize = 10 + 49 + 1;

#[derive(Default)]
pub struct HexView {
    /// What is shown now; the selection resets when it changes.
    key: Option<(i64, String, usize)>,
    anchor: Option<usize>,
    head: usize,
    goto: String,
    find: String,
    find_utf16: bool,
    note: String,
    scroll_to: Option<usize>,
    found: Option<(usize, usize)>,
    drag_from: Option<usize>,
    pub bookmark_text: String,
    /// Select this (offset, length) as soon as data is shown (test hook).
    pub pending: Option<(usize, usize)>,
    /// The data inspector is drawn elsewhere (the side pane's Inspector tab) by `show_inspector`, not beside the bytes.
    pub external_inspector: bool,
}

/// What the pane wants the application to do.
#[derive(Default)]
pub struct HexActions {
    /// Bookmark the selection.
    pub bookmark: Option<HexMark>,
}

/// A hex selection to bookmark: the comment, the readable text of the bytes (for the Bookmarks tab and the reports),
/// and where the bytes are.
pub struct HexMark {
    pub comment: String,
    pub excerpt: String,
    pub offset: usize,
    pub length: usize,
}

/// The selected bytes as the examiner would read them: the ASCII column, the same bytes read as UTF-16 when they
/// look like it (Windows stores names that way, e.g. in a Recycle Bin `$I` file), and the hex.
pub fn excerpt_of(sel: &[u8]) -> String {
    const CAP: usize = 4096;
    let shown = &sel[..sel.len().min(CAP)];
    let ascii: String = shown.iter().map(|&c| if (0x20..0x7F).contains(&c) { c as char } else { '.' }).collect();
    let mut s = format!("ASCII: {ascii}");
    if shown.len() >= 4 {
        let zeros = shown.iter().skip(1).step_by(2).filter(|&&c| c == 0).count();
        if zeros * 10 >= (shown.len() / 2) * 4 {
            let u: Vec<u16> = shown.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            let t: String = String::from_utf16_lossy(&u).chars().map(|c| if c.is_control() { '.' } else { c }).collect();
            s.push_str(&format!("
UTF-16: {t}"));
        }
    }
    s.push_str(&format!("
Hex: {}", hex_string(shown, CAP)));
    if sel.len() > CAP {
        s.push_str(&format!("
(first {CAP} of {} bytes)", sel.len()));
    }
    s
}

impl HexView {
    /// Select `len` bytes from `offset` (used by hooks and by "show hit" actions).
    pub fn select(&mut self, offset: usize, len: usize) {
        self.anchor = Some(offset);
        self.head = offset + len.max(1) - 1;
        self.scroll_to = Some(offset / 16);
    }

    fn range(&self) -> Option<(usize, usize)> {
        self.anchor.map(|a| (a.min(self.head), a.max(self.head)))
    }

    /// Draw the pane. `bookmarkable` allows the Bookmark button (a file is open, not a carved range).
    pub fn show(&mut self, ui: &mut egui::Ui, id: &str, key: (i64, String, usize), data: &[u8], bookmarkable: bool) -> HexActions {
        let mut actions = HexActions::default();
        if self.key.as_ref() != Some(&key) {
            self.key = Some(key);
            self.anchor = None;
            self.found = None;
            self.note.clear();
            self.scroll_to = Some(0);
            if let Some((o, l)) = self.pending.take() {
                self.select(o, l);
            }
        }
        if !self.external_inspector {
            egui::Panel::right(format!("hex_inspector_{id}")).resizable(true).default_size(330.0).size_range(240.0..=560.0).show(ui, |ui| {
                self.inspector(ui, data, bookmarkable, &mut actions);
            });
        }
        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let g = ui.add(egui::TextEdit::singleline(&mut self.goto).desired_width(90.0).hint_text("go to 0x..."));
                if (ui.small_button("Go").clicked() || (g.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))) && !self.goto.trim().is_empty() {
                    let t = self.goto.trim();
                    let parsed = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).map(|h| usize::from_str_radix(h, 16)).unwrap_or_else(|| t.parse::<usize>());
                    match parsed {
                        Ok(o) if o < data.len() => {
                            self.select(o, 1);
                            self.note.clear();
                        }
                        Ok(_) => self.note = format!("offset is past the end ({} bytes shown)", data.len()),
                        Err(_) => self.note = "type an offset: 1234 or 0x4D2".into(),
                    }
                }
                ui.separator();
                let f = ui.add(egui::TextEdit::singleline(&mut self.find).desired_width(170.0).hint_text("find: de ad be ef or \"text\""));
                ui.checkbox(&mut self.find_utf16, "UTF-16").on_hover_text("Also look for the text as UTF-16 (Windows 'Unicode')");
                let enter = f.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui.small_button("Next").clicked() || enter {
                    self.do_find(data, true);
                }
                if ui.small_button("Prev").clicked() {
                    self.do_find(data, false);
                }
                if !self.note.is_empty() {
                    ui.label(RichText::new(&self.note).color(WARN));
                }
            });
            ui.separator();
            self.grid(ui, data);
        });
        actions
    }

    /// The data inspector on its own (the side pane's Inspector tab): what the selected bytes could be.
    pub fn show_inspector(&mut self, ui: &mut egui::Ui, data: &[u8], bookmarkable: bool) -> HexActions {
        let mut actions = HexActions::default();
        self.inspector(ui, data, bookmarkable, &mut actions);
        actions
    }

    fn do_find(&mut self, data: &[u8], forward: bool) {
        let Some(mut pat) = parse_pattern(&self.find).or_else(|| (!self.find.trim().is_empty()).then(|| self.find.trim().as_bytes().to_vec())) else {
            self.note = "nothing to find".into();
            return;
        };
        let text_input = !self.find.trim().chars().all(|c| c.is_ascii_hexdigit() || c.is_whitespace() || c == ',' || c == 'x') || self.find.trim().starts_with('"');
        let mut pats = vec![std::mem::take(&mut pat)];
        if self.find_utf16 && text_input {
            let t = self.find.trim().trim_matches('"');
            pats.push(t.encode_utf16().flat_map(u16::to_le_bytes).collect());
        }
        let cur = self.range();
        let hit = if forward {
            let from = cur.map_or(0, |(s, _)| s + 1);
            pats.iter().filter_map(|p| find(data, p, from).map(|o| (o, p.len()))).min().or_else(|| pats.iter().filter_map(|p| find(data, p, 0).map(|o| (o, p.len()))).min())
        } else {
            let before = cur.map_or(data.len(), |(s, _)| s);
            pats.iter().filter_map(|p| find_back(data, p, before + p.len() - 1).filter(|&o| o < before).map(|o| (o, p.len()))).max().or_else(|| pats.iter().filter_map(|p| find_back(data, p, data.len()).map(|o| (o, p.len()))).max())
        };
        match hit {
            Some((o, len)) => {
                self.select(o, len);
                self.found = Some((o, len));
                self.note.clear();
            }
            None => self.note = "not found in the bytes shown".into(),
        }
    }

    fn grid(&mut self, ui: &mut egui::Ui, data: &[u8]) {
        let font = FontId::monospace(13.0);
        let (cw, rh) = ui.fonts_mut(|f| (f.glyph_width(&font, '0'), f.row_height(&font) + 1.0));
        let rows = data.len().div_ceil(16);
        let width = cw * (ASCII_COL + 16 + 1) as f32;
        let text_color = ui.visuals().text_color();
        let weak = ui.visuals().weak_text_color();
        let mut area = egui::ScrollArea::vertical().auto_shrink([false; 2]);
        if let Some(r) = self.scroll_to.take() {
            area = area.vertical_scroll_offset((r as f32 * rh - rh * 3.0).max(0.0));
        }
        area.show_rows(ui, rh, rows, |ui, range| {
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(width.max(ui.available_width()), rh * range.len() as f32), Sense::click_and_drag());
            let painter = ui.painter_at(rect);
            let to_byte = |p: Pos2| -> Option<usize> {
                let row = range.start + ((p.y - rect.top()) / rh).floor().max(0.0) as usize;
                let col = ((p.x - rect.left()) / cw).floor() as i64;
                let idx = if col >= ASCII_COL as i64 {
                    (col - ASCII_COL as i64).min(15)
                } else if col >= HEX_COL as i64 {
                    let c = col - HEX_COL as i64;
                    // hex byte i starts at 3*i (+1 after the eighth).
                    let c = if c >= 25 { c - 1 } else { c };
                    (c / 3).clamp(0, 15)
                } else {
                    0
                };
                let o = row * 16 + idx as usize;
                (row < rows).then_some(o.min(data.len().saturating_sub(1)))
            };
            if let Some(p) = resp.interact_pointer_pos() {
                if resp.drag_started() || resp.clicked() {
                    if let Some(o) = to_byte(p) {
                        if ui.input(|i| i.modifiers.shift) && self.anchor.is_some() {
                            self.head = o;
                        } else {
                            self.anchor = Some(o);
                            self.head = o;
                        }
                        self.drag_from = Some(o);
                        self.found = None;
                    }
                } else if resp.dragged() {
                    if let Some(o) = to_byte(p) {
                        self.head = o;
                    }
                }
            }
            let sel = self.range();
            for (i, r) in range.clone().enumerate() {
                let y = rect.top() + i as f32 * rh;
                let start = r * 16;
                let chunk = &data[start..(start + 16).min(data.len())];
                // Selection and found-match backgrounds.
                for (k, _) in chunk.iter().enumerate() {
                    let o = start + k;
                    let color = if sel.is_some_and(|(a, b)| (a..=b).contains(&o)) {
                        Some(SELECT)
                    } else if self.found.is_some_and(|(s, l)| (s..s + l).contains(&o)) {
                        Some(FOUND)
                    } else {
                        None
                    };
                    if let Some(c) = color {
                        let hx = rect.left() + cw * (HEX_COL + 3 * k + usize::from(k >= 8)) as f32;
                        painter.rect_filled(Rect::from_min_size(Pos2::new(hx, y), Vec2::new(cw * 2.0, rh)), 0.0, c);
                        let ax = rect.left() + cw * (ASCII_COL + k) as f32;
                        painter.rect_filled(Rect::from_min_size(Pos2::new(ax, y), Vec2::new(cw, rh)), 0.0, c);
                    }
                }
                painter.text(Pos2::new(rect.left(), y), Align2::LEFT_TOP, format!("{start:08X}"), font.clone(), weak);
                let hex: String = (0..16)
                    .map(|k| match chunk.get(k) {
                        Some(b) => format!("{b:02X} {}", if k == 7 { " " } else { "" }),
                        None => format!("   {}", if k == 7 { " " } else { "" }),
                    })
                    .collect();
                painter.text(Pos2::new(rect.left() + cw * HEX_COL as f32, y), Align2::LEFT_TOP, hex, font.clone(), text_color);
                let text: String = chunk.iter().map(|&b| if (0x20..0x7F).contains(&b) { b as char } else { '.' }).collect();
                painter.text(Pos2::new(rect.left() + cw * ASCII_COL as f32, y), Align2::LEFT_TOP, text, font.clone(), text_color);
            }
        });
    }

    fn inspector(&mut self, ui: &mut egui::Ui, data: &[u8], bookmarkable: bool, actions: &mut HexActions) {
        let Some((a, b)) = self.range().map(|(a, b)| (a.min(data.len().saturating_sub(1)), b.min(data.len().saturating_sub(1)))) else {
            ui.label(RichText::new("Click a byte, or drag across several, to see what they could be: numbers, dates, GUIDs, SIDs, text.").weak());
            return;
        };
        if data.is_empty() {
            return;
        }
        let sel = &data[a..=b];
        ui.label(RichText::new(format!("Offset {a:#X} ({a}), {} byte(s) selected", sel.len())).strong());
        ui.add(egui::Label::new(RichText::new(hex_string(sel, 24)).monospace()).wrap());
        ui.horizontal_wrapped(|ui| {
            if ui.small_button("Copy hex").clicked() {
                ui.ctx().copy_text(hex_string(sel, usize::MAX));
            }
            if ui.small_button("Copy text").clicked() {
                ui.ctx().copy_text(sel.iter().map(|&c| if (0x20..0x7F).contains(&c) { c as char } else { '.' }).collect::<String>());
            }
            if ui.small_button("Copy offset").clicked() {
                ui.ctx().copy_text(format!("{a:#X}"));
            }
        });
        if bookmarkable {
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.bookmark_text).desired_width(150.0).hint_text("note for the bookmark"));
                if ui.small_button("Bookmark").on_hover_text("Bookmark the selected bytes: the Bookmarks tab and the reports show their ASCII text (and UTF-16 text when they look like it), hex and offset").clicked() {
                    let note = if self.bookmark_text.trim().is_empty() { String::new() } else { format!("{} - ", self.bookmark_text.trim()) };
                    actions.bookmark = Some(HexMark { comment: format!("{note}bytes {a:#X}..{b:#X} ({} byte(s))", sel.len()), excerpt: excerpt_of(sel), offset: a, length: sel.len() });
                }
            });
        }
        ui.separator();
        egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
            let mut group = "";
            for row in inspect(sel) {
                if row.group != group {
                    group = row.group;
                    ui.add_space(4.0);
                    ui.label(RichText::new(group).strong());
                }
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&row.label).weak());
                    let v = RichText::new(&row.value).monospace();
                    let v = match row.plausible {
                        Some(true) => v.color(GOOD),
                        Some(false) => v.weak(),
                        None => v,
                    };
                    ui.add(egui::Label::new(v).selectable(true));
                });
            }
            ui.add_space(6.0);
            ui.label(RichText::new("Times in green are between 1995 and 2040. Integers show little-endian / big-endian; select 8 bytes for 64-bit values, 16 for a GUID, 4 for an IPv4 address.").weak().small());
        });
    }
}

#[cfg(test)]
mod tests {
    use super::excerpt_of;

    #[test]
    fn the_excerpt_reads_the_bytes_as_ascii_and_as_utf16() {
        let e = excerpt_of(&[0x7B, 0x61, 0x62, 0x00, 0x01, 0x6F]);
        assert!(e.starts_with("ASCII: {ab..o") && e.contains("Hex: 7B 61 62"), "{e}");
        let u: Vec<u8> = "C:/Users/a.rtf".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let e = excerpt_of(&u);
        assert!(e.contains("UTF-16: C:/Users/a.rtf"), "{e}");
        assert!(!excerpt_of(b"plain text here").contains("UTF-16"));
    }
}
