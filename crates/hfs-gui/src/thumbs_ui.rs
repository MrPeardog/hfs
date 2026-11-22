//! The Thumbnails view of the bottom pane: the pictures inside a Windows thumbnail cache (`thumbcache_*.db`,
//! `iconcache_*.db`: `hfs_analyze::thumbcache`) or a `Thumbs.db` (`hfs_analyze::thumbsdb`) as a grid, with each
//! picture's identifier or original name, size and hash, a bookmark for any picture, and an export of all of them.

use eframe::egui::{self, Color32, RichText, Sense, Vec2};
use hfs_analyze::thumbcache::{self, Cache, ImageKind};
use hfs_analyze::thumbsdb::{self, Db};
use std::collections::HashSet;
use std::sync::Arc;

/// Is this file name one the Thumbnails view can read?
pub fn is_cache_name(name: &str) -> bool {
    let n = name.to_lowercase();
    thumbsdb::is_thumbs_db_name(name) || (n.ends_with(".db") && (n.starts_with("thumbcache_") || n.starts_with("iconcache_")) && !n.contains("_idx"))
}

/// A picture to bookmark.
pub struct ThumbMark {
    pub comment: String,
    pub excerpt: String,
    /// Where the picture's bytes are in the file, and how many (only known for the cache files).
    pub offset: Option<usize>,
    pub length: Option<usize>,
    pub flag: String,
}

/// What the view asks the application to do.
#[derive(Default)]
pub struct ThumbActions {
    pub bookmark: Option<ThumbMark>,
}

/// One picture of either kind of file, as the grid shows it.
struct Item {
    /// Shown under the picture: the identifier, or the original file's name.
    title: String,
    kind: Option<ImageKind>,
    width: u32,
    height: u32,
    picture: Vec<u8>,
    /// Lines for the detail panel (without the picture's SHA-256).
    detail: String,
    /// Where the picture is in the file, when it is stored contiguously.
    at: Option<(usize, usize)>,
}

enum Source {
    Cache(Cache),
    Db(Db),
}

struct Loaded {
    source: Source,
    items: Vec<Item>,
    /// "thumbcache 256", "Thumbs.db".
    label: String,
    summary: String,
    notes: Vec<String>,
}

fn load(name: &str, bytes: &[u8]) -> Result<Loaded, String> {
    if thumbsdb::is_thumbs_db_name(name) {
        let db = thumbsdb::parse(bytes)?;
        let items: Vec<Item> = db
            .items
            .iter()
            .map(|i| {
                let when = i.modified.map(|m| format!("\nOriginal modified {} UTC", thumbsdb::filetime_text(m))).unwrap_or_default();
                let cat = if i.in_catalog { "listed in the Catalog" } else { "NOT in the Catalog (the original was removed, or the Catalog was altered)" };
                Item {
                    title: i.name.clone().unwrap_or_else(|| format!("stream {}", i.stream)),
                    kind: i.kind,
                    width: i.width,
                    height: i.height,
                    picture: i.picture.clone(),
                    detail: format!("Stream {}  {cat}\nOriginal name {}{when}\n{}x{} {}, picture {} bytes (stream {} bytes)", i.stream, i.name.as_deref().unwrap_or("(not known)"), i.width, i.height, i.kind.map_or("no picture", |k| k.name()), i.picture.len(), i.stream_len),
                    at: None,
                }
            })
            .collect();
        let with = items.iter().filter(|i| i.kind.is_some()).count();
        let summary = format!("{name}: {} stream(s), {with} with a picture", items.len());
        let notes = db.notes.clone();
        Ok(Loaded { source: Source::Db(db), items, label: "Thumbs.db".into(), summary, notes })
    } else {
        let cache = thumbcache::parse(bytes)?;
        let label = thumbcache::label_from_name(name).unwrap_or_else(|| cache.label().to_string());
        let items: Vec<Item> = cache
            .entries
            .iter()
            .map(|e| {
                let note = if e.identifier.starts_with('?') {
                    " (names a file exactly: see the Artifacts tab)"
                } else if e.identifier.starts_with("::") {
                    " (a shell folder)"
                } else {
                    ""
                };
                Item {
                    title: e.identifier.clone(),
                    kind: e.kind,
                    width: e.width,
                    height: e.height,
                    picture: if e.kind.is_some() { e.data(bytes).to_vec() } else { Vec::new() },
                    detail: format!("Identifier {}{note}\nEntry hash {:#018x}\n{}x{} {}, {} bytes, entry at offset {:#X}, picture at {:#X}", e.identifier, e.hash, e.width, e.height, e.kind.map_or("no picture", |k| k.name()), e.data_len, e.offset, e.data_offset),
                    at: e.kind.map(|_| (e.data_offset, e.data_len)),
                }
            })
            .collect();
        let with = items.iter().filter(|i| i.kind.is_some()).count();
        let summary = format!("{name}: cache {label}, format {:#x}, {} entries, {with} with a picture", cache.version, items.len());
        let notes = cache.notes.clone();
        Ok(Loaded { source: Source::Cache(cache), items, label: format!("thumbcache {label}"), summary, notes })
    }
}

pub struct ThumbsView {
    key: Option<(i64, String, usize)>,
    parsed: Option<Result<Loaded, String>>,
    selected: Option<usize>,
    registered: HashSet<usize>,
    with_nothing: bool,
    cell: f32,
    note: String,
}

impl Default for ThumbsView {
    fn default() -> Self {
        Self { key: None, parsed: None, selected: None, registered: HashSet::new(), with_nothing: false, cell: 96.0, note: String::new() }
    }
}

impl ThumbsView {
    fn uri(key: &(i64, String, usize), n: usize) -> String {
        format!("bytes://thumb-{}-{}-{}-{}", key.0, key.1, key.2, n)
    }

    pub fn show(&mut self, ui: &mut egui::Ui, key: (i64, String, usize), name: &str, bytes: &Arc<[u8]>, truncated: bool) -> ThumbActions {
        let mut actions = ThumbActions::default();
        if self.key.as_ref() != Some(&key) {
            if let Some(old) = &self.key {
                for n in self.registered.drain() {
                    ui.ctx().forget_image(&Self::uri(old, n));
                }
            }
            self.key = Some(key.clone());
            self.parsed = Some(load(name, bytes));
            self.selected = None;
            self.note.clear();
        }
        let warn = Color32::from_rgb(220, 160, 60);
        let Some(Ok(loaded)) = &self.parsed else {
            if let Some(Err(e)) = &self.parsed {
                ui.label(RichText::new(format!("This is not a readable thumbnail file: {e}")).color(warn));
            }
            return actions;
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&loaded.summary).strong());
            if ui.button("Export all pictures...").on_hover_text("Write every picture to a folder you choose, with a manifest of names, sizes and SHA-256 values. Nothing is overwritten.").clicked() {
                if let Some(dir) = rfd::FileDialog::new().set_title("Folder for the thumbnail pictures").pick_folder() {
                    let r = match &loaded.source {
                        Source::Cache(c) => thumbcache::export(bytes, c, loaded.label.trim_start_matches("thumbcache "), &dir),
                        Source::Db(d) => thumbsdb::export(d, &dir),
                    };
                    self.note = match r {
                        Ok((n, m)) => format!("wrote {n} picture(s) and {} in {}", m.file_name().unwrap_or_default().to_string_lossy(), dir.display()),
                        Err(e) => format!("could not export: {e}"),
                    };
                }
            }
            ui.checkbox(&mut self.with_nothing, "Also entries with no picture");
            ui.add(egui::Slider::new(&mut self.cell, 48.0..=256.0).text("size").show_value(false));
        });
        for n in &loaded.notes {
            ui.label(RichText::new(n).color(warn).small());
        }
        if truncated {
            ui.label(RichText::new("The file is larger than the view limit: only the first part is shown.").color(warn).small());
        }
        if !self.note.is_empty() {
            ui.label(RichText::new(&self.note).small());
        }
        let items = &loaded.items;
        let shown: Vec<usize> = (0..items.len()).filter(|&i| self.with_nothing || items[i].kind.is_some()).collect();

        egui::Panel::bottom("thumb_detail").resizable(false).min_size(70.0).show(ui, |ui| match self.selected.and_then(|i| items.get(i)) {
            None => {
                ui.label(RichText::new("Click a picture to see its details, and to bookmark it.").weak());
            }
            Some(it) => {
                let sha = if it.kind.is_some() { format!("\nPicture SHA-256 {}", thumbcache::sha256_hex(&it.picture)) } else { String::new() };
                let text = format!("{}{sha}", it.detail);
                ui.add(egui::Label::new(RichText::new(&text).monospace().small()).selectable(true));
                ui.horizontal(|ui| {
                    if let Some(flag) = crate::flagui::bookmark_menu_button(ui, "Bookmark this picture") {
                        actions.bookmark = Some(ThumbMark {
                            comment: format!("thumbnail {} ({}x{} {}) in {name}", it.title, it.width, it.height, it.kind.map_or("no picture", |k| k.name())),
                            excerpt: format!("{}: {name}\n{text}", loaded.label),
                            offset: it.at.map(|a| a.0),
                            length: it.at.map(|a| a.1),
                            flag,
                        });
                    }
                    if ui.button("Copy details").clicked() {
                        ui.ctx().copy_text(text.clone());
                    }
                });
            }
        });

        let cell_w = self.cell + 12.0;
        let cell_h = self.cell + 34.0;
        egui::CentralPanel::default().show(ui, |ui| {
            if shown.is_empty() {
                ui.label("No pictures in this file.");
                return;
            }
            let cols = ((ui.available_width() / cell_w).floor() as usize).max(1);
            let rows = shown.len().div_ceil(cols);
            egui::ScrollArea::vertical().auto_shrink([false; 2]).show_rows(ui, cell_h, rows, |ui, range| {
                for r in range {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        for &i in shown.iter().skip(r * cols).take(cols) {
                            let it = &items[i];
                            let (rect, resp) = ui.allocate_exact_size(Vec2::new(cell_w, cell_h), Sense::click());
                            if resp.clicked() {
                                self.selected = Some(i);
                            }
                            let painter = ui.painter_at(rect);
                            if self.selected == Some(i) {
                                painter.rect_filled(rect.shrink(1.0), 3.0, Color32::from_rgba_premultiplied(60, 110, 190, 120));
                            }
                            let inner = rect.shrink2(Vec2::new(6.0, 4.0));
                            let pic = egui::Rect::from_min_size(inner.min, Vec2::splat(self.cell));
                            painter.rect_filled(pic, 2.0, Color32::from_gray(110));
                            if it.kind.is_some() {
                                let uri = Self::uri(&key, i);
                                if self.registered.insert(i) {
                                    ui.ctx().include_bytes(uri.clone(), it.picture.clone());
                                }
                                egui::Image::new(uri).fit_to_exact_size(Vec2::splat(self.cell)).maintain_aspect_ratio(true).paint_at(ui, pic);
                            } else {
                                painter.text(pic.center(), egui::Align2::CENTER_CENTER, "no picture", egui::FontId::proportional(11.0), Color32::from_gray(210));
                            }
                            let title: String = it.title.chars().take(((self.cell / 6.5) as usize).max(8)).collect();
                            painter.text(egui::pos2(inner.left(), pic.bottom() + 2.0), egui::Align2::LEFT_TOP, title, egui::FontId::monospace(10.0), ui.visuals().text_color());
                            painter.text(egui::pos2(inner.left(), pic.bottom() + 15.0), egui::Align2::LEFT_TOP, format!("{}x{} {}", it.width, it.height, it.kind.map_or("-", |k| k.name())), egui::FontId::proportional(10.0), ui.visuals().weak_text_color());
                            resp.on_hover_text(&it.title);
                        }
                    });
                }
            });
        });
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_view_takes_thumbs_db_and_cache_names() {
        assert!(is_cache_name("Thumbs.db") && is_cache_name("thumbs.DB") && is_cache_name("thumbcache_256.db") && is_cache_name("IconCache_32.db"));
        assert!(!is_cache_name("thumbcache_idx.db") && !is_cache_name("notes.db") && !is_cache_name("thumbs.db.bak"));
        assert!(load("Thumbs.db", b"nope").is_err() && load("thumbcache_96.db", b"nope").is_err());
    }
}
