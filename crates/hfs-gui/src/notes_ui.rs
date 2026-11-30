//! Case Notes: a small text editor in its own always-on-top window, for the examiner's running notes. The notes are
//! saved automatically (a moment after typing stops, and when the window closes) to `<case>.notes.txt` next to the
//! case file, and each version is hashed and recorded in the case. Opening and closing the window compares the file
//! with the hash of record and says whether they agree (`hfs_case::case_notes`).

use eframe::egui::{self, Color32, RichText};
use hfs_case::case_notes::NotesCheck;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const WARN: Color32 = Color32::from_rgb(230, 150, 30);
const GOOD: Color32 = Color32::from_rgb(60, 170, 90);
/// How long after the last keystroke the notes are saved.
const AUTOSAVE: Duration = Duration::from_millis(1500);

#[derive(Default)]
pub struct NotesPanel {
    open: bool,
    /// The case the notes belong to.
    case: Option<PathBuf>,
    text: String,
    /// The text as last saved (or loaded).
    saved: String,
    last_edit: Option<Instant>,
    /// What the check at open found, and what the last save or close said.
    check: Option<NotesCheck>,
    note: String,
    /// The text the case holds for the newest version, offered when the file on disk disagrees with it.
    recorded: Option<String>,
    error: String,
    /// Always on top of other windows (the default).
    on_top: bool,
    /// Thumbnails of the pictures the notes mention, by file name (None: the file could not be read).
    thumbs: std::collections::HashMap<String, Option<egui::TextureHandle>>,
    /// Set when the notes wrote to the audit log (paste, save); the app takes it and reloads its log view.
    log_dirty: bool,
}

const TEXT_ID: &str = "hfs_case_notes_text";

/// The picture file names the notes mention, in order (`[Picture: <name> | ...]`).
fn picture_names(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in text.split("[Picture: ").skip(1) {
        if let Some(name) = part.split(" | ").next() {
            if !name.is_empty() && !name.contains(['/', '\\', ']']) && !out.iter().any(|n| n == name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

impl NotesPanel {
    /// Open the notes for this case: read the file, check it against the hash of record, and log that.
    pub fn show(&mut self, case: &Path) {
        if self.open && self.case.as_deref() == Some(case) {
            return;
        }
        self.close();
        self.case = Some(case.to_path_buf());
        self.on_top = true;
        self.error.clear();
        match hfs_case::Case::open(case).and_then(|c| {
            let r = c.notes_open()?;
            let recorded = c.notes_recorded_text()?;
            Ok((r, recorded))
        }) {
            Ok(((check, text), recorded)) => {
                self.recorded = if check.is_problem() { recorded } else { None };
                self.text = text.clone();
                self.saved = text;
                self.check = Some(check);
                self.note.clear();
                self.open = true;
            }
            Err(e) => {
                self.error = format!("could not open the case notes: {e}");
                self.open = true;
            }
        }
        self.last_edit = None;
    }

    /// Save (when changed), read the file back, check it against the hash of record, log it, and close the window.
    /// True once if the notes have written to the audit log since the last call.
    pub fn take_log_dirty(&mut self) -> bool {
        std::mem::take(&mut self.log_dirty)
    }

    pub fn close(&mut self) {
        if !self.open {
            return;
        }
        if let Some(case) = self.case.clone() {
            if self.error.is_empty() {
                let r = hfs_case::Case::open(&case).and_then(|c| c.notes_close(&self.text));
                if let Err(e) = r {
                    self.error = format!("could not save the case notes: {e}");
                }
            }
        }
        self.open = false;
        self.saved = self.text.clone();
    }

    /// Paste the picture on the clipboard (a screenshot): keep it with the case and put its line in the notes at the cursor.
    /// Returns false when the clipboard holds no picture (a text paste is left to the text box).
    fn paste_picture(&mut self, ctx: &egui::Context) -> bool {
        let Some(case) = self.case.clone() else { return false };
        let Ok(mut cb) = arboard::Clipboard::new() else { return false };
        let Ok(img) = cb.get_image() else { return false };
        let Some(buf) = image::RgbaImage::from_raw(img.width as u32, img.height as u32, img.bytes.into_owned()) else {
            self.error = "the clipboard picture could not be read".into();
            return true;
        };
        let mut png = Vec::new();
        if let Err(e) = buf.write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png) {
            self.error = format!("could not encode the picture: {e}");
            return true;
        }
        match hfs_case::Case::open(&case).and_then(|c| c.notes_add_image(&png)) {
            Ok(line) => {
                self.log_dirty = true;
                let id = egui::Id::new(TEXT_ID);
                let mut state = egui::TextEdit::load_state(ctx, id);
                let at_char = state.as_ref().and_then(|s| s.cursor.char_range()).map_or_else(|| self.text.chars().count(), |r| r.primary.index.0.min(self.text.chars().count()));
                let at = self.text.char_indices().nth(at_char).map_or(self.text.len(), |x| x.0);
                let lead = if at > 0 && !self.text[..at].ends_with('\n') { "\n" } else { "" };
                let insert = format!("{lead}{line}\n");
                self.text.insert_str(at, &insert);
                if let Some(mut s) = state.take() {
                    s.cursor.set_char_range(Some(egui::text::CCursorRange::one(egui::text::CCursor::new(at_char + insert.chars().count()))));
                    s.store(ctx, id);
                }
                self.last_edit = Some(Instant::now());
                self.error.clear();
            }
            Err(e) => self.error = format!("could not keep the picture: {e}"),
        }
        true
    }

    fn save(&mut self) {
        let Some(case) = self.case.clone() else { return };
        match hfs_case::Case::open(&case).and_then(|c| c.notes_save(&self.text)) {
            Ok(hash) => {
                self.log_dirty = true;
                self.saved = self.text.clone();
                self.error.clear();
                self.recorded = None;
                self.check = None;
                self.note = format!("saved, SHA-256 {}...", &hash[..16]);
            }
            Err(e) => self.error = format!("could not save the case notes: {e}"),
        }
        self.last_edit = None;
    }

    /// Draw the notes window (called every frame). `case` is the open case, `None` when there is none: the notes
    /// then close, saving first, and they close too when another case is opened.
    pub fn window(&mut self, ctx: &egui::Context, case: Option<&Path>) {
        if !self.open {
            return;
        }
        if case != self.case.as_deref() {
            self.close();
            return;
        }
        let mut builder = egui::ViewportBuilder::default().with_title("Case Notes").with_inner_size([440.0, 520.0]).with_min_inner_size([300.0, 220.0]);
        if self.on_top {
            builder = builder.with_always_on_top();
        }
        let mut want_close = false;
        ctx.show_viewport_immediate(egui::ViewportId::from_hash_of("hfs_case_notes"), builder, |root, _class| {
            let ectx = root.ctx().clone();
            if ectx.input(|i| i.viewport().close_requested()) {
                want_close = true;
            }
            egui::Panel::top("notes_head").show(root, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if let Some(c) = &self.case {
                        ui.label(RichText::new(c.with_extension("notes.txt").display().to_string()).weak().small());
                    }
                });
                ui.horizontal(|ui| {
                    if ui.checkbox(&mut self.on_top, "Stay on top").on_hover_text("Keep this window above the others while it is open").changed() {
                        ectx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(if self.on_top { egui::WindowLevel::AlwaysOnTop } else { egui::WindowLevel::Normal }));
                    }
                    if ui.button("Save now").clicked() {
                        self.save();
                    }
                    if ui.button("Paste picture").on_hover_text("Paste a screenshot from the clipboard (Ctrl+V does the same). The picture is kept in a folder next to the case, hashed and logged, and a line naming it goes into the notes.").clicked() {
                        self.paste_picture(&ectx);
                    }
                    if ui.button("Close").clicked() {
                        want_close = true;
                    }
                });
                if !self.error.is_empty() {
                    ui.label(RichText::new(&self.error).color(Color32::from_rgb(220, 70, 70)));
                }
                if let Some(check) = &self.check {
                    let color = if check.is_problem() { WARN } else { GOOD };
                    ui.label(RichText::new(format!("When opened: {}", check.describe())).color(color).small());
                }
                if let Some(rec) = self.recorded.clone() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("The text below is the file as found.").color(WARN).small());
                        if ui.button("Restore the recorded text").on_hover_text("Replace the editor's text with the version the case has on record (the file as found is not kept unless you save it)").clicked() {
                            self.text = rec;
                            self.last_edit = Some(Instant::now());
                            self.recorded = None;
                        }
                    });
                }
            });
            egui::Panel::bottom("notes_foot").show(root, |ui| {
                let dirty = self.text != self.saved;
                ui.horizontal(|ui| {
                    ui.label(RichText::new(if dirty { "unsaved changes (saved automatically in a moment)".to_string() } else if self.note.is_empty() { "saved".to_string() } else { self.note.clone() }).weak().small());
                    ui.label(RichText::new(format!("{} characters", self.text.chars().count())).weak().small());
                });
            });
            // Ctrl+V with a picture on the clipboard (a text paste is not touched: there is no picture to take).
            if ectx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::V)) {
                self.paste_picture(&ectx);
            }
            let names = picture_names(&self.text);
            if !names.is_empty() {
                let dir = self.case.as_ref().map(|c| c.with_extension("notes-images"));
                egui::Panel::bottom("notes_pictures").show(root, |ui| {
                    ui.label(RichText::new(format!("{} picture(s) in these notes", names.len())).weak().small());
                    egui::ScrollArea::horizontal().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            for n in &names {
                                let tex = self.thumbs.entry(n.clone()).or_insert_with(|| {
                                    let img = image::open(dir.as_ref()?.join(n)).ok()?.thumbnail(320, 200).to_rgba8();
                                    let ci = egui::ColorImage::from_rgba_unmultiplied([img.width() as usize, img.height() as usize], img.as_raw());
                                    Some(ectx.load_texture(format!("notes-{n}"), ci, Default::default()))
                                });
                                match tex {
                                    Some(t) => {
                                        let h = 90.0;
                                        let w = h * t.size_vec2().x / t.size_vec2().y.max(1.0);
                                        ui.add(egui::Image::new((t.id(), egui::vec2(w, h)))).on_hover_text(n.as_str());
                                    }
                                    None => {
                                        ui.label(RichText::new(format!("{n}: file not found")).color(WARN).small());
                                    }
                                }
                            }
                        });
                    });
                });
            }
            egui::CentralPanel::default().show(root, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
                    let r = ui.add_sized(ui.available_size(), egui::TextEdit::multiline(&mut self.text).id(egui::Id::new(TEXT_ID)).hint_text("Type case notes here. They are saved with the case and hashed.").lock_focus(true));
                    if r.changed() {
                        self.last_edit = Some(Instant::now());
                    }
                });
            });
        });
        if let Some(t) = self.last_edit {
            if t.elapsed() >= AUTOSAVE {
                self.save();
            } else {
                ctx.request_repaint_after(AUTOSAVE - t.elapsed() + Duration::from_millis(50));
            }
        }
        if want_close {
            self.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::picture_names;

    #[test]
    fn the_notes_name_their_pictures_once_each_and_never_a_path() {
        let t = "a\n[Picture: shot-1.png | pasted 2026-11-28 10:00:00 UTC | SHA-256 aa]\nb\n[Picture: shot-2.png | pasted x | SHA-256 bb]\n[Picture: shot-1.png | pasted y | SHA-256 aa]\n[Picture: ..\\evil.png | z]";
        assert_eq!(picture_names(t), ["shot-1.png", "shot-2.png"]);
    }
}
