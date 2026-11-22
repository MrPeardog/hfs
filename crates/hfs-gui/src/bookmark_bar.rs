//! The bar that bookmarks the selected rows of the Artifacts and Events tabs: a folder (typed, or picked from the
//! existing ones), an optional comment and a button. It only collects the input; the tab does the bookmarking and
//! reports back with `finished`.

use std::path::Path;

use eframe::egui::{self, RichText};

use crate::timeline_ui::{star, GOLD};

pub struct BookmarkBar {
    /// The folder used when none is typed.
    default: String,
    folder: String,
    comment: String,
    flag: String,
    note: String,
}

/// What the bar was asked to do.
pub struct Request {
    pub folder: String,
    pub comment: String,
    /// A flag name, empty for a plain bookmark.
    pub flag: String,
}

impl BookmarkBar {
    pub fn new(folder: &str) -> Self {
        Self { default: folder.to_string(), folder: folder.to_string(), comment: String::new(), flag: String::new(), note: String::new() }
    }

    /// Draw the bar for `selected` rows. Returns a request when the button is pressed (or Ctrl+B).
    pub fn show(&mut self, ui: &mut egui::Ui, case: &Path, selected: usize, hint: &str) -> Option<Request> {
        let ctrl_b = ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::B));
        let mut go = ctrl_b && selected > 0;
        ui.horizontal_wrapped(|ui| {
            star(ui, 13.0, GOLD);
            ui.label(RichText::new("BOOKMARK").strong().small().color(GOLD));
            ui.label(RichText::new(if selected == 0 { hint.to_string() } else { format!("{selected} selected") }).weak());
            ui.add(egui::TextEdit::singleline(&mut self.folder).hint_text("folder").desired_width(120.0));
            ui.menu_button("\u{25BE}", |ui| {
                for f in crate::tl_data::marks(case).map(|m| m.folders).unwrap_or_default() {
                    if ui.button(&f).clicked() {
                        self.folder = f;
                    }
                }
            })
            .response
            .on_hover_text("Existing bookmark folders");
            ui.add(egui::TextEdit::singleline(&mut self.comment).hint_text("comment (optional)").desired_width(260.0));
            crate::flagui::picker(ui, "bar", &mut self.flag);
            go |= ui.add_enabled(selected > 0, egui::Button::new("Bookmark selected")).on_hover_text("Ctrl+B").clicked();
        });
        if !self.note.is_empty() {
            ui.label(RichText::new(&self.note).color(GOLD).small());
        }
        go.then(|| {
            let typed = self.folder.trim();
            Request { folder: if typed.is_empty() { self.default.clone() } else { typed.to_string() }, comment: self.comment.trim().to_string(), flag: self.flag.clone() }
        })
    }

    /// The folder typed in the bar (or the default one), for bookmarks made from a right-click menu.
    pub fn folder_or_default(&self) -> String {
        let typed = self.folder.trim();
        if typed.is_empty() { self.default.clone() } else { typed.to_string() }
    }

    /// Say what happened: `asked` rows were selected, `result` is how many were added (or why not).
    pub fn finished(&mut self, folder: &str, asked: usize, result: Result<usize, String>) {
        self.note = match result {
            Ok(k) if k == asked => format!("{k} bookmarked in \"{folder}\""),
            Ok(k) => format!("{k} bookmarked in \"{folder}\" ({} were already there)", asked - k),
            Err(e) => format!("could not bookmark: {e}"),
        };
    }
}
