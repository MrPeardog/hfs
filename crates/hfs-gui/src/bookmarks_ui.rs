//! The Bookmarks tab's folder manager: the folder list on the left (rename, merge, delete a folder), and above the
//! table the actions for the selected bookmarks (move to another folder, change the comment, delete). The table itself
//! is drawn by the tab; this holds the state and does the changes to the case.

use std::path::Path;

use eframe::egui::{self, Color32, RichText};

use crate::data::BookmarkItem;
use crate::selection::MultiSel;
use crate::timeline_ui::GOLD;

const WARN: Color32 = Color32::from_rgb(220, 160, 60);

pub struct BmState {
    /// The folder shown; none shows every bookmark.
    pub folder: Option<String>,
    /// The selected rows, as positions in the list of shown bookmarks.
    pub multi: MultiSel,
    /// The new name while a folder is being renamed.
    rename: Option<String>,
    delete_folder: bool,
    delete_rows: bool,
    move_to: String,
    comment: String,
    flag: String,
    note: String,
}

/// Folders in order, with how many bookmarks each holds.
pub fn folder_counts(rows: &[BookmarkItem]) -> Vec<(String, usize)> {
    let mut out: Vec<(String, usize)> = Vec::new();
    for b in rows {
        match out.iter_mut().find(|(f, _)| *f == b.folder) {
            Some((_, n)) => *n += 1,
            None => out.push((b.folder.clone(), 1)),
        }
    }
    out
}

impl BmState {
    pub fn new() -> Self {
        Self { folder: None, multi: MultiSel::default(), rename: None, delete_folder: false, delete_rows: false, move_to: String::new(), comment: String::new(), flag: String::new(), note: String::new() }
    }

    /// Positions (in `rows`) of the bookmarks of the folder shown.
    pub fn shown(&self, rows: &[BookmarkItem]) -> Vec<usize> {
        (0..rows.len()).filter(|&i| self.folder.as_ref().is_none_or(|f| rows[i].folder == *f)).collect()
    }

    fn reset_choices(&mut self) {
        self.multi.clear();
        self.rename = None;
        self.delete_folder = false;
        self.delete_rows = false;
    }

    /// Pick the folder to show (none for all of them).
    pub fn show_folder(&mut self, folder: Option<String>) {
        self.folder = folder;
        self.reset_choices();
    }

    /// The folder list. Returns true when the case changed.
    pub fn folders_panel(&mut self, ui: &mut egui::Ui, case: &Path, rows: &[BookmarkItem]) -> bool {
        let mut changed = false;
        let folders = folder_counts(rows);
        // A folder that no longer exists (renamed or deleted elsewhere) is not shown any more.
        if self.folder.as_ref().is_some_and(|f| !folders.iter().any(|(n, _)| n == f)) {
            self.show_folder(None);
        }
        ui.add_space(4.0);
        ui.label(RichText::new("FOLDERS").strong().small());
        let mut pick: Option<Option<String>> = None;
        egui::ScrollArea::vertical().max_height((ui.available_height() - 150.0).max(80.0)).show(ui, |ui| {
            if ui.selectable_label(self.folder.is_none(), format!("All bookmarks ({})", rows.len())).clicked() {
                pick = Some(None);
            }
            for (name, n) in &folders {
                if ui.selectable_label(self.folder.as_ref() == Some(name), format!("{name} ({n})")).clicked() {
                    pick = Some(Some(name.clone()));
                }
            }
        });
        if let Some(p) = pick {
            self.show_folder(p);
        }
        ui.separator();
        match self.folder.clone() {
            None => {
                ui.label(RichText::new("Pick a folder to rename or delete it. Moving bookmarks into a new name creates a folder.").weak().small());
            }
            Some(folder) => {
                if let Some(new) = self.rename.as_mut() {
                    let e = ui.add(egui::TextEdit::singleline(new).hint_text("new name").desired_width(f32::INFINITY));
                    ui.label(RichText::new("An existing name merges the two folders.").weak().small());
                    let enter = e.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let (mut ok, mut cancel) = (enter, false);
                    ui.horizontal(|ui| {
                        ok |= ui.add_enabled(!new.trim().is_empty(), egui::Button::new("Rename")).clicked();
                        cancel = ui.button("Cancel").clicked();
                    });
                    let new = new.trim().to_string();
                    if ok && !new.is_empty() {
                        match hfs_case::Case::open(case).and_then(|mut c| c.rename_bookmark_folder(&folder, &new)) {
                            Ok(n) => {
                                self.note = format!("\"{folder}\" is now \"{new}\" ({n} bookmark(s) moved)");
                                self.show_folder(Some(new));
                                changed = true;
                            }
                            Err(e) => self.note = format!("could not rename: {e}"),
                        }
                        self.rename = None;
                    } else if cancel {
                        self.rename = None;
                    }
                } else if self.delete_folder {
                    let n = rows.iter().filter(|b| b.folder == folder).count();
                    ui.label(RichText::new(format!("Delete \"{folder}\" and its {n} bookmark(s)? The files and artifacts themselves are not touched.")).color(WARN).small());
                    ui.horizontal(|ui| {
                        if ui.button("Delete folder").clicked() {
                            match hfs_case::Case::open(case).and_then(|mut c| c.delete_bookmark_folder(&folder)) {
                                Ok(k) => {
                                    self.note = format!("folder \"{folder}\" deleted ({k} bookmark(s))");
                                    self.show_folder(None);
                                    changed = true;
                                }
                                Err(e) => self.note = format!("could not delete: {e}"),
                            }
                            self.delete_folder = false;
                        }
                        if ui.button("Cancel").clicked() {
                            self.delete_folder = false;
                        }
                    });
                } else {
                    ui.horizontal(|ui| {
                        if ui.button("Rename...").clicked() {
                            self.rename = Some(folder.clone());
                        }
                        if ui.button("Delete folder...").clicked() {
                            self.delete_folder = true;
                        }
                    });
                }
            }
        }
        changed
    }

    /// The actions for the selected bookmarks. Returns true when the case changed.
    pub fn toolbar(&mut self, ui: &mut egui::Ui, case: &Path, rows: &[BookmarkItem], shown: &[usize], folders: &[(String, usize)]) -> bool {
        let ids: Vec<i64> = self.multi.rows.iter().filter_map(|&p| shown.get(p).map(|&i| rows[i].id)).collect();
        let n = ids.len();
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(if n == 0 { "click rows to select (Ctrl or Shift for several)".to_string() } else { format!("{n} selected") }).weak());
            ui.add(egui::TextEdit::singleline(&mut self.move_to).hint_text("folder").desired_width(120.0));
            ui.menu_button("\u{25BE}", |ui| {
                for (f, _) in folders {
                    if ui.button(f).clicked() {
                        self.move_to = f.clone();
                    }
                }
            })
            .response
            .on_hover_text("Existing bookmark folders");
            if ui.add_enabled(n > 0 && !self.move_to.trim().is_empty(), egui::Button::new("Move")).on_hover_text("Move the selected bookmarks to this folder (a new name makes a new folder)").clicked() {
                match hfs_case::Case::open(case).and_then(|mut c| c.move_bookmarks(&ids, &self.move_to)) {
                    Ok((moved, same)) => {
                        self.note = if same == 0 { format!("{moved} moved to \"{}\"", self.move_to.trim()) } else { format!("{moved} moved to \"{}\" ({same} already there)", self.move_to.trim()) };
                        self.multi.clear();
                        changed = true;
                    }
                    Err(e) => self.note = format!("could not move: {e}"),
                }
            }
            ui.add_space(8.0);
            crate::flagui::picker(ui, "bookmarks", &mut self.flag);
            if ui.add_enabled(n > 0, egui::Button::new("Set flag")).on_hover_text("Give the selected bookmarks this flag (No flag clears it)").clicked() {
                match hfs_case::Case::open(case).and_then(|mut c| c.set_flag(&ids, &self.flag)) {
                    Ok(k) => {
                        self.note = format!("{k} bookmark(s) flagged \"{}\"", if self.flag.is_empty() { "none" } else { &self.flag });
                        changed = true;
                    }
                    Err(e) => self.note = format!("could not set the flag: {e}"),
                }
            }
            ui.add_space(8.0);
            ui.add(egui::TextEdit::singleline(&mut self.comment).hint_text("new comment").desired_width(220.0));
            if ui.add_enabled(n > 0, egui::Button::new("Set comment")).on_hover_text("Replace the comment of the selected bookmarks (empty clears it)").clicked() {
                match hfs_case::Case::open(case).and_then(|mut c| c.set_bookmark_comment(&ids, self.comment.trim())) {
                    Ok(k) => {
                        self.note = format!("comment of {k} bookmark(s) changed");
                        changed = true;
                    }
                    Err(e) => self.note = format!("could not change the comment: {e}"),
                }
            }
            ui.add_space(8.0);
            if self.delete_rows && n > 0 {
                ui.label(RichText::new(format!("Delete {n}?")).color(WARN));
                if ui.button("Yes, delete").clicked() {
                    match hfs_case::Case::open(case).and_then(|mut c| c.delete_bookmarks(&ids)) {
                        Ok(k) => {
                            self.note = format!("{k} bookmark(s) deleted");
                            self.multi.clear();
                            changed = true;
                        }
                        Err(e) => self.note = format!("could not delete: {e}"),
                    }
                    self.delete_rows = false;
                }
                if ui.button("Cancel").clicked() {
                    self.delete_rows = false;
                }
            } else {
                self.delete_rows = false;
                if ui.add_enabled(n > 0, egui::Button::new("Delete selected...")).clicked() {
                    self.delete_rows = true;
                }
            }
        });
        if !self.note.is_empty() {
            ui.label(RichText::new(&self.note).color(GOLD).small());
        }
        changed
    }

    /// Put the first selected bookmark's comment in the comment box (so it can be edited).
    pub fn load_comment(&mut self, rows: &[BookmarkItem], shown: &[usize]) {
        if let Some(&p) = self.multi.last.as_ref() {
            if let Some(&i) = shown.get(p) {
                self.comment = rows[i].comment.clone();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: i64, folder: &str) -> BookmarkItem {
        BookmarkItem { id, folder: folder.into(), comment: String::new(), path: None, volume_id: None, evidence: None, kind: String::new(), time: None, category: String::new(), source: String::new(), name: String::new(), detail: String::new(), flag: String::new(), what: String::new(), excerpt: String::new() }
    }

    #[test]
    fn folders_are_counted_in_order_and_the_shown_rows_follow_the_folder() {
        let rows = vec![item(1, "B"), item(2, "A"), item(3, "B")];
        assert_eq!(folder_counts(&rows), [("B".to_string(), 2), ("A".to_string(), 1)]);
        let mut st = BmState::new();
        assert_eq!(st.shown(&rows), [0, 1, 2]);
        st.show_folder(Some("B".into()));
        assert_eq!(st.shown(&rows), [0, 2]);
        st.multi.set(1);
        st.show_folder(Some("A".into()));
        assert!(st.multi.rows.is_empty(), "a new folder starts with nothing selected");
    }
}
