//! Flags in the GUI: the colour of a flag, a dot that shows it, and the drop-down that picks one. The flags
//! themselves (names, colours, storage) are in `hfs_case::flags`.

use eframe::egui::{self, Color32, Sense, Vec2};

pub fn color(name: &str) -> Option<Color32> {
    hfs_case::flags::flag(name).map(|f| Color32::from_rgb(f.rgb.0, f.rgb.1, f.rgb.2))
}

/// A filled circle in the flag's colour, or an empty ring for "no flag".
pub fn dot(ui: &mut egui::Ui, name: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
    let c = rect.center();
    match color(name) {
        Some(col) => ui.painter().circle_filled(c, 5.0, col),
        None => ui.painter().circle_stroke(c, 4.5, egui::Stroke::new(1.0, ui.visuals().weak_text_color())),
    };
}

/// Dot and name, for a table cell.
pub fn cell(ui: &mut egui::Ui, name: &str) {
    if name.is_empty() {
        return;
    }
    ui.horizontal(|ui| {
        dot(ui, name);
        ui.label(name);
    });
}

/// A drop-down that sets `value` to a flag name (empty = no flag).
pub fn picker(ui: &mut egui::Ui, salt: &str, value: &mut String) {
    let shown = if value.is_empty() { "No flag".to_string() } else { value.clone() };
    egui::ComboBox::from_id_salt(("flag-picker", salt)).selected_text(shown).width(110.0).show_ui(ui, |ui| {
        if ui.selectable_label(value.is_empty(), "No flag").clicked() {
            value.clear();
        }
        for f in hfs_case::flags::FLAGS {
            ui.horizontal(|ui| {
                dot(ui, f.name);
                if ui.selectable_label(value == f.name, f.name).on_hover_text(f.about).clicked() {
                    *value = f.name.to_string();
                }
            });
        }
    });
}

/// A "Flag" sub-menu for a context menu: returns the chosen flag (`Some("")` clears it).
pub fn menu(ui: &mut egui::Ui) -> Option<String> {
    let mut chosen = None;
    ui.menu_button("Flag", |ui| {
        for f in hfs_case::flags::FLAGS {
            ui.horizontal(|ui| {
                dot(ui, f.name);
                if ui.button(f.name).on_hover_text(f.about).clicked() {
                    chosen = Some(f.name.to_string());
                    ui.close();
                }
            });
        }
        ui.separator();
        if ui.button("Clear flag").clicked() {
            chosen = Some(String::new());
            ui.close();
        }
    });
    chosen
}

/// "Bookmark" and "Bookmark and flag" entries for a context menu. Returns the flag to use (`Some("")` = plain bookmark).
pub fn bookmark_menu(ui: &mut egui::Ui) -> Option<String> {
    let mut chosen = None;
    if ui.button("Bookmark").clicked() {
        chosen = Some(String::new());
        ui.close();
    }
    ui.menu_button("Bookmark and flag", |ui| {
        for f in hfs_case::flags::FLAGS {
            ui.horizontal(|ui| {
                dot(ui, f.name);
                if ui.button(f.name).on_hover_text(f.about).clicked() {
                    chosen = Some(f.name.to_string());
                    ui.close();
                }
            });
        }
    });
    chosen
}

/// The same choices as a drop-down button, for a toolbar.
pub fn bookmark_menu_button(ui: &mut egui::Ui, label: &str) -> Option<String> {
    let mut chosen = None;
    ui.menu_button(label, |ui| {
        if let Some(f) = bookmark_menu(ui) {
            chosen = Some(f);
            ui.close();
        }
    });
    chosen
}
