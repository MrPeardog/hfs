//! The Metadata pane: what is written inside the selected file (EXIF and GPS, document properties, program headers...).

use eframe::egui::{self, Color32, RichText};
use hfs_analyze::metadata::{read, Item};

const GPS: Color32 = Color32::from_rgb(90, 180, 110);

/// Show the metadata of a file whose bytes (all, or a prefix when `partial`) are in `data`.
/// Returns the flag chosen from the "Bookmark metadata" menu (empty = a plain bookmark) and the metadata as text.
pub fn pane(ui: &mut egui::Ui, name: &str, data: &[u8], partial: bool) -> Option<(String, String)> {
    let items: Vec<Item> = read(name, data);
    if items.is_empty() {
        ui.label("No metadata found in this file (the formats read: photos, Office and PDF documents, programs, MP3/MP4/WAV, SQLite).");
        return None;
    }
    let mut request = None;
    ui.horizontal(|ui| {
        if let Some(flag) = crate::flagui::bookmark_menu_button(ui, "Bookmark metadata") {
            let text: String = items.iter().map(|i| format!("{}: {}: {}", i.group, i.key, i.value)).collect::<Vec<_>>().join("\n");
            request = Some((flag, text));
        }
        if ui.small_button("Copy all").on_hover_text("Copy every item as tab-separated text").clicked() {
            ui.ctx().copy_text(items.iter().map(|i| format!("{}\t{}\t{}", i.group, i.key, i.value)).collect::<Vec<_>>().join("\n"));
        }
        if let Some(p) = items.iter().find(|i| i.key == "Position") {
            if ui.small_button("Copy GPS position").clicked() {
                ui.ctx().copy_text(p.value.clone());
            }
            if ui.small_button("Copy map link").on_hover_text("An OpenStreetMap link to this position; nothing is opened or sent").clicked() {
                let (lat, lon) = p.value.split_once(", ").unwrap_or(("0", "0"));
                ui.ctx().copy_text(format!("https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=17/{lat}/{lon}"));
            }
        }
        if partial {
            ui.label(RichText::new("only the first part of a large file was read").weak());
        }
    });
    ui.separator();
    egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
        let mut group = "";
        for it in &items {
            if it.group != group {
                group = it.group;
                ui.add_space(4.0);
                ui.label(RichText::new(group).strong());
            }
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(&it.key).weak());
                let v = RichText::new(&it.value);
                ui.add(egui::Label::new(if it.group == "GPS" { v.color(GPS) } else { v }).selectable(true));
            });
        }
        ui.add_space(6.0);
        ui.label(RichText::new("Dates inside a file are as the program that wrote it recorded them: EXIF times are the camera's clock (see the offset item when present), PDF and Office times usually carry a zone or are UTC. They are not the file system times.").weak().small());
    });
    request
}
