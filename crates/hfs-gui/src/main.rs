//! hfs-gui: a desktop front end for hfs case files.

// A window program: no console window opens beside it (the HFS_GUI_* test hooks write nothing to a console either).
#![cfg_attr(not(test), windows_subsystem = "windows")]

/// The beta label shown next to the version (keep in step with `AppBeta` in installer/hfs.iss).
const BETA: &str = "beta 31";

mod app;
mod artifact_info;
mod artifacts_ui;
mod bookmark_bar;
mod bookmarks_ui;
mod calendar;
mod events_ui;
mod columns;
mod data;
mod disk_map;
mod flagui;
mod file_filters;
mod file_types;
mod fmt;
mod gallery_ui;
mod hashset_ui;
mod hex_inspect;
mod hex_ui;
mod icons;
mod kape_ui;
mod index_ui;
mod keyword_ui;
mod mail_ui;
mod meta_ui;
mod native_ui;
mod thumbs_ui;
mod notes_ui;
mod prefs;
mod thumbs;
mod tools_ui;
mod triage_wizard_ui;
mod timeline_ui;
mod toolmenu;
mod tl_data;
mod tl_work;
mod results_ui;
mod ribbon;
mod script_ui;
mod selection;
mod signature_ui;
mod worker;

fn main() -> eframe::Result {
    let case = std::env::args().nth(1).or_else(|| std::env::var("HFS_GUI_CASE").ok());
    let mut viewport = eframe::egui::ViewportBuilder::default().with_inner_size([1440.0, 880.0]).with_min_inner_size([900.0, 560.0]).with_title(format!("HFS - Hurst Forensic Suite {} {}", env!("CARGO_PKG_VERSION"), BETA));
    if let Ok(img) = image::load_from_memory(include_bytes!("../../../installer/hfs-256.png")) {
        let rgba = img.to_rgba8();
        let (width, height) = rgba.dimensions();
        viewport = viewport.with_icon(eframe::egui::IconData { rgba: rgba.into_raw(), width, height });
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native(
        "hfs",
        options,
        Box::new(move |cc| {
            egui_extras::install_image_loaders(&cc.egui_ctx);
            Ok(Box::new(app::App::new(cc, case)))
        }),
    )
}
