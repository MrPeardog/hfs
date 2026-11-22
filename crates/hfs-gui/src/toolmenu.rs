//! The "Open with" and "Send to" sub-menus for files of the case: Eric Zimmerman's programs, which work on a copy of
//! the file. Shared by the File System table and the Timeline.

use eframe::egui::{self, RichText};

/// What the examiner picked.
pub enum Pick {
    /// Start `tool` on the file(s); `window` = open its program rather than run its command-line tool.
    Run { tool: String, window: bool },
    /// "Choose tools folder...".
    ChooseDir,
}

/// Draw "Open with" and "Send to" for files named `kinds` (lower-case path, is a folder).
pub fn menus(ui: &mut egui::Ui, kinds: &[(String, bool)]) -> Option<Pick> {
    let mut pick = None;
    ui.menu_button("Open with", |ui| {
        ui.label(RichText::new("Eric Zimmerman programs (opened on a copy)").weak());
        let dir = hfs_case::eztools::tools_dir();
        let programs = hfs_case::eztools::gui_tools_for(kinds);
        if programs.is_empty() {
            ui.label("No Zimmerman program opens this selection");
        }
        for t in programs {
            let installed = dir.as_deref().and_then(|d| hfs_case::eztools::find_exe(d, t.exe)).is_some();
            let hint = if !installed {
                format!("{} was not found in the tools folder", t.exe)
            } else if t.file_argument {
                format!("Copy the selected file out of the evidence and open it in {}", t.name)
            } else {
                format!("Copy the selected file out of the evidence and start {}; open the copy from its File menu (File Explorer shows it)", t.name)
            };
            if ui.add_enabled(installed, egui::Button::new(t.name)).on_hover_text(hint).clicked() {
                pick = Some(Pick::Run { tool: t.name.to_string(), window: true });
                ui.close();
            }
        }
    });
    ui.menu_button("Send to", |ui| {
        ui.label(RichText::new("Eric Zimmerman tools").weak());
        let dir = hfs_case::eztools::tools_dir();
        let tools = hfs_case::eztools::tools_for(kinds);
        if tools.is_empty() {
            ui.label("No Zimmerman tool reads this selection");
        }
        for t in tools {
            let installed = dir.as_deref().and_then(|d| hfs_case::eztools::find_exe(d, t.exe)).is_some();
            let hint = if installed { format!("Run {} on a copy of the selected item(s); results go to the case's .hfsout folder", t.name) } else { format!("{} was not found in the tools folder", t.exe) };
            if ui.add_enabled(installed, egui::Button::new(t.name)).on_hover_text(hint).clicked() {
                pick = Some(Pick::Run { tool: t.name.to_string(), window: false });
                ui.close();
            }
        }
        ui.separator();
        let shown = dir.map_or("not set".to_string(), |d| d.display().to_string());
        if ui.button("Choose tools folder...").on_hover_text(format!("Where the Zimmerman tools are unpacked (now: {shown})")).clicked() {
            pick = Some(Pick::ChooseDir);
            ui.close();
        }
    });
    pick
}
