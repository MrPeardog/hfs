//! The "Zimmerman tools" window: where the examiner's copies are, which tools are ready, and unpacking their zip files.
//! The tools are the examiner's own downloads; HFS only reads the zips and unpacks them into its own folder.

use std::sync::mpsc::{channel, Receiver};

use eframe::egui::{self, Color32, RichText};
use hfs_case::eztools::{self, Status, Unpacked};

const GOOD: Color32 = Color32::from_rgb(90, 180, 110);
const WARN: Color32 = Color32::from_rgb(220, 160, 60);

#[derive(Default)]
pub struct ToolsUi {
    pub open: bool,
    running: Option<Receiver<Vec<(String, Unpacked)>>>,
    /// What the last unpacking did.
    report: Vec<(String, Unpacked)>,
}

impl ToolsUi {
    /// Unpack the zips of the tools folder in the background (does nothing without a folder or while running).
    pub fn start_unpack(&mut self) {
        if self.running.is_some() {
            return;
        }
        let Some(dir) = eztools::tools_dir() else { return };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(eztools::unpack_tools(&dir));
        });
        self.running = Some(rx);
    }

    pub fn show(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.running {
            match rx.try_recv() {
                Ok(r) => {
                    self.report = r;
                    self.running = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => self.running = None,
                Err(_) => ctx.request_repaint_after(std::time::Duration::from_millis(300)),
            }
        }
        if !self.open {
            return;
        }
        let mut open = self.open;
        let mut choose = false;
        let mut unpack = false;
        egui::Window::new("Zimmerman tools").open(&mut open).default_width(560.0).show(ctx, |ui| {
            let dir = eztools::tools_dir();
            ui.label(RichText::new("Eric Zimmerman's tools are your own copies: HFS never installs or downloads them.").weak());
            ui.horizontal(|ui| {
                ui.label("Folder:");
                ui.label(RichText::new(dir.as_ref().map_or("not set".to_string(), |d| d.display().to_string())).strong());
                if ui.button("Choose...").clicked() {
                    choose = true;
                }
            });
            ui.horizontal(|ui| {
                let busy = self.running.is_some();
                if ui.add_enabled(dir.is_some() && !busy, egui::Button::new("Unpack the zip files now")).on_hover_text(format!("Extracts each zip in the folder into {} (once; the originals are not changed)", eztools::cache_dir().display())).clicked() {
                    unpack = true;
                }
                if busy {
                    ui.spinner();
                    ui.label("unpacking...");
                }
            });
            for (name, r) in &self.report {
                if let Unpacked::Failed(e) = r {
                    ui.colored_label(WARN, format!("{name}: {e}"));
                }
            }
            ui.separator();
            egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                egui::Grid::new("tool_status").striped(true).num_columns(3).show(ui, |ui| {
                    let rows = eztools::GUI_TOOLS.iter().map(|t| (t.name, t.exe, t.reads)).chain(eztools::TOOLS.iter().map(|t| (t.name, t.exe, t.reads)));
                    for (name, exe, reads) in rows {
                        ui.label(name);
                        match eztools::status(dir.as_deref(), exe) {
                            Status::Ready(_) => ui.label(RichText::new("ready").color(GOOD)),
                            Status::InZip(_) => ui.label(RichText::new("in a zip").color(WARN)),
                            Status::Missing => ui.label(RichText::new("not found").weak()),
                        };
                        ui.label(RichText::new(reads).weak());
                        ui.end_row();
                    }
                });
            });
            ui.separator();
            ui.label(RichText::new("To get every tool in the same, current form, run Eric Zimmerman's Get-ZimmermanTools.ps1 PowerShell script (from his GitHub page) with -Dest set to this folder, then press Unpack. Run it yourself: HFS does not fetch anything.").weak());
        });
        self.open = open;
        if choose {
            if let Some(d) = rfd::FileDialog::new().set_title("Folder holding the Eric Zimmerman tools (or their zip files)").pick_folder() {
                match eztools::set_tools_dir(&d) {
                    Ok(()) => self.start_unpack(),
                    Err(e) => self.report = vec![("folder".to_string(), Unpacked::Failed(e.to_string()))],
                }
            }
        }
        if unpack {
            self.start_unpack();
        }
    }
}
