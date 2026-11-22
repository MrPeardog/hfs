//! The KAPE window: pick a target (what to collect from the volume being looked at) and, optionally, modules (what to
//! run on the collected files). HFS reads the examiner's own KAPE folder; it does not start `kape.exe`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use eframe::egui::{self, Color32, RichText};
use hfs_case::kape::{self, ModuleInfo, TargetInfo};

const WARN: Color32 = Color32::from_rgb(220, 160, 60);

/// What the window asks the program to do.
#[derive(Debug, Clone)]
pub struct KapeRequest {
    pub dir: PathBuf,
    pub evidence: i64,
    pub part: usize,
    pub target: String,
    pub modules: Vec<String>,
}

#[derive(Default)]
pub struct KapeUi {
    pub open: bool,
    dir: Option<PathBuf>,
    targets: Vec<TargetInfo>,
    modules: Vec<ModuleInfo>,
    loaded_for: Option<PathBuf>,
    find_target: String,
    find_module: String,
    target: Option<String>,
    chosen: BTreeSet<String>,
    /// Rules and what each module would run, for the selected items.
    rules_note: String,
    plan_note: Vec<String>,
}

impl KapeUi {
    fn load(&mut self) {
        self.dir = kape::kape_dir();
        self.loaded_for = self.dir.clone();
        (self.targets, self.modules) = match &self.dir {
            Some(d) => (kape::list_targets(d), kape::list_modules(d)),
            None => (Vec::new(), Vec::new()),
        };
        self.target = None;
        self.chosen.clear();
        self.rules_note.clear();
        self.plan_note.clear();
    }

    fn explain(&mut self) {
        self.rules_note.clear();
        self.plan_note.clear();
        let Some(dir) = self.dir.clone() else { return };
        if let Some(t) = &self.target {
            match kape::rules_for(&dir, t) {
                Ok(r) => {
                    let mut cats: Vec<String> = r.iter().map(|x| x.category.clone()).filter(|c| !c.is_empty()).collect();
                    cats.sort();
                    cats.dedup();
                    self.rules_note = format!("{} rule(s){}", r.len(), if cats.is_empty() { String::new() } else { format!(": {}", cats.join(", ")) });
                }
                Err(e) => self.rules_note = e.to_string(),
            }
        }
        for m in &self.chosen {
            match kape::plan_module(&dir, m) {
                Ok(p) => {
                    self.plan_note.push(format!("{m}: {} command(s)", p.commands.len()));
                    self.plan_note.extend(p.skipped.iter().map(|s| format!("   skipped - {s}")));
                }
                Err(e) => self.plan_note.push(format!("{m}: {e}")),
            }
        }
    }

    /// Draw the window. `volume` is the volume being looked at (evidence id, partition, label).
    pub fn show(&mut self, ctx: &egui::Context, volume: Option<(i64, usize, String)>, busy: bool) -> Option<KapeRequest> {
        if !self.open {
            return None;
        }
        if self.loaded_for != kape::kape_dir() || (self.loaded_for.is_none() && self.targets.is_empty()) {
            self.load();
        }
        let mut open = self.open;
        let mut request = None;
        let mut choose = false;
        let mut explain = false;
        egui::Window::new("KAPE targets and modules").open(&mut open).default_width(760.0).default_height(560.0).show(ctx, |ui| {
            ui.label(RichText::new("Uses your own KAPE folder: HFS reads its target and module files and does the work itself, on a copy taken from the evidence. kape.exe is not started (it needs administrator rights and a mounted drive).").weak());
            ui.horizontal(|ui| {
                ui.label("KAPE folder:");
                ui.label(RichText::new(self.dir.as_ref().map_or("not set".to_string(), |d| d.display().to_string())).strong());
                if ui.button("Choose...").clicked() {
                    choose = true;
                }
            });
            if self.dir.is_none() {
                ui.label("Choose the folder KAPE was unpacked into (the one that contains Targets and Modules).");
                return;
            }
            ui.label(match &volume {
                Some((_, _, label)) => format!("Collects from: {label}"),
                None => "Pick a volume on the Evidence or File System tab first.".to_string(),
            });
            ui.separator();
            ui.columns(2, |cols| {
                cols[0].label(RichText::new("1. Target (what to collect)").strong());
                cols[0].add(egui::TextEdit::singleline(&mut self.find_target).hint_text("search targets").desired_width(f32::INFINITY));
                egui::ScrollArea::vertical().id_salt("kape_targets").max_height(300.0).show(&mut cols[0], |ui| {
                    let f = self.find_target.to_lowercase();
                    for t in self.targets.iter().filter(|t| f.is_empty() || t.name.to_lowercase().contains(&f) || t.description.to_lowercase().contains(&f)) {
                        let label = if t.compound { format!("{} (compound)", t.name) } else { t.name.clone() };
                        if ui.selectable_label(self.target.as_deref() == Some(t.name.as_str()), label).on_hover_text(&t.description).clicked() {
                            self.target = Some(t.name.clone());
                            explain = true;
                        }
                    }
                });
                cols[1].label(RichText::new("2. Modules (what to run on it; optional)").strong());
                cols[1].add(egui::TextEdit::singleline(&mut self.find_module).hint_text("search modules").desired_width(f32::INFINITY));
                egui::ScrollArea::vertical().id_salt("kape_modules").max_height(300.0).show(&mut cols[1], |ui| {
                    let f = self.find_module.to_lowercase();
                    for m in self.modules.iter().filter(|m| f.is_empty() || m.name.to_lowercase().contains(&f) || m.description.to_lowercase().contains(&f) || m.category.to_lowercase().contains(&f)) {
                        let mut on = self.chosen.contains(&m.name);
                        if ui.checkbox(&mut on, format!("{}  [{}]", m.name, m.category)).on_hover_text(&m.description).changed() {
                            if on {
                                self.chosen.insert(m.name.clone());
                            } else {
                                self.chosen.remove(&m.name);
                            }
                            explain = true;
                        }
                    }
                });
            });
            ui.separator();
            if let Some(t) = &self.target {
                ui.label(format!("Target {t}: {}", self.rules_note));
            }
            for l in &self.plan_note {
                ui.label(RichText::new(l).color(if l.starts_with("   skipped") { WARN } else { ui.visuals().text_color() }).small());
            }
            ui.label(RichText::new("Modules that need the live system, volatility or user-name variables are skipped and listed above. Only programs in KAPE's Modules\\bin folder are run, on the copy; each program's SHA-256 is written to the audit log.").weak().small());
            ui.horizontal(|ui| {
                let ready = self.target.is_some() && volume.is_some() && !busy;
                if ui.add_enabled(ready, egui::Button::new(if self.chosen.is_empty() { "Collect files" } else { "Collect and run modules" })).on_hover_text("Results appear in the Tool Results tab").clicked() {
                    if let (Some(t), Some((ev, part, _)), Some(dir)) = (&self.target, &volume, &self.dir) {
                        request = Some(KapeRequest { dir: dir.clone(), evidence: *ev, part: *part, target: t.clone(), modules: self.chosen.iter().cloned().collect() });
                    }
                }
                if busy {
                    ui.label(RichText::new("wait for the running job to finish").weak());
                }
            });
        });
        self.open = open;
        if choose {
            if let Some(d) = rfd::FileDialog::new().set_title("Your KAPE folder (holds Targets and Modules)").pick_folder() {
                match kape::set_kape_dir(&d) {
                    Ok(()) => self.load(),
                    Err(e) => self.rules_note = e.to_string(),
                }
            }
        }
        if explain {
            self.explain();
        }
        request
    }
}
