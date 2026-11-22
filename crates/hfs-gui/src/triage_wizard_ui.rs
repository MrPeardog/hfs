//! The Triage Wizard: ask what kind of case this is, show what HFS sees in the volume that points to a type, then run
//! triage with that choice.
//!
//! Step 1 picks the case type from a fixed list (bubbles; several may be chosen, "General" means none). HFS looks at
//! the volume in the background and suggests types with the reasons; it only suggests, the examiner decides, and
//! whatever is chosen only adds findings and puts them first: no finding is ever hidden (see `hfs_case::casetype`).
//! Step 2 shows what will happen and starts the run. The choice is kept in the case, and what HFS suggested is written
//! to the audit log next to what the examiner chose.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};

use eframe::egui::{self, Color32, RichText};
use hfs_case::casetype::{self, CaseType, Suggestion};

const GOOD: Color32 = Color32::from_rgb(80, 170, 100);
const WARN: Color32 = Color32::from_rgb(220, 160, 60);

/// What the wizard asks the program to do when the examiner presses Run.
#[derive(Debug, Clone, PartialEq)]
pub struct WizardRequest {
    pub evidence: i64,
    pub part: usize,
    /// The case types chosen (empty = General).
    pub types: Vec<CaseType>,
    /// Read the registry artifacts and event logs again first.
    pub refresh: bool,
    /// What HFS suggested and what was chosen, for the audit log.
    pub note: String,
}

type ScanResult = Result<Vec<Suggestion>, String>;

#[derive(Default)]
pub struct TriageWizard {
    open: bool,
    step: u8,
    path: PathBuf,
    evidence: i64,
    part: usize,
    title: String,
    chosen: BTreeSet<CaseType>,
    refresh: bool,
    scan: Option<Receiver<ScanResult>>,
    suggestions: Option<ScanResult>,
}

/// Choose or drop one type; `None` is the "General" bubble: it clears the choice.
pub(crate) fn toggle(chosen: &mut BTreeSet<CaseType>, which: Option<CaseType>) {
    match which {
        None => chosen.clear(),
        Some(t) => {
            if !chosen.remove(&t) {
                chosen.insert(t);
            }
        }
    }
}

/// One line for the audit log: what HFS suggested, and what the examiner chose.
pub(crate) fn audit_note(suggestions: Option<&ScanResult>, chosen: &[CaseType]) -> String {
    let seen = match suggestions {
        Some(Ok(v)) if v.is_empty() => "nothing pointed to a particular type".to_string(),
        Some(Ok(v)) => v.iter().map(|s| format!("{} ({}, score {})", s.ty.label(), if s.suggested { "suggested" } else { "possible" }, s.score)).collect::<Vec<_>>().join(", "),
        Some(Err(e)) => format!("the check failed: {e}"),
        None => "no check was made".to_string(),
    };
    format!("Triage Wizard: HFS saw: {seen}; the examiner chose: {} (indicator list version {})", casetype::labels(chosen), casetype::PROFILE_VERSION)
}

impl TriageWizard {
    /// HFS is still looking at the volume (the screenshot hook waits for this).
    pub fn scanning(&self) -> bool {
        self.scan.is_some()
    }

    /// Open the wizard for one volume. The types already chosen for the case are preselected, and (unless a job is
    /// running that would compete for the case file) HFS starts looking at the volume for hints.
    pub fn start(&mut self, ctx: &egui::Context, path: &Path, evidence: i64, part: usize, title: String, busy: bool) {
        self.open = true;
        self.step = 1;
        self.path = path.to_path_buf();
        self.evidence = evidence;
        self.part = part;
        self.title = title;
        self.refresh = false;
        self.suggestions = None;
        self.scan = None;
        self.chosen = hfs_case::Case::open(path).and_then(|c| casetype::selected(&c)).unwrap_or_default().into_iter().collect();
        if !busy {
            self.look(ctx);
        }
    }

    /// Look at the volume for hints, in the background.
    fn look(&mut self, ctx: &egui::Context) {
        let (tx, rx) = channel();
        let (path, ev, part, ctx) = (self.path.clone(), self.evidence, self.part, ctx.clone());
        std::thread::spawn(move || {
            let r = hfs_case::Case::open(&path).and_then(|c| {
                let vol = c.volume(ev, part)?.id;
                casetype::suggest(&c, Some(vol))
            });
            let _ = tx.send(r.map_err(|e| e.to_string()));
            ctx.request_repaint();
        });
        self.suggestions = None;
        self.scan = Some(rx);
    }

    fn bubble(ui: &mut egui::Ui, on: bool, text: &str) -> bool {
        ui.add(egui::Button::new(RichText::new(text).strong()).selected(on).corner_radius(14.0).min_size(egui::vec2(0.0, 28.0))).clicked()
    }

    /// Draw the wizard. Returns a request when Run is pressed.
    pub fn show(&mut self, ctx: &egui::Context, busy: bool) -> Option<WizardRequest> {
        if !self.open {
            return None;
        }
        if let Some(rx) = &self.scan {
            if let Ok(r) = rx.try_recv() {
                self.suggestions = Some(r);
                self.scan = None;
            }
        }
        let mut open = self.open;
        let (mut next, mut back, mut cancel, mut run, mut look_again) = (false, false, false, false, false);
        let mut toggled: Option<Option<CaseType>> = None;
        egui::Window::new("Triage Wizard").open(&mut open).collapsible(false).resizable(false).default_width(600.0).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
            ui.label(RichText::new(&self.title).weak());
            ui.horizontal(|ui| {
                for (n, name) in [(1u8, "1  Case type"), (2, "2  Check and run")] {
                    let mut t = RichText::new(name);
                    t = if self.step == n { t.strong() } else { t.weak() };
                    ui.label(t);
                    if n == 1 {
                        ui.label(RichText::new(">").weak());
                    }
                }
            });
            ui.separator();
            if self.step == 1 {
                ui.heading("What kind of case is this?");
                ui.label(RichText::new("This sets what triage looks harder at. It only adds findings and lists them first. It never hides one, and the general order is always saved next to it. Choose more than one if the matter is both.").weak());
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if Self::bubble(ui, self.chosen.is_empty(), "General (not sure)") {
                        toggled = Some(None);
                    }
                    for t in casetype::ALL {
                        if Self::bubble(ui, self.chosen.contains(t), t.label()) {
                            toggled = Some(Some(*t));
                        }
                    }
                });
                ui.add_space(2.0);
                for t in casetype::ALL {
                    ui.label(RichText::new(format!("{}: {}", t.label(), t.blurb())).weak().small());
                }
                ui.add_space(8.0);
                ui.group(|ui| {
                    ui.horizontal(|ui| {
                        ui.strong("What HFS sees in this volume");
                        if self.scan.is_some() {
                            ui.add(egui::Spinner::new());
                            ui.label(RichText::new("looking...").weak());
                        } else if ui.small_button("Look again").on_hover_text("Search the volume's files and artifacts for what is typical of each case type").clicked() {
                            look_again = true;
                        }
                    });
                    match &self.suggestions {
                        None if self.scan.is_none() => {
                            ui.label(RichText::new(if busy { "A job is running; press Look again when it has finished." } else { "Not looked at yet." }).weak());
                        }
                        None => {}
                        Some(Err(e)) => {
                            ui.label(RichText::new(format!("Could not look: {e}")).color(WARN));
                        }
                        Some(Ok(v)) if v.is_empty() => {
                            ui.label("Nothing here points to a particular type. General triage fits.");
                        }
                        Some(Ok(v)) => {
                            for s in v {
                                ui.horizontal(|ui| {
                                    if s.suggested {
                                        ui.label(RichText::new("Suggested").color(GOOD).strong());
                                    } else {
                                        ui.label(RichText::new("Possible").color(WARN));
                                    }
                                    ui.strong(s.ty.label());
                                    if !self.chosen.contains(&s.ty) && ui.small_button("Choose").clicked() {
                                        toggled = Some(Some(s.ty));
                                    }
                                });
                                for r in &s.reasons {
                                    ui.label(RichText::new(format!("   {r}")).weak().small());
                                }
                                ui.add_space(2.0);
                            }
                            ui.label(RichText::new("HFS only suggests, from names and artifacts. You decide, and none of this is a conclusion.").weak().small());
                        }
                    }
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                    if ui.button("Next >").clicked() {
                        next = true;
                    }
                });
            } else {
                ui.heading("Check and run");
                let types: Vec<CaseType> = self.chosen.iter().copied().collect();
                ui.label(format!("Case type: {}", casetype::labels(&types)));
                ui.add_space(4.0);
                ui.label("Triage will:");
                ui.label("  - read this volume's registry artifacts and event logs first, if that has not been done");
                ui.label("  - write the execution, logon, persistence, file and findings views to the Tool Results tab");
                if types.is_empty() {
                    ui.label("  - list its findings by severity, as usual (General)");
                } else {
                    ui.label(format!("  - add findings for what is typical of {} and list them first within each severity", types.iter().map(|t| t.label().to_lowercase()).collect::<Vec<_>>().join(" and ")));
                    ui.label("  - keep every general finding, and also save them in general order");
                    ui.label("  - record the case type and what HFS suggested in the audit log");
                }
                ui.add_space(6.0);
                ui.checkbox(&mut self.refresh, "Read the artifacts and events again (replaces what is stored for this volume)");
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("< Back").clicked() {
                        back = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                    if ui.add_enabled(!busy, egui::Button::new("Run triage")).on_disabled_hover_text("Wait for the running job to finish").clicked() {
                        run = true;
                    }
                });
            }
        });
        if let Some(w) = toggled {
            toggle(&mut self.chosen, w);
        }
        if look_again {
            self.look(ctx);
        }
        if next {
            self.step = 2;
        }
        if back {
            self.step = 1;
        }
        self.open = open && !cancel;
        if run {
            self.open = false;
            let types: Vec<CaseType> = self.chosen.iter().copied().collect();
            return Some(WizardRequest { evidence: self.evidence, part: self.part, note: audit_note(self.suggestions.as_ref(), &types), types, refresh: self.refresh });
        }
        None
    }

    /// For screenshots: draw step 2 straight away.
    pub fn go_to_step(&mut self, step: u8) {
        self.step = step;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bubbles_toggle_and_general_clears() {
        let mut c = BTreeSet::new();
        toggle(&mut c, Some(CaseType::SoftwarePiracy));
        assert_eq!(c.len(), 1);
        toggle(&mut c, Some(CaseType::EmailHarassment));
        assert_eq!(c.len(), 2, "several types may be chosen");
        toggle(&mut c, Some(CaseType::SoftwarePiracy));
        assert_eq!(c.iter().copied().collect::<Vec<_>>(), vec![CaseType::EmailHarassment], "a second click takes a type out");
        toggle(&mut c, None);
        assert!(c.is_empty(), "General means no type");
        toggle(&mut c, None);
        assert!(c.is_empty());
    }

    #[test]
    fn the_audit_note_says_what_hfs_saw_and_what_was_chosen() {
        let s = vec![Suggestion { ty: CaseType::SoftwarePiracy, score: 5, suggested: true, reasons: vec![] }, Suggestion { ty: CaseType::EmailHarassment, score: 2, suggested: false, reasons: vec![] }];
        let note = audit_note(Some(&Ok(s)), &[CaseType::EmailHarassment]);
        assert!(note.contains("Software piracy (suggested, score 5)"), "{note}");
        assert!(note.contains("Email harassment (possible, score 2)"), "{note}");
        assert!(note.contains("the examiner chose: Email harassment"), "{note}");
        assert!(note.contains("indicator list version"), "{note}");
        assert!(audit_note(Some(&Ok(vec![])), &[]).contains("nothing pointed to a particular type"));
        assert!(audit_note(Some(&Ok(vec![])), &[]).contains("the examiner chose: General"));
        assert!(audit_note(Some(&Err("locked".into())), &[]).contains("the check failed: locked"));
        assert!(audit_note(None, &[]).contains("no check was made"));
    }
}
