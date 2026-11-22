//! The ribbon: one row under the tabs, large icon + short label buttons in labelled groups. Every button does what the
//! same-named menu item does (the menus stay); a button that cannot be used right now is greyed out, not hidden.

use eframe::egui::{self, Color32, RichText, Sense, Vec2};

use crate::icons::Icon;

/// What a ribbon button asks the application to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    NewCase,
    OpenCase,
    AddImage,
    Notes,
    Scan,
    Journal,
    Reload,
    Verify,
    Triage,
    TriageAgain,
    History,
    Wizard,
    AvScan,
    AvUpdate,
    Entropy,
    Export,
    Carve,
    NewSignature,
    Kape,
    ZimmermanTools,
    Scripts,
}

/// What a button needs before it can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    Nothing,
    /// A case is open (and no job is running).
    Case,
    /// A volume is chosen (and no job is running).
    Volume,
    /// An evidence item is selected (and no job is running).
    Evidence,
}

/// What is true right now, for greying buttons out.
#[derive(Debug, Clone, Copy, Default)]
pub struct State {
    pub case: bool,
    pub volume: bool,
    pub evidence: bool,
    pub busy: bool,
}

impl State {
    pub fn allows(&self, need: Need) -> bool {
        match need {
            Need::Nothing => true,
            Need::Case => self.case && !self.busy,
            Need::Volume => self.volume && !self.busy,
            Need::Evidence => self.evidence && !self.busy,
        }
    }
}

pub struct Button {
    pub icon: Icon,
    pub label: &'static str,
    pub act: Act,
    pub need: Need,
    pub tip: &'static str,
}

pub struct Group {
    pub name: &'static str,
    pub buttons: Vec<Button>,
}

fn b(icon: Icon, label: &'static str, act: Act, need: Need, tip: &'static str) -> Button {
    Button { icon, label, act, need, tip }
}

fn g(name: &'static str, buttons: Vec<Button>) -> Group {
    Group { name, buttons }
}

fn case_group() -> Group {
    g(
        "Case",
        vec![
            b(Icon::NewCase, "New case", Act::NewCase, Need::Nothing, "Make a new case (File > New case)"),
            b(Icon::OpenCase, "Open case", Act::OpenCase, Need::Nothing, "Open a case file (File > Open case)"),
            b(Icon::AddEvidence, "Add image", Act::AddImage, Need::Case, "Add a disk image to the case (Evidence > Add image)"),
            b(Icon::Notes, "Notes", Act::Notes, Need::Case, "Case notes that stay on top and are saved with the case"),
        ],
    )
}

fn scan_group() -> Group {
    g(
        "Volume",
        vec![
            b(Icon::HashScan, "Hash scan", Act::Scan, Need::Volume, "Hash and signature scan of this volume (Process > Scan the volume)"),
            b(Icon::Journal, "Journal", Act::Journal, Need::Volume, "Load the NTFS change journal"),
            b(Icon::Reload, "Reload", Act::Reload, Need::Volume, "Read the file listing again"),
        ],
    )
}

fn protect_group(with_entropy: bool) -> Group {
    let mut v = vec![
        b(Icon::Shield, "AV scan", Act::AvScan, Need::Volume, "Scan this volume with ClamAV (Process > Antivirus)"),
        b(Icon::ShieldUpdate, "AV update", Act::AvUpdate, Need::Case, "Download the newest ClamAV virus definitions"),
    ];
    if with_entropy {
        v.insert(0, b(Icon::Encryption, "Encryption", Act::Entropy, Need::Volume, "Test the high-entropy files for signs of encryption"));
    }
    g("Protect", v)
}

fn export_group() -> Group {
    g(
        "Export and carve",
        vec![
            b(Icon::Export, "Export", Act::Export, Need::Volume, "Copy files to a folder with a hash manifest"),
            b(Icon::Carve, "Carve", Act::Carve, Need::Volume, "Carve for files of chosen types"),
            b(Icon::Signature, "Signature", Act::NewSignature, Need::Case, "Teach the carver a new kind of file from samples"),
        ],
    )
}

fn triage_group() -> Group {
    g(
        "Triage",
        vec![
            b(Icon::Wizard, "Wizard", Act::Wizard, Need::Volume, "Triage Wizard: say what kind of case this is, then run triage"),
            b(Icon::Triage, "Triage", Act::Triage, Need::Volume, "One-click triage of this Windows volume"),
            b(Icon::Reload, "Re-read", Act::TriageAgain, Need::Volume, "Triage, reading the artifacts and events again first"),
            b(Icon::History, "Web history", Act::History, Need::Volume, "Read the browsers' visits, downloads and searches"),
        ],
    )
}

fn tools_group() -> Group {
    g(
        "Tools",
        vec![
            b(Icon::Tools, "Zimmerman", Act::ZimmermanTools, Need::Nothing, "Eric Zimmerman's tools: where they are and which are ready"),
            b(Icon::Collect, "KAPE", Act::Kape, Need::Nothing, "Collect files with a KAPE target and run KAPE modules"),
            b(Icon::Scripts, "Scripts", Act::Scripts, Need::Case, "Run your own Python scripts against the case"),
        ],
    )
}

/// The groups of one major tab (0 Evidence, 1 Files, 2 Analysis, 3 Search, 4 Results, 5 Advanced).
pub fn groups_for(tab_group: usize) -> Vec<Group> {
    match tab_group {
        0 => vec![case_group(), g("Image", vec![b(Icon::Verify, "Verify hash", Act::Verify, Need::Evidence, "Check the image against its acquisition hash")]), scan_group()],
        1 => vec![scan_group(), protect_group(true), export_group()],
        2 => vec![triage_group(), protect_group(false)],
        3 => vec![scan_group(), g("Image", vec![b(Icon::Encryption, "Encryption", Act::Entropy, Need::Volume, "Test the high-entropy files for signs of encryption")])],
        4 => vec![triage_group(), tools_group()],
        _ => vec![tools_group(), export_group()],
    }
}

const BUTTON: Vec2 = Vec2::new(64.0, 66.0);

/// One large button: the icon above a short label. Returns the response (clicked when pressed and enabled).
fn big_button(ui: &mut egui::Ui, icon: Icon, label: &str, enabled: bool, tip: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(BUTTON, if enabled { Sense::click() } else { Sense::hover() });
    if ui.is_rect_visible(rect) {
        let v = ui.visuals();
        let (text, line) = if enabled { (v.strong_text_color(), v.text_color()) } else { (v.weak_text_color(), v.weak_text_color().gamma_multiply(0.7)) };
        if enabled && resp.hovered() {
            let fill = if resp.is_pointer_button_down_on() { v.widgets.active.bg_fill } else { v.widgets.hovered.bg_fill };
            ui.painter().rect_filled(rect, 4.0, fill);
        }
        let icon_rect = egui::Rect::from_center_size(egui::pos2(rect.center().x, rect.top() + 24.0), Vec2::splat(30.0));
        icon.paint(ui.painter(), icon_rect, if enabled { text } else { line });
        ui.painter().text(egui::pos2(rect.center().x, rect.bottom() - 11.0), egui::Align2::CENTER_CENTER, label, egui::FontId::proportional(11.5), text);
    }
    resp.on_hover_text(tip)
}

/// Draw the ribbon of one major tab; returns what was pressed.
pub fn show(ui: &mut egui::Ui, tab_group: usize, state: State) -> Option<Act> {
    let mut pressed = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        for (i, group) in groups_for(tab_group).iter().enumerate() {
            if i > 0 {
                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);
            }
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    for btn in &group.buttons {
                        let enabled = state.allows(btn.need);
                        if big_button(ui, btn.icon, btn.label, enabled, btn.tip).clicked() && enabled {
                            pressed = Some(btn.act);
                        }
                    }
                });
                ui.label(RichText::new(group.name).small().color(Color32::GRAY));
            });
        }
    });
    pressed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tab_has_a_ribbon_and_buttons_are_greyed_by_what_they_need() {
        for t in 0..6 {
            let groups = groups_for(t);
            assert!(!groups.is_empty());
            for grp in &groups {
                assert!(!grp.buttons.is_empty());
                // Labels are short enough for a 64 px button.
                assert!(grp.buttons.iter().all(|x| x.label.chars().count() <= 12), "{}", grp.name);
            }
        }
        let none = State::default();
        assert!(none.allows(Need::Nothing) && !none.allows(Need::Case) && !none.allows(Need::Volume) && !none.allows(Need::Evidence));
        let open = State { case: true, volume: true, evidence: true, busy: false };
        assert!(open.allows(Need::Case) && open.allows(Need::Volume) && open.allows(Need::Evidence));
        let busy = State { busy: true, ..open };
        assert!(busy.allows(Need::Nothing) && !busy.allows(Need::Case) && !busy.allows(Need::Volume));
    }

    #[test]
    fn every_action_appears_in_some_ribbon_once_per_tab() {
        let all: std::collections::BTreeSet<String> = (0..6).flat_map(groups_for).flat_map(|g| g.buttons).map(|b| format!("{:?}", b.act)).collect();
        // The actions the menus offer (apart from exiting and the View menu) are all reachable from a ribbon.
        for want in ["NewCase", "OpenCase", "AddImage", "Notes", "Scan", "Journal", "Reload", "Verify", "Triage", "TriageAgain", "History", "Wizard", "AvScan", "AvUpdate", "Entropy", "Export", "Carve", "NewSignature", "Kape", "ZimmermanTools", "Scripts"] {
            assert!(all.contains(want), "{want} is in no ribbon");
        }
        for t in 0..6 {
            let acts: Vec<Act> = groups_for(t).into_iter().flat_map(|g| g.buttons).map(|b| b.act).collect();
            let mut seen = acts.clone();
            seen.dedup();
            let set: std::collections::BTreeSet<String> = acts.iter().map(|a| format!("{a:?}")).collect();
            assert_eq!(set.len(), acts.len(), "tab {t} repeats an action");
        }
    }
}
