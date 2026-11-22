//! The Email tab: messages read from the volumes' mail files ("Read email"), listed in a sortable, filterable table
//! with a search box (subject, sender, recipients, body) and a list of the mail files on the left. The selected
//! message is shown below: text, the text of the HTML part (HTML is never rendered, so nothing is fetched or run),
//! every header, the Received path with times and IP addresses, and the raw message; attachments can be saved.

use std::path::Path;

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use hfs_analyze::mail::{Address, Message};
use hfs_case::{query_values, SqlValue};

use crate::columns::{Key, TableState};

const WARN: Color32 = Color32::from_rgb(220, 160, 60);
const DELETED: Color32 = Color32::from_rgb(190, 110, 110);

/// A volume that can be read: (evidence id, partition index, label).
pub type VolumeChoice = (i64, usize, String);

/// Most messages loaded into the table at once.
const LIMIT: usize = 100_000;
/// Most of the raw message shown.
const RAW_SHOWN: usize = 200_000;

struct Row {
    pk: i64,
    date: String,
    from: String,
    to: String,
    subject: String,
    attachments: i64,
    labels: String,
    source: String,
    deleted: bool,
    utime: Option<i64>,
    volume_id: Option<i64>,
}

struct Source {
    label: String,
    path: String,
    messages: i64,
    deleted: bool,
    notes: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Text,
    Html,
    Headers,
    Path,
    Raw,
}

pub struct MailUi {
    rows: Vec<Row>,
    sources: Vec<Source>,
    loaded: bool,
    note: String,
    total: usize,
    text: String,
    /// Only this mail file (its path), or all.
    source: Option<String>,
    include_deleted: bool,
    table: TableState,
    selected: Option<usize>,
    shown: Option<(i64, Result<Message, String>, usize)>,
    view: View,
    save_note: String,
    hook_select: Option<usize>,
    /// The whole displayed email, bookmarked by the button: (snapshot, flag). Taken by the app, which stores it.
    pending_bookmark: Option<(hfs_case::timemarks::TimelineMark, String)>,
}

/// The email as the details pane shows it: subject, addresses, date, labels, attachments, notes, then the body in the
/// view that is open (text, HTML as text, headers, Received path or raw).
fn displayed_text(m: &Message, view: View, raw: &[u8]) -> String {
    let mut s = String::new();
    s.push_str(&format!("Subject: {}\n", if m.subject.is_empty() { "(no subject)" } else { &m.subject }));
    s.push_str(&format!("From: {}\nTo: {}\n", addrs(&m.from), addrs(&m.to)));
    if !m.cc.is_empty() {
        s.push_str(&format!("Cc: {}\n", addrs(&m.cc)));
    }
    s.push_str(&format!("Date: {}\n", m.date_text));
    if !m.labels.is_empty() {
        s.push_str(&format!("Folder / labels: {}\n", m.labels.join(", ")));
    }
    if !m.attachments.is_empty() {
        s.push_str(&format!("{} attachment(s):\n", m.attachments.len()));
        for a in &m.attachments {
            s.push_str(&format!("  {} ({} bytes, {}, SHA-256 {})\n", if a.name.is_empty() { "(unnamed)" } else { &a.name }, a.size, a.content_type, a.sha256));
        }
    }
    for n in &m.notes {
        s.push_str(&format!("Note: {n}\n"));
    }
    s.push_str(&format!("\n--- {} ---\n", match view {
        View::Text => "Text",
        View::Html => "HTML (as text)",
        View::Headers => "Headers",
        View::Path => "Received path",
        View::Raw => "Raw",
    }));
    match view {
        View::Text => {
            let t = m.body_text();
            s.push_str(if t.trim().is_empty() { "(no text)" } else { &t });
        }
        View::Html => s.push_str(&if m.html.is_empty() { "(no HTML part)".to_string() } else { hfs_analyze::text::html_text(&m.html) }),
        View::Headers => {
            for (n, v) in &m.headers {
                s.push_str(&format!("{n}: {v}\n"));
            }
        }
        View::Path => {
            for (i, h) in m.received.iter().enumerate().rev() {
                s.push_str(&format!("{}. {}{}\n   {}\n", m.received.len() - i, h.time.map(hfs_analyze::regviews::unix_text).unwrap_or_else(|| "no time".into()), if h.ips.is_empty() { String::new() } else { format!("  IP {}", h.ips.join(", ")) }, h.raw));
            }
        }
        View::Raw => s.push_str(&String::from_utf8_lossy(&raw[..raw.len().min(RAW_SHOWN)])),
    }
    s
}

fn text(v: &SqlValue) -> String {
    match v {
        SqlValue::Null => String::new(),
        SqlValue::Integer(i) => i.to_string(),
        SqlValue::Real(f) => f.to_string(),
        SqlValue::Text(t) => t.clone(),
        SqlValue::Blob(_) => String::new(),
    }
}

fn int(v: &SqlValue) -> i64 {
    match v {
        SqlValue::Integer(i) => *i,
        _ => 0,
    }
}

const HEADERS: [&str; 7] = ["Date", "From", "To", "Subject", "Att.", "Folder / labels", "File"];

fn addrs(a: &[Address]) -> String {
    a.iter().map(Address::display).collect::<Vec<_>>().join("; ")
}

impl MailUi {
    pub fn new() -> Self {
        Self { rows: Vec::new(), sources: Vec::new(), loaded: false, note: String::new(), total: 0, text: String::new(), source: None, include_deleted: true, table: TableState::new(7, Some((0, true))).named("email"), selected: None, shown: None, view: View::Text, save_note: String::new(), hook_select: None, pending_bookmark: None }
    }

    /// The email the examiner asked to bookmark, with its flag (empty = plain bookmark), if any.
    pub fn take_bookmark(&mut self) -> Option<(hfs_case::timemarks::TimelineMark, String)> {
        self.pending_bookmark.take()
    }

    /// Screenshot hook: search text, selected row and view (text, html, headers, path, raw).
    pub fn set_filter(&mut self, text: &str, select: Option<usize>, view: &str) {
        self.text = text.to_string();
        self.loaded = false;
        self.hook_select = select;
        self.view = match view {
            "html" => View::Html,
            "headers" => View::Headers,
            "path" => View::Path,
            "raw" => View::Raw,
            _ => View::Text,
        };
    }

    /// The case changed (a job finished): read the messages again.
    pub fn invalidate(&mut self) {
        self.loaded = false;
    }

    fn load(&mut self, case: &Path) {
        self.loaded = true;
        self.selected = None;
        self.shown = None;
        self.table.invalidate();
        self.sources = query_values(case, "SELECT e.label, v.idx, s.path, s.messages, s.deleted, COALESCE(s.notes, '') FROM mail_sources s JOIN volumes v ON v.id = s.volume_id JOIN evidence e ON e.id = v.evidence_id ORDER BY e.id, v.idx, s.path", &[])
            .map(|r| r.rows.iter().map(|c| Source { label: format!("{} p{}", text(&c[0]), int(&c[1])), path: text(&c[2]), messages: int(&c[3]), deleted: int(&c[4]) == 1, notes: text(&c[5]) }).collect())
            .unwrap_or_default();
        let mut cond: Vec<String> = Vec::new();
        let mut params: Vec<SqlValue> = Vec::new();
        if let Some(s) = &self.source {
            cond.push("source = ?".into());
            params.push(SqlValue::Text(s.clone()));
        }
        if !self.include_deleted {
            cond.push("deleted = 0".into());
        }
        if !self.text.trim().is_empty() {
            cond.push("message_pk IN (SELECT id FROM messages WHERE subject LIKE ? OR sender LIKE ? OR recipients LIKE ? OR body LIKE ?)".into());
            for _ in 0..4 {
                params.push(SqlValue::Text(format!("%{}%", self.text.trim())));
            }
        }
        let mut cond = cond;
        cond.push(crate::data::active("volume_id"));
        let where_ = format!("WHERE {}", cond.join(" AND "));
        self.total = query_values(case, &format!("SELECT COUNT(*) FROM mail_rows {where_}"), &params).ok().and_then(|r| r.rows.first().map(|c| int(&c[0]) as usize)).unwrap_or(0);
        match query_values(case, &format!("SELECT message_pk, date, sender, recipients, subject, attachments, labels, source, deleted, utime, volume_id FROM mail_rows {where_} ORDER BY utime, message_pk LIMIT {LIMIT}"), &params) {
            Ok(r) => {
                self.rows = r
                    .rows
                    .iter()
                    .map(|c| Row { pk: int(&c[0]), date: text(&c[1]), from: text(&c[2]), to: text(&c[3]), subject: text(&c[4]), attachments: int(&c[5]), labels: text(&c[6]), source: text(&c[7]), deleted: int(&c[8]) == 1, utime: match &c[9] { SqlValue::Integer(i) => Some(*i), _ => None }, volume_id: match &c[10] { SqlValue::Integer(i) => Some(*i), _ => None } })
                    .collect();
                self.note.clear();
            }
            Err(e) => {
                self.rows.clear();
                self.note = e.to_string();
            }
        }
        if let Some(i) = self.hook_select.take().filter(|&i| i < self.rows.len()) {
            self.selected = Some(i);
        }
    }

    /// Draw the tab; returns the volumes to read (and whether deleted files are included) when the button is pressed.
    pub fn show(&mut self, ui: &mut egui::Ui, case: &Path, volumes: &[VolumeChoice], busy: bool) -> Option<(Vec<(i64, usize)>, bool)> {
        if !self.loaded {
            self.load(case);
        }
        let mut request = None;
        let mut reload = false;

        // The selected message is read from the case when it is first shown.
        if let Some(pk) = self.selected.and_then(|i| self.rows.get(i)).map(|r| r.pk) {
            if self.shown.as_ref().map(|s| s.0) != Some(pk) {
                let m = hfs_case::Case::open(case).and_then(|c| hfs_case::mail::message_of(&c, pk)).map_err(|e| e.to_string());
                self.shown = Some((pk, m, 0));
                self.save_note.clear();
            }
        }

        egui::Panel::left("mail_sources").resizable(true).default_size(240.0).show(ui, |ui| {
            ui.label(RichText::new("Mail files").strong());
            if ui.selectable_label(self.source.is_none(), format!("All ({})", crate::fmt::thousands(self.sources.iter().map(|s| s.messages as u64).sum()))).clicked() && self.source.is_some() {
                self.source = None;
                reload = true;
            }
            egui::ScrollArea::vertical().show(ui, |ui| {
                for s in &self.sources {
                    let name = s.path.rsplit('/').next().unwrap_or(&s.path);
                    let mut label = RichText::new(format!("{name} ({})", s.messages));
                    if s.deleted {
                        label = label.color(DELETED);
                    }
                    let sel = self.source.as_deref() == Some(&s.path);
                    let r = ui.selectable_label(sel, label).on_hover_text(format!("{} {}{}{}", s.label, s.path, if s.deleted { "\nDeleted file" } else { "" }, if s.notes.is_empty() { String::new() } else { format!("\n{}", s.notes) }));
                    if r.clicked() && !sel {
                        self.source = Some(s.path.clone());
                        reload = true;
                    }
                }
            });
        });

        egui::Panel::bottom("mail_view").resizable(true).default_size(300.0).show(ui, |ui| {
            let Some((pk, m, _)) = self.shown.as_ref() else {
                ui.label("Select a message.");
                return;
            };
            let m = match m {
                Ok(m) => m,
                Err(e) => {
                    ui.colored_label(WARN, e);
                    return;
                }
            };
            let pk = *pk;
            ui.label(RichText::new(if m.subject.is_empty() { "(no subject)" } else { &m.subject }).strong().size(15.0));
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("From").weak());
                ui.add(egui::Label::new(addrs(&m.from)).selectable(true));
                ui.label(RichText::new("To").weak());
                ui.add(egui::Label::new(addrs(&m.to)).selectable(true));
                if !m.cc.is_empty() {
                    ui.label(RichText::new("Cc").weak());
                    ui.add(egui::Label::new(addrs(&m.cc)).selectable(true));
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Date").weak());
                ui.add(egui::Label::new(&m.date_text).selectable(true));
                if !m.labels.is_empty() {
                    ui.label(RichText::new("Folder / labels").weak());
                    ui.label(m.labels.join(", "));
                }
            });
            if !m.attachments.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("{} attachment(s):", m.attachments.len())).weak());
                    for a in &m.attachments {
                        let name = if a.name.is_empty() { "(unnamed)" } else { &a.name };
                        if ui.small_button(format!("{name} ({})", crate::fmt::human(a.size as u64))).on_hover_text(format!("{}\nSHA-256 {}\nClick to save a copy", a.content_type, a.sha256)).clicked() {
                            if let Some(dest) = rfd::FileDialog::new().set_file_name(hfs_case::export::safe_component(name)).save_file() {
                                self.save_note = match std::fs::write(&dest, &a.data) {
                                    Ok(()) => format!("Saved {} ({} bytes, SHA-256 {})", dest.display(), a.size, a.sha256),
                                    Err(e) => format!("Could not save {}: {e}", dest.display()),
                                };
                            }
                        }
                    }
                    if m.attachments.len() > 1 && ui.small_button("Save all...").clicked() {
                        if let Some(dir) = rfd::FileDialog::new().set_title("Folder for the attachments").pick_folder() {
                            let (mut saved, mut skipped) = (0, 0);
                            for (k, a) in m.attachments.iter().enumerate() {
                                let base = hfs_case::export::safe_component(if a.name.is_empty() { "attachment" } else { &a.name });
                                let p = dir.join(format!("{pk}-{k}-{base}"));
                                if p.exists() || std::fs::write(&p, &a.data).is_err() {
                                    skipped += 1;
                                } else {
                                    saved += 1;
                                }
                            }
                            self.save_note = format!("Saved {saved} attachment(s) to {}{}", dir.display(), if skipped > 0 { format!("; {skipped} not saved (already there or not writable)") } else { String::new() });
                        }
                    }
                });
            }
            if !self.save_note.is_empty() {
                ui.label(RichText::new(&self.save_note).weak());
            }
            for n in &m.notes {
                ui.colored_label(WARN, n);
            }
            ui.horizontal(|ui| {
                for (v, name) in [(View::Text, "Text"), (View::Html, "HTML (as text)"), (View::Headers, "Headers"), (View::Path, "Received path"), (View::Raw, "Raw")] {
                    ui.selectable_value(&mut self.view, v, name);
                }
                if ui.small_button("Copy text").clicked() {
                    ui.ctx().copy_text(m.body_text());
                }
                if let Some(flag) = crate::flagui::bookmark_menu_button(ui, "Bookmark this email") {
                    // Snapshot of everything the pane shows (header block, attachments, the open view), kept in the case.
                    let raw = if self.view == View::Raw { hfs_case::Case::open(case).and_then(|c| hfs_case::mail::raw_of(&c, pk)).unwrap_or_default() } else { Vec::new() };
                    let row = self.rows.iter().find(|r| r.pk == pk);
                    let file = row.map(|r| r.source.clone()).unwrap_or_default();
                    self.pending_bookmark = Some((
                        hfs_case::timemarks::TimelineMark {
                            kind: "email".into(),
                            volume_id: row.and_then(|r| r.volume_id),
                            ref_id: pk,
                            time: row.and_then(|r| r.utime),
                            category: "Email".into(),
                            source: format!("{file} (message {pk})"),
                            name: if m.subject.is_empty() { "(no subject)".to_string() } else { m.subject.clone() },
                            detail: displayed_text(m, self.view, &raw),
                        },
                        flag,
                    ));
                }
            });
            ui.separator();
            egui::ScrollArea::vertical().id_salt("mail_body").show(ui, |ui| match self.view {
                View::Text => {
                    let t = m.body_text();
                    ui.add(egui::Label::new(RichText::new(if t.trim().is_empty() { "(no text)".to_string() } else { t }).monospace()).selectable(true));
                }
                View::Html => {
                    if m.html.is_empty() {
                        ui.label("(no HTML part)");
                    } else {
                        ui.label(RichText::new("The HTML is shown as text; it is never rendered, so no images or scripts are loaded.").weak());
                        ui.add(egui::Label::new(RichText::new(hfs_analyze::text::html_text(&m.html)).monospace()).selectable(true));
                    }
                }
                View::Headers => {
                    for (n, v) in &m.headers {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(n).strong());
                            ui.add(egui::Label::new(v).selectable(true));
                        });
                    }
                }
                View::Path => {
                    if m.received.is_empty() {
                        ui.label("(no Received headers)");
                    }
                    // The first Received header is the newest hop; the path runs from the bottom up.
                    for (i, h) in m.received.iter().enumerate().rev() {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(format!("{}.", m.received.len() - i)).strong());
                            ui.label(h.time.map(hfs_analyze::regviews::unix_text).unwrap_or_else(|| "no time".into()));
                            if !h.ips.is_empty() {
                                ui.label(RichText::new(format!("IP {}", h.ips.join(", "))).color(Color32::from_rgb(0, 120, 215)));
                            }
                        });
                        ui.add(egui::Label::new(RichText::new(&h.raw).weak().small()).selectable(true));
                        ui.add_space(4.0);
                    }
                }
                View::Raw => {
                    let raw = hfs_case::Case::open(case).and_then(|c| hfs_case::mail::raw_of(&c, pk)).unwrap_or_default();
                    let shown = &raw[..raw.len().min(RAW_SHOWN)];
                    ui.add(egui::Label::new(RichText::new(String::from_utf8_lossy(shown)).monospace().small()).selectable(true));
                    if raw.len() > RAW_SHOWN {
                        ui.label(RichText::new(format!("(first {} of {})", crate::fmt::human(RAW_SHOWN as u64), crate::fmt::human(raw.len() as u64))).weak());
                    }
                }
            });
        });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                if ui.add_enabled(!busy && !volumes.is_empty(), egui::Button::new("Read email")).on_hover_text("Read the .eml files, mbox files and Thunderbird folders of the loaded volumes into the case").clicked() {
                    request = Some((volumes.iter().map(|v| (v.0, v.1)).collect(), self.include_deleted));
                }
                if ui.checkbox(&mut self.include_deleted, "Deleted files").on_hover_text("Include mail files that were deleted but can still be read (parts may be overwritten)").changed() {
                    reload = true;
                }
                ui.label("Search:");
                let a = ui.add(egui::TextEdit::singleline(&mut self.text).desired_width(260.0).hint_text("subject, sender, recipient or text in the message"));
                if a.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    reload = true;
                }
                if ui.button("Search").clicked() {
                    reload = true;
                }
                if !self.text.is_empty() && ui.small_button("Clear").clicked() {
                    self.text.clear();
                    reload = true;
                }
            });
            if !self.note.is_empty() {
                ui.colored_label(WARN, &self.note);
            }
            if self.rows.is_empty() && self.note.is_empty() {
                ui.label(if self.total == 0 && self.text.is_empty() && self.source.is_none() { "No email in the case. Press Read email to read the mail files of the loaded volumes." } else { "No message matches." });
            }
            if self.total > self.rows.len() {
                ui.colored_label(WARN, format!("Showing the first {} of {} messages; narrow the search to see the rest.", self.rows.len(), self.total));
            }
            ui.separator();
            let rows = &self.rows;
            {
                let cell = |r: usize, c: usize| -> String {
                    let x = &rows[r];
                    match c {
                        0 => x.date.clone(),
                        1 => x.from.clone(),
                        2 => x.to.clone(),
                        3 => x.subject.clone(),
                        4 => if x.attachments > 0 { x.attachments.to_string() } else { String::new() },
                        5 => x.labels.clone(),
                        _ => x.source.rsplit('/').next().unwrap_or("").to_string(),
                    }
                };
                let key = |r: usize, c: usize| -> Key {
                    match c {
                        0 => Key::num(rows[r].utime.map(|t| t as f64)),
                        4 => Key::num(Some(rows[r].attachments as f64)),
                        _ => Key::text(&cell(r, c)),
                    }
                };
                self.table.update(rows.len(), &cell, &key, None);
                self.table.status(ui, rows.len(), "email", &HEADERS, &cell);
            }
            let TableState { view, visible, .. } = &mut self.table;
            let mut filter_req: Option<(usize, String)> = None;
            let mut clicked = None;
            let selected = self.selected;
            let specs = [
                Column::initial(150.0).at_least(60.0),
                Column::initial(200.0).at_least(60.0).clip(true),
                Column::initial(180.0).at_least(60.0).clip(true),
                Column::initial(380.0).at_least(80.0).clip(true),
                Column::initial(40.0).at_least(30.0),
                Column::initial(140.0).at_least(40.0).clip(true),
                Column::remainder().at_least(80.0).clip(true),
            ];
            let shown_cols = view.shown();
            let table = TableBuilder::new(ui).striped(true).resizable(true).sense(egui::Sense::click());
            view.add_columns(table, &specs)
                .header(22.0, |mut h| view.header_cells(&mut h, &HEADERS))
                .body(|body| {
                    body.rows(20.0, visible.len(), |mut row| {
                        let pos = visible[row.index()];
                        let x = &rows[pos];
                        row.set_selected(selected == Some(pos));
                        let tint = |t: RichText| if x.deleted { t.color(DELETED) } else { t };
                        let mut cells = crate::columns::Cells::new();
                        cells.col(|ui| {
                            ui.label(tint(RichText::new(&x.date)));
                        });
                        cells.col(|ui| {
                            ui.label(tint(RichText::new(&x.from)));
                        });
                        cells.col(|ui| {
                            ui.label(tint(RichText::new(&x.to)));
                        });
                        cells.col(|ui| {
                            ui.label(tint(RichText::new(if x.subject.is_empty() { "(no subject)" } else { &x.subject })));
                        });
                        cells.col(|ui| {
                            if x.attachments > 0 {
                                ui.label(x.attachments.to_string());
                            }
                        });
                        cells.col(|ui| {
                            ui.label(&x.labels);
                        });
                        cells.col(|ui| {
                            ui.label(x.source.rsplit('/').next().unwrap_or(""));
                        });
                        cells.flush(&mut row, &shown_cols);
                        if row.response().clicked() {
                            clicked = Some(pos);
                        }
                        row.response().context_menu(|ui| {
                            let cells = [x.date.clone(), x.from.clone(), x.to.clone(), x.subject.clone(), if x.attachments > 0 { x.attachments.to_string() } else { String::new() }, x.labels.clone(), x.source.rsplit('/').next().unwrap_or("").to_string()];
                            if let Some(c) = crate::columns::filter_menu(ui, &HEADERS, &|c| cells[c].clone()) {
                                filter_req = Some(c);
                            }
                        });
                    });
                });
            if let Some((c, t)) = filter_req {
                self.table.view.set_filter(c, t);
            }
            if let Some(p) = clicked {
                self.selected = Some(p);
            }
        });
        if reload {
            self.loaded = false;
        }
        request
    }
}
