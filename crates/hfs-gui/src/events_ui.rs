//! The Events tab: Windows event logs read from the volumes ("Read event logs"), shown with the filter presets
//! (logons, Remote Desktop, services, scheduled tasks, ...), an event id box and a text search; the selected event's
//! fields and XML are shown below the table.

use std::path::Path;

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use hfs_case::events::{preset, PRESETS};
use hfs_case::{query_values, SqlValue};

use crate::bookmark_bar::BookmarkBar;
use crate::columns::{Key, TableState};
use crate::selection::MultiSel;
use crate::timeline_ui::{star, GOLD};
use crate::tl_data::{self, mark_key};

const WARN: Color32 = Color32::from_rgb(220, 160, 60);
const BAD: Color32 = Color32::from_rgb(210, 90, 90);

/// A volume that can be read: (evidence id, partition index, label).
pub type VolumeChoice = (i64, usize, String);

/// Most events loaded into the table at once.
const LIMIT: usize = 100_000;

struct Row {
    time: String,
    id: i64,
    level: i64,
    provider: String,
    log: String,
    summary: String,
    user: String,
    data: String,
    pk: i64,
    volume_id: i64,
    /// Unix seconds, UTC.
    utime: Option<i64>,
}

pub struct EventsUi {
    rows: Vec<Row>,
    loaded: bool,
    note: String,
    /// Log files read: (evidence, partition, log, events, problems, notes).
    logs: Vec<(String, i64, String, i64, i64, String)>,
    preset: String,
    ids: String,
    text: String,
    total: usize,
    table: TableState,
    /// The selected rows; `multi.last` is the one the details pane shows.
    multi: MultiSel,
    bar: BookmarkBar,
    marks: tl_data::Marks,
    /// Bookmarks were added: the app reads the Bookmarks tab again.
    pub changed: bool,
    /// Set by the right-click "Show in Timeline": time, kind, group, source, name.
    pub timeline_request: Option<(i64, String, String, String, String)>,
    xml: Option<(i64, String)>,
    hook_select: Option<usize>,
    /// "Go to evidence" from a finding: select this event (events.id) and scroll to it.
    focus_pk: Option<i64>,
    scroll_pos: Option<usize>,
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

fn level_name(l: i64) -> &'static str {
    match l {
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        4 => "Information",
        5 => "Verbose",
        _ => "",
    }
}

const HEADERS: [&str; 7] = ["Time", "ID", "Level", "Provider", "Log", "Summary", "User"];

impl EventsUi {
    pub fn new() -> Self {
        Self { rows: Vec::new(), loaded: false, note: String::new(), logs: Vec::new(), preset: String::new(), ids: String::new(), text: String::new(), total: 0, table: TableState::new(7, Some((0, true))).named("events"), multi: MultiSel::default(), bar: BookmarkBar::new("Events"), marks: tl_data::Marks::default(), changed: false, timeline_request: None, xml: None, hook_select: None, focus_pk: None, scroll_pos: None }
    }

    /// Screenshot hook: set the filter (preset name, ids, text) and the selected row.
    pub fn set_filter(&mut self, preset: &str, ids: &str, text: &str, select: Option<usize>) {
        self.preset = preset.to_string();
        self.ids = ids.to_string();
        self.text = text.to_string();
        self.loaded = false;
        self.hook_select = select;
    }

    /// Show the event with this row id (events.id), selected, with the filters cleared.
    pub fn focus(&mut self, pk: i64) {
        self.preset.clear();
        self.ids.clear();
        self.text.clear();
        self.table.view.clear_filters();
        self.focus_pk = Some(pk);
        self.loaded = false;
    }

    /// The case changed (a job finished): read the events again.
    pub fn invalidate(&mut self) {
        self.loaded = false;
    }

    /// Read what is bookmarked again (the stars).
    pub fn refresh_marks(&mut self, case: &Path) {
        self.marks = tl_data::marks(case).unwrap_or_default();
    }

    fn load(&mut self, case: &Path) {
        self.loaded = true;
        self.multi.clear();
        self.refresh_marks(case);
        self.xml = None;
        self.table.invalidate();
        let mut cond: Vec<String> = Vec::new();
        let mut params: Vec<SqlValue> = Vec::new();
        if let Some(p) = preset(&self.preset) {
            cond.push(p.condition());
        }
        let ids: Vec<String> = self.ids.split([',', ' ']).filter_map(|x| x.trim().parse::<u32>().ok()).map(|n| n.to_string()).collect();
        if !ids.is_empty() {
            cond.push(format!("event_id IN ({})", ids.join(",")));
        }
        if !self.text.trim().is_empty() {
            cond.push("(summary LIKE ? OR data LIKE ? OR provider LIKE ? OR log LIKE ?)".into());
            for _ in 0..4 {
                params.push(SqlValue::Text(format!("%{}%", self.text.trim())));
            }
        }
        let mut cond = cond;
        cond.push(crate::data::active("volume_id"));
        let where_ = format!("WHERE {}", cond.join(" AND "));
        self.total = query_values(case, &format!("SELECT COUNT(*) FROM event_rows {where_}"), &params).ok().and_then(|r| r.rows.first().map(|c| int(&c[0]) as usize)).unwrap_or(0);
        match query_values(case, &format!("SELECT time, event_id, level, provider, log, summary, user_sid, data, event_pk, volume_id, (SELECT time FROM events x WHERE x.id = event_pk) FROM event_rows {where_} ORDER BY time DESC, record_id DESC LIMIT {LIMIT}"), &params) {
            Ok(r) => {
                self.rows = r
                    .rows
                    .iter()
                    .map(|c| Row { time: text(&c[0]), id: int(&c[1]), level: int(&c[2]), provider: text(&c[3]), log: text(&c[4]), summary: text(&c[5]), user: text(&c[6]), data: text(&c[7]), pk: int(&c[8]), volume_id: int(&c[9]), utime: match &c[10] { SqlValue::Integer(i) => Some(*i), _ => None } })
                    .collect();
                self.note.clear();
            }
            Err(e) => {
                self.rows.clear();
                self.note = e.to_string();
            }
        }
        if let Some(i) = self.hook_select.take().filter(|&i| i < self.rows.len()) {
            self.multi.set(i);
        }
        if let Some(pk) = self.focus_pk.take() {
            match self.rows.iter().position(|r| r.pk == pk) {
                Some(i) => {
                    self.multi.set(i);
                    self.scroll_pos = Some(i);
                }
                None => self.note = "that event is not in the events list (its volume may be hidden)".to_string(),
            }
        }
        self.logs = query_values(case, "SELECT e.label, v.idx, l.name, l.events, l.problems, COALESCE(l.notes, '') FROM event_logs l JOIN volumes v ON v.id = l.volume_id JOIN evidence e ON e.id = v.evidence_id WHERE l.problems > 0 OR l.notes IS NOT NULL ORDER BY e.id, v.idx, l.name", &[])
            .map(|r| r.rows.iter().map(|c| (text(&c[0]), int(&c[1]), text(&c[2]), int(&c[3]), int(&c[4]), text(&c[5]))).collect())
            .unwrap_or_default();
    }

    /// Draw the tab; returns the volumes to read when the button is pressed.
    pub fn show(&mut self, ui: &mut egui::Ui, case: &Path, volumes: &[VolumeChoice], busy: bool) -> Option<Vec<(i64, usize)>> {
        if !self.loaded {
            self.load(case);
        }
        let mut request = None;
        let mut reload = false;
        // The selected event's XML is read when it is first shown.
        if let Some(pk) = self.multi.last.and_then(|i| self.rows.get(i)).map(|r| r.pk) {
            if self.xml.as_ref().map(|x| x.0) != Some(pk) {
                let xml = hfs_case::Case::open(case).and_then(|c| hfs_case::events::xml_of(&c, pk)).unwrap_or_else(|e| format!("(no XML: {e})"));
                self.xml = Some((pk, xml));
            }
        }
        egui::Panel::bottom("ev_detail").resizable(true).default_size(150.0).show(ui, |ui| match self.multi.last.and_then(|i| self.rows.get(i)) {
            Some(r) => {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{} event {}", r.provider, r.id)).strong());
                    if ui.small_button("Copy XML").clicked() {
                        if let Some((_, x)) = &self.xml {
                            ui.ctx().copy_text(x.clone());
                        }
                    }
                    if ui.small_button("Copy summary").clicked() {
                        ui.ctx().copy_text(format!("{}\t{}\t{}\t{}", r.time, r.id, r.provider, r.summary));
                    }
                });
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.add(egui::Label::new(RichText::new(&r.summary)).selectable(true));
                    for part in r.data.split("; ") {
                        if let Some((k, v)) = part.split_once('=') {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(k).weak());
                                ui.add(egui::Label::new(v).selectable(true));
                            });
                        }
                    }
                    if let Some((_, x)) = &self.xml {
                        ui.collapsing("XML", |ui| {
                            ui.add(egui::Label::new(RichText::new(x).monospace()).selectable(true));
                        });
                    }
                });
            }
            None => {
                ui.label("Select an event.");
            }
        });
        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                if ui.add_enabled(!busy && !volumes.is_empty(), egui::Button::new("Read event logs")).on_hover_text("Read every .evtx file of the loaded volumes (Windows\\System32\\winevt\\Logs) into the case").clicked() {
                    request = Some(volumes.iter().map(|v| (v.0, v.1)).collect());
                }
                egui::ComboBox::from_id_salt("ev_preset").selected_text(if self.preset.is_empty() { "All events".to_string() } else { self.preset.clone() }).show_ui(ui, |ui| {
                    if ui.selectable_label(self.preset.is_empty(), "All events").clicked() {
                        self.preset.clear();
                        reload = true;
                    }
                    for p in PRESETS {
                        if ui.selectable_label(self.preset == p.name, p.name).on_hover_text(p.about).clicked() {
                            self.preset = p.name.to_string();
                            reload = true;
                        }
                    }
                });
                ui.label("ID:");
                let a = ui.add(egui::TextEdit::singleline(&mut self.ids).desired_width(90.0).hint_text("4624, 4625"));
                ui.label("Text:");
                let b = ui.add(egui::TextEdit::singleline(&mut self.text).desired_width(200.0).hint_text("user, host, command..."));
                if (a.lost_focus() || b.lost_focus()) && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    reload = true;
                }
                if ui.button("Apply").clicked() {
                    reload = true;
                }
                if let Some(p) = preset(&self.preset) {
                    ui.label(RichText::new(p.about).weak());
                }
            });
            if !self.note.is_empty() {
                ui.colored_label(WARN, &self.note);
            }
            if self.rows.is_empty() && self.note.is_empty() {
                ui.label(if self.total == 0 { "No events match. Press Read event logs to read the event logs of the loaded volumes." } else { "" });
            }
            if self.total > self.rows.len() {
                ui.colored_label(WARN, format!("Showing the newest {} of {} matching events; narrow the filter to see the rest.", self.rows.len(), self.total));
            }
            if !self.logs.is_empty() {
                ui.collapsing(RichText::new(format!("{} log file(s) with notes or problems", self.logs.len())).color(WARN), |ui| {
                    for (ev, part, name, events, problems, notes) in &self.logs {
                        ui.label(RichText::new(format!("{ev} partition {part}: {name} ({events} events, {problems} problems)")).strong());
                        if !notes.is_empty() {
                            ui.label(RichText::new(notes).weak());
                        }
                    }
                });
            }
            ui.separator();
            let ids: Vec<i64> = self.multi.rows.iter().filter_map(|&p| self.rows.get(p).map(|r| r.pk)).collect();
            if let Some(req) = self.bar.show(ui, case, ids.len(), "click rows to select (Ctrl or Shift for several)") {
                let r = hfs_case::Case::open(case).and_then(|mut c| c.bookmark_events_flagged(&ids, &req.folder, &req.comment, &req.flag)).map_err(|e| e.to_string());
                if r.is_ok() {
                    self.changed = true;
                    self.refresh_marks(case);
                }
                self.bar.finished(&req.folder, ids.len(), r);
            }
            ui.add_space(2.0);
            let rows = &self.rows;
            {
                let cell = |r: usize, c: usize| -> String {
                    let x = &rows[r];
                    match c {
                        0 => x.time.clone(),
                        1 => x.id.to_string(),
                        2 => level_name(x.level).to_string(),
                        3 => x.provider.clone(),
                        4 => x.log.clone(),
                        5 => x.summary.clone(),
                        _ => x.user.clone(),
                    }
                };
                let key = |r: usize, c: usize| -> Key {
                    match c {
                        1 => Key::num(Some(rows[r].id as f64)),
                        _ => Key::text(&cell(r, c)),
                    }
                };
                self.table.update(rows.len(), &cell, &key, None);
                self.table.status(ui, rows.len(), "events", &HEADERS, &cell);
            }
            let TableState { view, visible, .. } = &mut self.table;
            let mut filter_req: Option<(usize, String)> = None;
            let mut bookmark_req: Option<(usize, String)> = None;
            let mut timeline_req: Option<(i64, String, String, String, String)> = None;
            let mut clicked = None;
            let (multi, marks) = (&self.multi, &self.marks);
            let specs = [
                Column::initial(150.0).at_least(60.0),
                Column::initial(55.0).at_least(30.0),
                Column::initial(80.0).at_least(40.0),
                Column::initial(200.0).at_least(60.0).clip(true),
                Column::initial(160.0).at_least(60.0).clip(true),
                Column::initial(520.0).at_least(80.0).clip(true),
                Column::remainder().at_least(80.0).clip(true),
            ];
            let shown_cols = view.shown();
            let mut table = TableBuilder::new(ui).striped(true).resizable(true).sense(egui::Sense::click());
            if let Some(i) = self.scroll_pos.take().and_then(|p| visible.iter().position(|&v| v == p)) {
                table = table.scroll_to_row(i, Some(egui::Align::Center));
            }
            view.add_columns(table, &specs)
                .header(22.0, |mut h| view.header_cells(&mut h, &HEADERS))
                .body(|body| {
                    body.rows(20.0, visible.len(), |mut row| {
                        let pos = visible[row.index()];
                        let x = &rows[pos];
                        row.set_selected(multi.contains(pos));
                        let mut cells = crate::columns::Cells::new();
                        cells.col(|ui| {
                            let starred = marks.items.contains(&mark_key("event", x.volume_id, x.utime.unwrap_or(0), &format!("{} {}", x.provider, x.id), &x.summary));
                            if starred {
                                ui.horizontal(|ui| {
                                    star(ui, 12.0, GOLD).on_hover_text("Bookmarked");
                                    ui.label(&x.time);
                                });
                            } else {
                                ui.label(&x.time);
                            }
                        });
                        cells.col(|ui| {
                            ui.label(x.id.to_string());
                        });
                        cells.col(|ui| {
                            let t = RichText::new(level_name(x.level));
                            ui.label(if x.level <= 2 && x.level > 0 { t.color(BAD) } else if x.level == 3 { t.color(WARN) } else { t });
                        });
                        cells.col(|ui| {
                            ui.label(&x.provider);
                        });
                        cells.col(|ui| {
                            ui.label(&x.log);
                        });
                        cells.col(|ui| {
                            ui.label(&x.summary);
                        });
                        cells.col(|ui| {
                            ui.label(RichText::new(&x.user).weak());
                        });
                        cells.flush(&mut row, &shown_cols);
                        if row.response().clicked() {
                            clicked = Some(pos);
                        }
                        row.response().context_menu(|ui| {
                            let cells = [x.time.clone(), x.id.to_string(), level_name(x.level).to_string(), x.provider.clone(), x.log.clone(), x.summary.clone(), x.user.clone()];
                            if let Some(flag) = crate::flagui::bookmark_menu(ui) {
                                bookmark_req = Some((pos, flag));
                            }
                            match x.utime {
                                Some(t) => {
                                    if ui.button("Show in Timeline (1 hour either side)").on_hover_text("Open the Timeline on this moment, an hour before to an hour after").clicked() {
                                        timeline_req = Some((t, "event".to_string(), "Event log".to_string(), format!("{} {}", x.provider, x.id), x.summary.clone()));
                                        ui.close();
                                    }
                                }
                                None => {
                                    ui.add_enabled(false, egui::Button::new("Show in Timeline (this row has no time)"));
                                }
                            }
                            ui.separator();
                            if let Some(c) = crate::columns::filter_menu(ui, &HEADERS, &|c| cells[c].clone()) {
                                filter_req = Some(c);
                            }
                        });
                    });
                });
            if timeline_req.is_some() {
                self.timeline_request = timeline_req;
            }
            if let Some((pos, flag)) = bookmark_req {
                // A row inside the selection bookmarks the whole selection; any other row just itself.
                let ids: Vec<i64> = if self.multi.contains(pos) {
                    self.multi.rows.iter().filter_map(|&p| self.rows.get(p).map(|r| r.pk)).collect()
                } else {
                    self.rows.get(pos).map(|r| vec![r.pk]).unwrap_or_default()
                };
                let folder = self.bar.folder_or_default();
                let r = hfs_case::Case::open(case).and_then(|mut c| c.bookmark_events_flagged(&ids, &folder, "", &flag)).map_err(|e| e.to_string());
                if r.is_ok() {
                    self.changed = true;
                    self.refresh_marks(case);
                }
                self.bar.finished(&folder, ids.len(), r);
            }
            if let Some((c, t)) = filter_req {
                self.table.view.set_filter(c, t);
            }
            if let Some(pos) = clicked {
                let m = ui.input(|i| i.modifiers);
                self.multi.click(pos, &self.table.visible, m.shift, m.command);
            }
        });
        if reload {
            self.load(case);
        }
        request
    }
}
