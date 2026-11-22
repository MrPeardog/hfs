//! The Artifacts tab: what Windows registry hives say (system, installed programs, autoruns, USB devices, networks,
//! program execution, local accounts), read from the volumes by the "Read artifacts" job and shown in one table.

use std::path::Path;

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use hfs_case::{query_values, SqlValue};

use crate::bookmark_bar::BookmarkBar;
use crate::columns::{Key, TableState};
use crate::selection::MultiSel;
use crate::timeline_ui::{star, GOLD};
use crate::tl_data::{self, mark_key};

const WARN: Color32 = Color32::from_rgb(220, 160, 60);

/// A volume that can be read: (evidence id, partition index, label).
pub type VolumeChoice = (i64, usize, String);

struct Row {
    category: String,
    name: String,
    detail: String,
    time: String,
    time_note: String,
    user: String,
    evidence: String,
    part: i64,
    source: String,
    /// Id of the row in the case's `artifacts` table (its picture, if any, is in `artifact_images`).
    pk: i64,
    volume_id: i64,
    /// Unix seconds, UTC (empty for a row that has no time).
    utime: Option<i64>,
    /// The browser and profile of an internet-history row ("Chrome / Default"), empty for other rows.
    browser: String,
    /// Visit, Download or Search for an internet-history row.
    kind: &'static str,
}

/// The picture of the selected row: (row id, texture or the reason there is none).
type RowPicture = (i64, Result<egui::TextureHandle, String>);

pub struct ArtifactsUi {
    rows: Vec<Row>,
    loaded: bool,
    note: String,
    /// Run records: (evidence, partition, when, hives, rows, notes).
    runs: Vec<(String, i64, String, i64, i64, String)>,
    category: String,
    table: TableState,
    /// The selected rows (positions among the shown ones); `multi.last` is the one the details pane shows.
    multi: MultiSel,
    bar: BookmarkBar,
    marks: tl_data::Marks,
    /// Bookmarks were added: the app reads the Bookmarks tab again.
    pub changed: bool,
    /// Set by the right-click "Show in Timeline": time, kind, group, source, name.
    pub timeline_request: Option<(i64, String, String, String, String)>,
    picture: Option<RowPicture>,
    /// Set by double-click or the right-click "Go to file in File System": volume id and path inside the volume.
    pub goto_request: Option<(i64, String)>,
    /// HFS_GUI_ARTROW: select this row (of the shown ones) once the rows are loaded.
    pending_select: Option<usize>,
    /// "Go to evidence" from a finding: select this artifact (artifacts.id) and scroll to it.
    focus_pk: Option<i64>,
    scroll_pos: Option<usize>,
    /// The Internet History tab: only the web categories, with user / browser / type filters and web column names.
    web: bool,
    user_filter: String,
    browser_filter: String,
    kind_filter: String,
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

/// A Windows-style or volume path as a path inside the volume (no drive, `/` separators). `None` when the text does not
/// look like a path. Quotes, a `#record` suffix and trailing arguments after a quoted path are dropped.
fn volume_path(t: &str) -> Option<String> {
    let t = t.trim();
    let t = if let Some(r) = t.strip_prefix('"') { r.split('"').next().unwrap_or("") } else { t };
    let t = t.split('#').next().unwrap_or("").trim();
    if t.contains("://") {
        return None;
    }
    let b = t.as_bytes();
    let rest = if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') { &t[3..] } else if t.contains('\\') || t.contains('/') { t } else { return None };
    let p = rest.replace('\\', "/");
    let p = p.trim_matches('/');
    if p.is_empty() || p.contains(['<', '>', '*', '?', '%']) { None } else { Some(p.to_string()) }
}

/// Where a row points: its Name when that is a path, otherwise the file it came from (Source).
fn row_target(x: &Row) -> Option<String> {
    volume_path(&x.name).or_else(|| volume_path(&x.source))
}

/// "Chrome / Default" from an internet-history row's detail ("Browser: Chrome; Profile: Default; ...").
fn browser_of(detail: &str) -> String {
    let Some(rest) = detail.strip_prefix("Browser: ") else { return String::new() };
    let mut parts = rest.split("; ");
    let browser = parts.next().unwrap_or("").to_string();
    match parts.next().and_then(|p| p.strip_prefix("Profile: ")) {
        Some(p) if !p.is_empty() => format!("{browser} / {p}"),
        _ => browser,
    }
}

impl Row {
    fn col0(&self, web: bool) -> &str {
        if web { self.kind } else { &self.category }
    }
    fn col3(&self, web: bool) -> &str {
        if web { &self.browser } else { &self.time_note }
    }
    /// The detail without the "Browser: X; Profile: Y; " start that the Browser column already shows (history rows).
    fn col5(&self, web: bool) -> &str {
        if !web || !self.detail.starts_with("Browser: ") {
            return &self.detail;
        }
        let mut rest = self.detail.as_str();
        for key in ["Browser: ", "Profile: "] {
            if rest.starts_with(key) {
                rest = rest.split_once("; ").map_or("", |(_, r)| r);
            }
        }
        rest
    }
}

const WEB_HEADERS: [&str; 8] = ["Type", "URL or item", "Time", "Browser / profile", "User", "Detail", "Evidence", "Source"];

const HEADERS: [&str; 8] = ["Category", "Name", "Time", "Time is", "User", "Detail", "Evidence", "Source"];

impl ArtifactsUi {
    pub fn new() -> Self {
        Self { rows: Vec::new(), loaded: false, note: String::new(), runs: Vec::new(), category: String::new(), table: TableState::new(8, Some((2, false))).named("artifacts"), multi: MultiSel::default(), bar: BookmarkBar::new("Artifacts"), marks: tl_data::Marks::default(), changed: false, timeline_request: None, picture: None, goto_request: None, pending_select: None, focus_pk: None, scroll_pos: None, web: false, user_filter: String::new(), browser_filter: String::new(), kind_filter: String::new() }
    }

    /// The Internet History tab: the same rows and tools as Artifacts, limited to the web categories.
    pub fn new_web() -> Self {
        let mut s = Self::new();
        s.web = true;
        s.table = TableState::new(8, Some((2, false))).named("history");
        s.bar = BookmarkBar::new("Internet history");
        s
    }

    /// Select the n-th shown row (used by the HFS_GUI_ARTROW screenshot hook).
    pub fn select_row(&mut self, n: usize) {
        self.pending_select = Some(n);
    }

    /// Fetch and decode the picture stored with a row, unless it is already the one held.
    fn ensure_picture(&mut self, ctx: &egui::Context, case: &Path, pk: i64) {
        if self.picture.as_ref().is_some_and(|p| p.0 == pk) {
            return;
        }
        let result = query_values(case, "SELECT data FROM artifact_images WHERE artifact_id = ?", &[SqlValue::Integer(pk)])
            .map_err(|e| e.to_string())
            .and_then(|r| match r.rows.first().and_then(|c| c.first()) {
                Some(SqlValue::Blob(b)) => image::load_from_memory(b).map_err(|e| format!("the picture could not be decoded: {e}")),
                _ => Err("no picture is stored for this row".to_string()),
            })
            .map(|img| {
                let rgba = img.to_rgba8();
                let size = [rgba.width() as usize, rgba.height() as usize];
                let color = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                // Tiny pictures are enlarged without smoothing so they stay readable.
                let opts = if size[0].max(size[1]) < 96 { egui::TextureOptions::NEAREST } else { egui::TextureOptions::LINEAR };
                ctx.load_texture(format!("artpic{pk}"), color, opts)
            });
        self.picture = Some((pk, result));
    }

    /// Show the artifact with this row id (artifacts.id), selected, in its own category.
    pub fn focus(&mut self, pk: i64) {
        self.focus_pk = Some(pk);
    }

    /// Show one category only (used by the HFS_GUI_ARTCAT screenshot hook).
    pub fn set_category(&mut self, category: String) {
        self.category = category;
    }

    /// The case changed (a job finished): read the rows again.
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
        self.table.invalidate();
        match query_values(case, &format!("SELECT category, name, detail, time, time_note, user, evidence, partition, source, artifact_pk, volume_id, (SELECT time FROM artifacts a WHERE a.id = artifact_pk) FROM artifact_rows WHERE {}{} ORDER BY {}", crate::data::active("volume_id"), if self.web { " AND category LIKE 'Web %'" } else { "" }, if self.web { "time DESC" } else { "category, time DESC" }), &[]) {
            Ok(r) => {
                self.rows = r
                    .rows
                    .iter()
                    .map(|c| Row { category: text(&c[0]), name: text(&c[1]), detail: text(&c[2]), time: text(&c[3]), time_note: text(&c[4]), user: text(&c[5]), evidence: text(&c[6]), part: match &c[7] { SqlValue::Integer(i) => *i, _ => 0 }, source: text(&c[8]), pk: match &c[9] { SqlValue::Integer(i) => *i, _ => 0 }, volume_id: match &c[10] { SqlValue::Integer(i) => *i, _ => 0 }, utime: match &c[11] { SqlValue::Integer(i) => Some(*i), _ => None }, browser: String::new(), kind: "" })
                    .collect();
                for r in self.rows.iter_mut().filter(|r| r.category.starts_with("Web ")) {
                    r.kind = match r.category.as_str() { "Web history" => "Visit", "Web download" => "Download", _ => "Search" };
                    r.browser = browser_of(&r.detail);
                }
                self.note.clear();
            }
            Err(e) => {
                self.rows.clear();
                self.note = e.to_string();
            }
        }
        self.runs = query_values(case, "SELECT e.label, v.idx, r.ran_at, r.hives, r.rows, COALESCE(r.notes, '') FROM artifact_runs r JOIN volumes v ON v.id = r.volume_id JOIN evidence e ON e.id = v.evidence_id ORDER BY e.id, v.idx", &[])
            .map(|r| r.rows.iter().map(|c| (text(&c[0]), match &c[1] { SqlValue::Integer(i) => *i, _ => 0 }, text(&c[2]), match &c[3] { SqlValue::Integer(i) => *i, _ => 0 }, match &c[4] { SqlValue::Integer(i) => *i, _ => 0 }, text(&c[5]))).collect())
            .unwrap_or_default();
    }

    /// Draw the tab; returns the volumes to read when the button is pressed.
    pub fn show(&mut self, ui: &mut egui::Ui, case: &Path, volumes: &[VolumeChoice], busy: bool) -> Option<Vec<(i64, usize)>> {
        if !self.loaded {
            self.load(case);
        }
        if let Some(pk) = self.focus_pk {
            // Show the row's own category with no column filters, so the row is among the shown ones.
            if let Some(r) = self.rows.iter().find(|r| r.pk == pk) {
                if !self.web {
                    self.category = r.category.clone();
                }
                self.table.view.clear_filters();
            }
        }
        let mut request = None;
        let web = self.web;
        let headers: [&str; 8] = if web { WEB_HEADERS } else { HEADERS };
        let shown: Vec<usize> = (0..self.rows.len())
            .filter(|&i| {
                let r = &self.rows[i];
                if web {
                    r.category.starts_with("Web ")
                        && (self.user_filter.is_empty() || r.user == self.user_filter)
                        && (self.browser_filter.is_empty() || r.browser.split(" / ").next() == Some(self.browser_filter.as_str()))
                        && (self.kind_filter.is_empty() || r.kind == self.kind_filter)
                } else {
                    self.category.is_empty() || r.category == self.category
                }
            })
            .collect();
        if let Some(pk) = self.focus_pk.take() {
            if let Some(pos) = shown.iter().position(|&i| self.rows[i].pk == pk) {
                self.multi.set(pos);
                self.scroll_pos = Some(pos);
            } else {
                self.note = "that artifact is not in the list (its volume may be hidden)".to_string();
            }
        }
        if let Some(n) = self.pending_select.take() {
            if !self.rows.is_empty() {
                self.multi.set(n.min(shown.len().saturating_sub(1)));
            }
        }
        // A thumbnail row has a picture: fetch it before the panel is drawn.
        let selected = self.multi.last.and_then(|i| shown.get(i).copied());
        let with_picture = selected.map(|i| (self.rows[i].category == "Thumbnail cache", self.rows[i].pk));
        if let Some((true, pk)) = with_picture {
            self.ensure_picture(ui.ctx(), case, pk);
        }
        let has_picture = matches!(with_picture, Some((true, pk)) if self.picture.as_ref().is_some_and(|p| p.0 == pk && p.1.is_ok()));
        let detail_height = if has_picture { 290.0 } else { 110.0 };
        egui::Panel::bottom(if has_picture { "art_detail_pic" } else { "art_detail" }).resizable(true).default_size(detail_height).min_size(if has_picture { 290.0 } else { 60.0 }).show(ui, |ui| {
            match selected.map(|i| &self.rows[i]) {
                Some(x) => {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&x.name).strong());
                        if ui.small_button("Copy").clicked() {
                            ui.ctx().copy_text(format!("{}\t{}\t{}\t{}\t{}\t{}", x.category, x.name, x.time, x.user, x.detail, x.source));
                        }
                    });
                    ui.horizontal_top(|ui| {
                        // The largest cached picture, enlarged to fit a 256 pixel box when it is small.
                        if let Some((pk, Ok(tex))) = &self.picture {
                            if *pk == x.pk && x.category == "Thumbnail cache" {
                                let s = tex.size_vec2();
                                let m = s.x.max(s.y).max(1.0);
                                let k = (256.0 / m).min(if m < 96.0 { 4.0 } else { 1.0 });
                                // A mid-grey backdrop so pictures with transparency or white backgrounds stay visible.
                                egui::Frame::NONE.fill(Color32::from_gray(110)).inner_margin(4.0).show(ui, |ui| {
                                    ui.add(egui::Image::new((tex.id(), s * k)));
                                });
                            }
                        } else if let Some((pk, Err(why))) = &self.picture {
                            if *pk == x.pk && x.category == "Thumbnail cache" {
                                ui.label(RichText::new(why).color(WARN));
                            }
                        }
                        let width = ui.available_width();
                        ui.vertical(|ui| {
                            ui.set_width(width);
                            egui::ScrollArea::vertical().show(ui, |ui| {
                                for (k, v) in [("Category", &x.category), ("Time", &x.time), ("Time is", &x.time_note), ("User", &x.user), ("Detail", &x.detail), ("Source", &x.source)] {
                                    if !v.is_empty() {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(RichText::new(k).weak());
                                            ui.add(egui::Label::new(v.as_str()).selectable(true));
                                        });
                                    }
                                }
                            });
                        });
                    });
                }
                None => {
                    ui.label("Select a row.");
                }
            }
        });
        egui::CentralPanel::default().show(ui, |ui| {
            if web {
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(!busy && !volumes.is_empty(), egui::Button::new("Read internet history")).on_hover_text("Find the browsers' databases on every loaded volume (Chrome, Edge, Brave, Opera, Vivaldi, Firefox, Internet Explorer / legacy Edge) and read visits, downloads and searches. Only the history rows are replaced.").clicked() {
                        request = Some(volumes.iter().map(|v| (v.0, v.1)).collect());
                    }
                    let mut users: Vec<String> = self.rows.iter().filter(|r| r.category.starts_with("Web ")).map(|r| r.user.clone()).collect();
                    users.sort();
                    users.dedup();
                    let mut browsers: Vec<String> = self.rows.iter().filter(|r| r.category.starts_with("Web ")).map(|r| r.browser.split(" / ").next().unwrap_or("").to_string()).collect();
                    browsers.sort();
                    browsers.dedup();
                    let mut changed = false;
                    for (id, label, current, options) in [("hist_user", "User", &mut self.user_filter, users), ("hist_browser", "Browser", &mut self.browser_filter, browsers), ("hist_kind", "Type", &mut self.kind_filter, vec!["Visit".to_string(), "Download".to_string(), "Search".to_string()])] {
                        egui::ComboBox::from_id_salt(id).selected_text(if current.is_empty() { format!("All ({label})") } else { current.clone() }).show_ui(ui, |ui| {
                            if ui.selectable_label(current.is_empty(), format!("All ({label})")).clicked() {
                                current.clear();
                                changed = true;
                            }
                            for o in options {
                                if ui.selectable_label(*current == o, if o.is_empty() { "(no user)".to_string() } else { o.clone() }).clicked() {
                                    *current = o;
                                    changed = true;
                                }
                            }
                        });
                    }
                    if changed {
                        self.multi.clear();
                        self.table.invalidate();
                    }
                    ui.label(RichText::new("Times are shown in each evidence item's time zone. Column headers sort and filter.").weak());
                });
            } else {
            ui.horizontal(|ui| {
                if ui.add_enabled(!busy && !volumes.is_empty(), egui::Button::new("Read artifacts")).on_hover_text("Read the Windows registry hives of every loaded volume (system, software, SAM, Amcache, each user's NTUSER.DAT), apply their transaction logs in memory, and list what they say").clicked() {
                    request = Some(volumes.iter().map(|v| (v.0, v.1)).collect());
                }
                let mut cats: Vec<&str> = self.rows.iter().map(|r| r.category.as_str()).collect();
                cats.sort();
                cats.dedup();
                egui::ComboBox::from_id_salt("art_cat").selected_text(if self.category.is_empty() { "All categories".to_string() } else { self.category.clone() }).show_ui(ui, |ui| {
                    if ui.selectable_label(self.category.is_empty(), "All categories").clicked() {
                        self.category.clear();
                        self.multi.clear();
                        self.table.invalidate();
                    }
                    for c in cats {
                        let n = self.rows.iter().filter(|r| r.category == c).count();
                        let r = ui.selectable_label(self.category == c, format!("{c} ({n})"));
                        if r.clicked() {
                            self.category = c.to_string();
                            self.multi.clear();
                            self.table.invalidate();
                        }
                        r.context_menu(|ui| {
                            crate::artifact_info::menu(ui, c);
                        });
                    }
                });
                ui.label(RichText::new("Times are shown in each evidence item's time zone.").weak());
            });
            }
            if !self.note.is_empty() {
                ui.colored_label(WARN, &self.note);
            }
            if self.rows.is_empty() && self.note.is_empty() {
                ui.label(if web { "No internet history yet. Press Read internet history to read the browsers of the loaded volumes." } else { "No artifacts yet. Press Read artifacts to read the registry hives of the loaded volumes." });
            }
            for (ev, part, at, hives, rows, notes) in self.runs.iter().filter(|_| !web) {
                let head = format!("{ev} partition {part}: {hives} hive(s), {rows} row(s), read {at}");
                if notes.is_empty() {
                    ui.label(RichText::new(head).weak());
                } else {
                    ui.collapsing(RichText::new(format!("{head} (notes)")).color(WARN), |ui| {
                        ui.label(notes);
                    });
                }
            }
            ui.separator();
            let ids: Vec<i64> = self.multi.rows.iter().filter_map(|&p| shown.get(p).map(|&i| self.rows[i].pk)).collect();
            if let Some(req) = self.bar.show(ui, case, ids.len(), "click rows to select (Ctrl or Shift for several)") {
                let r = hfs_case::Case::open(case).and_then(|mut c| c.bookmark_artifacts_flagged(&ids, &req.folder, &req.comment, &req.flag)).map_err(|e| e.to_string());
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
                    let x = &rows[shown[r]];
                    match c {
                        0 => x.col0(web).to_string(),
                        1 => x.name.clone(),
                        2 => x.time.clone(),
                        3 => x.col3(web).to_string(),
                        4 => x.user.clone(),
                        5 => x.col5(web).to_string(),
                        6 => format!("{} / {}", x.evidence, x.part),
                        _ => x.source.clone(),
                    }
                };
                let key = |r: usize, c: usize| -> Key { Key::text(&cell(r, c)) };
                self.table.update(shown.len(), &cell, &key, None);
                self.table.status(ui, shown.len(), if web { "history rows" } else { "artifacts" }, &headers, &cell);
            }
            let TableState { view, visible, .. } = &mut self.table;
            let mut filter_req: Option<(usize, String)> = None;
            let mut bookmark_req: Option<(usize, String)> = None;
            let mut timeline_req: Option<(i64, String, String, String, String)> = None;
            let mut clicked = None;
            let mut goto_req: Option<(i64, String)> = None;
            let (multi, marks) = (&self.multi, &self.marks);
            let specs = [
                Column::initial(120.0).at_least(60.0).clip(true),
                Column::initial(240.0).at_least(60.0).clip(true),
                Column::initial(150.0).at_least(60.0),
                Column::initial(150.0).at_least(60.0).clip(true),
                Column::initial(150.0).at_least(60.0).clip(true),
                Column::initial(380.0).at_least(60.0).clip(true),
                Column::initial(110.0).at_least(40.0).clip(true),
                Column::remainder().at_least(100.0).clip(true),
            ];
            let shown_cols = view.shown();
            // Solid (always visible) scroll bars, and a horizontal one so every column can be reached.
            ui.style_mut().spacing.scroll = egui::style::ScrollStyle::solid();
            egui::ScrollArea::horizontal().auto_shrink([false; 2]).show(ui, |ui| {
            let mut table = TableBuilder::new(ui).striped(true).resizable(true).sense(egui::Sense::click());
            if let Some(i) = self.scroll_pos.take().and_then(|p| visible.iter().position(|&v| v == p)) {
                table = table.scroll_to_row(i, Some(egui::Align::Center));
            }
            view.add_columns(table, &specs)
                .header(22.0, |mut h| view.header_cells(&mut h, &headers))
                .body(|body| {
                    body.rows(20.0, visible.len(), |mut row| {
                        let pos = visible[row.index()];
                        let x = &rows[shown[pos]];
                        row.set_selected(multi.contains(pos));
                        let starred = marks.items.contains(&mark_key("artifact", x.volume_id, x.utime.unwrap_or(0), &x.category, &x.name));
                        let mut cells = crate::columns::Cells::new();
                        for (c, t) in [x.col0(web), &x.name, &x.time, x.col3(web), &x.user, x.col5(web)].into_iter().enumerate() {
                            cells.col(move |ui| {
                                if c == 1 && starred {
                                    ui.horizontal(|ui| {
                                        star(ui, 12.0, GOLD).on_hover_text("Bookmarked");
                                        ui.label(t);
                                    });
                                } else {
                                    ui.label(t);
                                }
                            });
                        }
                        cells.col(|ui| {
                            ui.label(format!("{} / {}", x.evidence, x.part));
                        });
                        cells.col(|ui| {
                            ui.label(RichText::new(&x.source).weak());
                        });
                        cells.flush(&mut row, &shown_cols);
                        if row.response().clicked() {
                            clicked = Some(pos);
                        }
                        let target = row_target(x);
                        if row.response().double_clicked() {
                            if let Some(p) = &target {
                                goto_req = Some((x.volume_id, p.clone()));
                            }
                        }
                        row.response().context_menu(|ui| {
                            let name_path = volume_path(&x.name);
                            let src_path = volume_path(&x.source);
                            if ui.add_enabled(target.is_some(), egui::Button::new("Go to file in File System")).on_hover_text(match &target { Some(p) => format!("Show {p} in the File System tab"), None => "This row names no file".to_string() }).clicked() {
                                goto_req = target.clone().map(|p| (x.volume_id, p));
                                ui.close();
                            }
                            if name_path.is_some() && src_path.is_some() && ui.button("Go to source file in File System").on_hover_text("The file this row was read from").clicked() {
                                goto_req = src_path.map(|p| (x.volume_id, p));
                                ui.close();
                            }
                            if crate::artifact_info::menu(ui, &x.category) {
                                ui.separator();
                            }
                            ui.separator();
                            let cells = [x.col0(web).to_string(), x.name.clone(), x.time.clone(), x.col3(web).to_string(), x.user.clone(), x.detail.clone(), format!("{} / {}", x.evidence, x.part), x.source.clone()];
                            if let Some(flag) = crate::flagui::bookmark_menu(ui) {
                                bookmark_req = Some((pos, flag));
                            }
                            match x.utime {
                                Some(t) => {
                                    if ui.button("Show in Timeline (1 hour either side)").on_hover_text("Open the Timeline on this moment, an hour before to an hour after").clicked() {
                                        timeline_req = Some((t, "artifact".to_string(), hfs_case::timemarks::timeline_category(&x.category).to_string(), x.category.clone(), x.name.clone()));
                                        ui.close();
                                    }
                                }
                                None => {
                                    ui.add_enabled(false, egui::Button::new("Show in Timeline (this row has no time)"));
                                }
                            }
                            ui.separator();
                            if let Some(c) = crate::columns::filter_menu(ui, &headers, &|c| cells[c].clone()) {
                                filter_req = Some(c);
                            }
                        });
                    });
                });
            });
            if timeline_req.is_some() {
                self.timeline_request = timeline_req;
            }
            if goto_req.is_some() {
                self.goto_request = goto_req;
            }
            if let Some((pos, flag)) = bookmark_req {
                // A row inside the selection bookmarks the whole selection; any other row just itself.
                let ids: Vec<i64> = if self.multi.contains(pos) {
                    self.multi.rows.iter().filter_map(|&p| shown.get(p).map(|&i| self.rows[i].pk)).collect()
                } else {
                    shown.get(pos).map(|&i| vec![self.rows[i].pk]).unwrap_or_default()
                };
                let folder = self.bar.folder_or_default();
                let r = hfs_case::Case::open(case).and_then(|mut c| c.bookmark_artifacts_flagged(&ids, &folder, "", &flag)).map_err(|e| e.to_string());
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
        request
    }
}
