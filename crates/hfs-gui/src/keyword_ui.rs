//! The Keyword Search tab: keywords or regular expressions (typed, imported from a text file, or loaded from the saved
//! lists), the options and scope of a search, the searches done in the case, and their hits.

use std::path::Path;

use eframe::egui::{self, text::LayoutJob, Color32, RichText, TextFormat};
use egui_extras::{Column, TableBuilder};
use hfs_analyze::keyword::{Encoding, Options};
use hfs_case::keywords::{self, KeywordList};
use hfs_case::{query_values, SqlValue};

use crate::columns::{Key, TableState};
use crate::fmt;

const WARN: Color32 = Color32::from_rgb(220, 160, 60);
const BAD: Color32 = Color32::from_rgb(200, 60, 60);
const DELETED: Color32 = Color32::from_rgb(210, 90, 90);
const MARK: Color32 = Color32::from_rgb(230, 190, 40);

/// Most hits loaded into the table.
const HIT_LIMIT: usize = 200_000;

/// A volume that can be searched: (evidence id, partition index, label).
pub type VolumeChoice = (i64, usize, String);

/// What the tab asks the application to run.
#[derive(Debug, Clone)]
pub struct KeywordRequest {
    pub name: String,
    pub terms: Vec<String>,
    pub options: Options,
    pub targets: Vec<(i64, usize)>,
    pub folder: Option<String>,
    pub deleted: bool,
    pub streams: bool,
}

struct SearchRow {
    id: i64,
    name: String,
    options: String,
    scope: String,
    created: String,
    files: u64,
    hits: u64,
    notes: String,
}

struct Hit {
    file_id: i64,
    volume_id: i64,
    path: String,
    deleted: bool,
    stream: String,
    part: String,
    term: String,
    encoding: String,
    offset: u64,
    before: String,
    matched: String,
    after: String,
}

pub struct KeywordUi {
    /// Set by the right-click "Show in Timeline": volume, path of the file.
    pub timeline_file: Option<(i64, String)>,
    terms_text: String,
    options: Options,
    ticked: Vec<bool>,
    ticked_for: usize,
    folder: String,
    deleted: bool,
    streams: bool,
    name: String,
    saved: Vec<KeywordList>,
    saved_pick: usize,
    save_as: String,
    note: String,
    loaded: bool,
    searches: Vec<SearchRow>,
    current: Option<i64>,
    hits: Vec<Hit>,
    hits_note: String,
    table: TableState,
    sel: Option<usize>,
    bookmark_note: String,
    /// Set when this tab added bookmarks itself; the application reads the bookmarks again.
    changed: bool,
}

fn text_of(v: &SqlValue) -> String {
    match v {
        SqlValue::Text(s) => s.clone(),
        _ => String::new(),
    }
}

fn int_of(v: &SqlValue) -> i64 {
    if let SqlValue::Integer(i) = v {
        *i
    } else {
        0
    }
}

impl KeywordUi {
    pub fn new() -> Self {
        KeywordUi {
            timeline_file: None,
            terms_text: String::new(),
            options: Options::default(),
            ticked: Vec::new(),
            ticked_for: 0,
            folder: String::new(),
            deleted: true,
            streams: true,
            name: String::new(),
            saved: keywords::library(),
            saved_pick: 0,
            save_as: String::new(),
            note: String::new(),
            loaded: false,
            searches: Vec::new(),
            current: None,
            hits: Vec::new(),
            hits_note: String::new(),
            table: TableState::new(7, None).named("keywords"),
            sel: None,
            bookmark_note: String::new(),
            changed: false,
        }
    }

    /// The case changed (a job finished): read the searches and hits again, showing the newest search.
    pub fn invalidate(&mut self) {
        self.loaded = false;
        self.current = None;
    }


    fn terms(&self) -> Vec<String> {
        self.terms_text.lines().map(|l| l.trim_end_matches('\r').to_string()).filter(|l| !l.trim().is_empty()).collect()
    }

    fn load(&mut self, case: &Path) {
        self.searches = match hfs_case::Case::open(case).and_then(|c| c.keyword_searches()) {
            Ok(rows) => rows
                .into_iter()
                .map(|r| SearchRow { id: r.id, name: r.name, options: r.options, scope: r.scope, created: r.created_at, files: r.files, hits: r.hits, notes: r.notes })
                .collect(),
            Err(e) => {
                self.note = e.to_string();
                Vec::new()
            }
        };
        if self.current.is_none_or(|c| !self.searches.iter().any(|s| s.id == c)) {
            self.current = self.searches.first().map(|s| s.id);
        }
        self.load_hits(case);
        self.loaded = true;
    }

    fn load_hits(&mut self, case: &Path) {
        self.hits.clear();
        self.hits_note.clear();
        self.sel = None;
        self.table.invalidate();
        let Some(id) = self.current else { return };
        let sql = format!(
            "SELECT k.file_id, f.volume_id, f.path, f.deleted, k.stream, k.part, k.term, k.encoding, k.offset, COALESCE(k.before, ''), k.matched, COALESCE(k.after, '')
             FROM keyword_hits k JOIN files f ON f.id = k.file_id WHERE k.search_id = {id} AND {} ORDER BY f.path, k.part, k.offset LIMIT {}",
            crate::data::active("f.volume_id"),
            HIT_LIMIT + 1
        );
        match query_values(case, &sql, &[]) {
            Ok(t) => {
                for r in t.rows.iter().take(HIT_LIMIT) {
                    self.hits.push(Hit {
                        file_id: int_of(&r[0]),
                        volume_id: int_of(&r[1]),
                        path: text_of(&r[2]),
                        deleted: int_of(&r[3]) != 0,
                        stream: text_of(&r[4]),
                        part: text_of(&r[5]),
                        term: text_of(&r[6]),
                        encoding: text_of(&r[7]),
                        offset: int_of(&r[8]).max(0) as u64,
                        before: text_of(&r[9]),
                        matched: text_of(&r[10]),
                        after: text_of(&r[11]),
                    });
                }
                if t.rows.len() > HIT_LIMIT {
                    self.hits_note = format!("Showing the first {} hits; use the SQL tab (table keyword_hits) for all of them.", fmt::thousands(HIT_LIMIT as u64));
                }
            }
            Err(e) => self.hits_note = e.to_string(),
        }
    }

    /// Draw the tab. Returns a search to run, and `go` a file to show in the File System tab.
    #[allow(clippy::too_many_arguments)]
    pub fn show(&mut self, ui: &mut egui::Ui, case: &Path, volumes: &[VolumeChoice], busy: bool, go: &mut Option<(i64, String)>, bookmark: &mut Option<i64>, delete: &mut Option<i64>) -> Option<KeywordRequest> {
        if !self.loaded {
            self.load(case);
        }
        if self.ticked_for != volumes.len() {
            self.ticked = vec![true; volumes.len()];
            self.ticked_for = volumes.len();
        }
        let mut request = None;
        egui::Panel::top("kw_setup").resizable(true).default_size(250.0).size_range(150.0..=600.0).show(ui, |ui| {
            ui.columns(2, |cols| {
                // ---- keywords
                let ui = &mut cols[0];
                ui.horizontal_wrapped(|ui| {
                    ui.heading("Keywords");
                    if ui.button("Import list...").on_hover_text("Add the keywords of a text file (one per line)").clicked() {
                        if let Some(p) = rfd::FileDialog::new().add_filter("text", &["txt", "csv", "lst"]).add_filter("all files", &["*"]).pick_file() {
                            match keywords::read_text_list(&p) {
                                Ok(t) => {
                                    if !self.terms_text.is_empty() && !self.terms_text.ends_with('\n') {
                                        self.terms_text.push('\n');
                                    }
                                    self.terms_text.push_str(&t.join("\n"));
                                    self.note = format!("{} keyword(s) added from {}", t.len(), p.display());
                                }
                                Err(e) => self.note = e.to_string(),
                            }
                        }
                    }
                    if ui.small_button("Clear").clicked() {
                        self.terms_text.clear();
                    }
                });
                egui::ScrollArea::vertical().id_salt("kw_terms").max_height(110.0).show(ui, |ui| {
                    ui.add(egui::TextEdit::multiline(&mut self.terms_text).desired_rows(5).desired_width(f32::INFINITY).hint_text("one keyword (or regular expression) per line"));
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("Saved lists:");
                    let names: Vec<String> = self.saved.iter().map(|l| format!("{} ({})", l.name, l.terms.len())).collect();
                    egui::ComboBox::from_id_salt("kw_saved").selected_text(names.get(self.saved_pick).cloned().unwrap_or_else(|| "none yet".to_string())).show_ui(ui, |ui| {
                        for (i, n) in names.iter().enumerate() {
                            ui.selectable_value(&mut self.saved_pick, i, n);
                        }
                    });
                    if ui.add_enabled(self.saved_pick < self.saved.len(), egui::Button::new("Load")).on_hover_text("Replace the keywords and options with this list").clicked() {
                        let l = self.saved[self.saved_pick].clone();
                        self.terms_text = l.terms.join("\n");
                        self.options = l.options;
                        self.name = l.name.clone();
                        self.save_as = l.name;
                    }
                    if ui.add_enabled(self.saved_pick < self.saved.len(), egui::Button::new("Delete")).clicked() {
                        let name = self.saved[self.saved_pick].name.clone();
                        match keywords::remove(&name) {
                            Ok(_) => self.note = format!("deleted the saved list \"{name}\""),
                            Err(e) => self.note = e.to_string(),
                        }
                        self.saved = keywords::library();
                        self.saved_pick = 0;
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("Save these as:");
                    ui.add(egui::TextEdit::singleline(&mut self.save_as).desired_width(180.0).hint_text("list name"));
                    if ui.add_enabled(!self.save_as.trim().is_empty() && !self.terms().is_empty(), egui::Button::new("Save list")).on_hover_text("Keep the keywords and options in your library, for any case").clicked() {
                        let list = KeywordList { name: self.save_as.trim().to_string(), description: String::new(), terms: self.terms(), options: self.options.clone() };
                        match hfs_analyze::keyword::Matcher::new(&list.terms, &list.options) {
                            Err(e) => self.note = e,
                            Ok(_) => match keywords::save(&list) {
                                Ok(_) => {
                                    self.note = format!("saved \"{}\" ({} keyword(s))", list.name, list.terms.len());
                                    self.saved = keywords::library();
                                    self.saved_pick = self.saved.iter().position(|l| l.name == list.name).unwrap_or(0);
                                }
                                Err(e) => self.note = e.to_string(),
                            },
                        }
                    }
                });
                if !self.note.is_empty() {
                    ui.label(RichText::new(&self.note).color(WARN));
                }

                // ---- options and scope
                let ui = &mut cols[1];
                ui.heading("How to search");
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut self.options.regex, "Regular expressions (GREP)").on_hover_text("Each line is a regular expression, e.g. \\d{3}-\\d{4} or [a-z]+@[a-z.]+");
                    ui.checkbox(&mut self.options.case_insensitive, "Ignore case");
                    ui.add_enabled(!self.options.regex, egui::Checkbox::new(&mut self.options.whole_word, "Whole words")).on_hover_text("For expressions, use \\b in the expression");
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("Text as:");
                    ui.checkbox(&mut self.options.ascii, Encoding::Ascii.label());
                    ui.checkbox(&mut self.options.utf16le, Encoding::Utf16Le.label()).on_hover_text("Windows 'Unicode' text: registry, documents, many logs");
                    ui.checkbox(&mut self.options.utf16be, Encoding::Utf16Be.label());
                });
                ui.label(RichText::new("Files are read from the evidence; zip-based documents (docx, xlsx, pptx, odt, ...) are searched part by part as text.").weak());
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.label("Where:");
                    ui.add(egui::TextEdit::singleline(&mut self.folder).desired_width(220.0).hint_text("folder (blank = everything)"));
                    ui.checkbox(&mut self.deleted, "Deleted files");
                    ui.checkbox(&mut self.streams, "Alternate streams");
                });
                egui::ScrollArea::vertical().id_salt("kw_vols").max_height(70.0).show(ui, |ui| {
                    if volumes.is_empty() {
                        ui.label("No volume has a file listing yet: add an image first.");
                    }
                    for (i, v) in volumes.iter().enumerate() {
                        ui.checkbox(&mut self.ticked[i], &v.2);
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("Name:");
                    ui.add(egui::TextEdit::singleline(&mut self.name).desired_width(160.0).hint_text("optional"));
                    let any = self.ticked.iter().any(|t| *t);
                    let terms = self.terms();
                    if ui.add_enabled(!busy && any && !terms.is_empty() && !self.options.encodings().is_empty(), egui::Button::new("Search")).on_hover_text("Read the files and search them; every search is kept in the case").clicked() {
                        match hfs_analyze::keyword::Matcher::new(&terms, &self.options) {
                            Err(e) => self.note = e,
                            Ok(_) => {
                                self.note.clear();
                                request = Some(KeywordRequest {
                                    name: self.name.trim().to_string(),
                                    terms,
                                    options: self.options.clone(),
                                    targets: volumes.iter().zip(&self.ticked).filter(|(_, t)| **t).map(|(v, _)| (v.0, v.1)).collect(),
                                    folder: Some(self.folder.trim().to_string()).filter(|f| !f.is_empty()),
                                    deleted: self.deleted,
                                    streams: self.streams,
                                });
                            }
                        }
                    }
                });
            });
        });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("Search:");
                let current_text = self.current.and_then(|c| self.searches.iter().find(|s| s.id == c)).map(|s| format!("#{} {} ({} hits)", s.id, s.name, fmt::thousands(s.hits))).unwrap_or_else(|| "none yet".to_string());
                let before = self.current;
                egui::ComboBox::from_id_salt("kw_search_pick").width(380.0).selected_text(current_text).show_ui(ui, |ui| {
                    for s in &self.searches {
                        ui.selectable_value(&mut self.current, Some(s.id), format!("#{} {}  -  {} hits in {} files read  ({})", s.id, s.name, fmt::thousands(s.hits), fmt::thousands(s.files), s.created));
                    }
                });
                if before != self.current {
                    self.load_hits(case);
                }
                if ui.add_enabled(self.sel.is_some(), egui::Button::new("Show in File System")).clicked() {
                    if let Some(h) = self.sel.and_then(|i| self.hits.get(i)) {
                        *go = Some((h.volume_id, h.path.clone()));
                    }
                }
                if ui.add_enabled(!busy && self.current.is_some() && !self.hits.is_empty(), egui::Button::new("Bookmark the files with hits")).on_hover_text("One bookmark per file and keyword, in a bookmark folder named after the search").clicked() {
                    *bookmark = self.current;
                }
                if ui.add_enabled(!self.searches.is_empty(), egui::Button::new("Record all searches")).on_hover_text("Bookmark every search (terms, options, scope, number of hits) in the folder \"Keyword searches\", so the record of what was searched for is part of the case and its report").clicked() {
                    let marks: Vec<hfs_case::timemarks::TimelineMark> = self
                        .searches
                        .iter()
                        .map(|s| hfs_case::timemarks::TimelineMark { kind: "keyword-search".into(), volume_id: None, ref_id: s.id, time: None, category: "Keyword search".into(), source: format!("search #{} ({})", s.id, s.created), name: s.name.clone(), detail: format!("{}; {}; {} hits in {} files read", s.options, s.scope, s.hits, s.files) })
                        .collect();
                    self.bookmark_note = match hfs_case::Case::open(case).and_then(|mut c| c.bookmark_snapshots(&marks, "Keyword searches", "", "")) {
                        Ok(n) => {
                            self.changed = true;
                            format!("{n} search(es) recorded in \"Keyword searches\" ({} were already there)", marks.len() - n)
                        }
                        Err(e) => format!("could not record: {e}"),
                    };
                }
                if ui.add_enabled(!busy && self.current.is_some(), egui::Button::new("Delete search")).clicked() {
                    *delete = self.current;
                }
            });
            if let Some(s) = self.current.and_then(|c| self.searches.iter().find(|s| s.id == c)) {
                ui.label(RichText::new(format!("{}; {}", s.options, s.scope)).weak());
                if !s.notes.is_empty() {
                    ui.collapsing(RichText::new("Notes (limits, unreadable files)").color(WARN), |ui| {
                        for l in s.notes.lines() {
                            ui.label(l);
                        }
                    });
                }
            }
            if !self.bookmark_note.is_empty() {
                ui.label(RichText::new(&self.bookmark_note).weak());
            }
            if !self.hits_note.is_empty() {
                ui.label(RichText::new(&self.hits_note).color(BAD));
            }
            const HEADERS: [&str; 7] = ["Keyword", "File", "In", "Offset", "Encoding", "Size/Del", "Context"];
            let hits = &self.hits;
            {
                let text = |r: usize, c: usize| -> String {
                    let h = &hits[r];
                    match c {
                        0 => h.term.clone(),
                        1 => if h.stream.is_empty() { h.path.clone() } else { format!("{}:{}", h.path, h.stream) },
                        2 => h.part.clone(),
                        3 => h.offset.to_string(),
                        4 => hfs_case::keyword::encoding_label(&h.encoding).to_string(),
                        5 => if h.deleted { "deleted".to_string() } else { String::new() },
                        _ => format!("{}{}{}", h.before, h.matched, h.after),
                    }
                };
                let key = |r: usize, c: usize| -> Key {
                    let h = &hits[r];
                    match c {
                        3 => Key::Num(h.offset as f64),
                        _ => Key::text(&text(r, c)),
                    }
                };
                self.table.update(hits.len(), &text, &key, None);
                self.table.status(ui, hits.len(), "keyword-hits", &HEADERS, &text);
            }
            let selected = self.sel;
            let mut clicked = None;
            let mut open = None;
            let mut hit_bm: Option<(usize, String)> = None;
            let size = 12.0;
            let TableState { view, visible, .. } = &mut self.table;
            let this_hits = &self.hits;
            let specs = [
                Column::initial(110.0).at_least(40.0).clip(true),
                Column::initial(300.0).at_least(80.0).clip(true),
                Column::initial(120.0).at_least(40.0).clip(true),
                Column::initial(80.0).at_least(40.0),
                Column::initial(90.0).at_least(40.0),
                Column::initial(60.0).at_least(40.0),
                Column::remainder().at_least(150.0).clip(true),
            ];
            let shown_cols = view.shown();
            let table = TableBuilder::new(ui).striped(true).resizable(true).sense(egui::Sense::click());
            view.add_columns(table, &specs)
                .header(22.0, |mut h| view.header_cells(&mut h, &HEADERS))
                .body(|body| {
                    body.rows(20.0, visible.len(), |mut row| {
                        let shown = visible[row.index()];
                        let h = &this_hits[shown];
                        row.set_selected(selected == Some(shown));
                        let mut cells = crate::columns::Cells::new();
                        cells.col(|ui| {
                            ui.label(RichText::new(&h.term).strong());
                        });
                        cells.col(|ui| {
                            let t = RichText::new(if h.stream.is_empty() { h.path.clone() } else { format!("{}:{}", h.path, h.stream) });
                            ui.label(if h.deleted { t.color(DELETED) } else { t });
                        });
                        cells.col(|ui| {
                            ui.label(&h.part);
                        });
                        cells.col(|ui| {
                            ui.label(h.offset.to_string());
                        });
                        cells.col(|ui| {
                            ui.label(hfs_case::keyword::encoding_label(&h.encoding));
                        });
                        cells.col(|ui| {
                            ui.label(if h.deleted { "deleted" } else { "" });
                        });
                        cells.col(|ui| {
                            let mut job = LayoutJob::default();
                            let plain = TextFormat { font_id: egui::FontId::monospace(size), color: ui.visuals().weak_text_color(), ..Default::default() };
                            let hit = TextFormat { font_id: egui::FontId::monospace(size), color: Color32::BLACK, background: MARK, ..Default::default() };
                            job.append(&h.before, 0.0, plain.clone());
                            job.append(&h.matched, 0.0, hit);
                            job.append(&h.after, 0.0, plain);
                            ui.label(job);
                        });
                        cells.flush(&mut row, &shown_cols);
                        if row.response().clicked() {
                            clicked = Some(shown);
                        }
                        if row.response().double_clicked() {
                            open = Some((h.volume_id, h.path.clone()));
                        }
                        row.response().context_menu(|ui| {
                            if ui.button("Show in Timeline (file modified time)").on_hover_text("Open the Timeline an hour either side of the file's modified time").clicked() {
                                self.timeline_file = Some((h.volume_id, h.path.clone()));
                                ui.close();
                            }
                            ui.label(RichText::new("Bookmark this hit with its context").weak());
                            if let Some(flag) = crate::flagui::bookmark_menu(ui) {
                                hit_bm = Some((shown, flag));
                            }
                        });
                    });
                });
            if let Some((i, flag)) = hit_bm {
                let h = &self.hits[i];
                let excerpt = format!("{}{}{}", h.before, h.matched, h.after);
                let comment = format!("keyword \"{}\"{}", h.term, if h.part.is_empty() { String::new() } else { format!(" in {}", h.part) });
                let folder = format!("Keyword hits: {}", self.current.and_then(|c| self.searches.iter().find(|s| s.id == c)).map_or("search", |s| s.name.as_str()));
                self.bookmark_note = match hfs_case::Case::open(case).and_then(|mut c| c.bookmark_file_excerpt(h.file_id, "keyword", &excerpt, Some(h.offset as i64), Some(h.matched.len() as i64), &folder, &comment, &flag)) {
                    Ok(_) => {
                        self.changed = true;
                        format!("hit bookmarked in \"{folder}\"")
                    }
                    Err(e) => format!("could not bookmark: {e}"),
                };
            }
            if let Some(c) = clicked {
                self.sel = Some(c);
            }
            if open.is_some() {
                *go = open;
            }
        });
        request
    }

    /// True once after this tab added bookmarks itself.
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }

    /// Say what a bookmark action did.
    pub fn bookmarked(&mut self, text: String) {
        self.bookmark_note = text;
    }
}
