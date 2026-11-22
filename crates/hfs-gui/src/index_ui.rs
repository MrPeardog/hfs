//! The Index Search tab: build the optional full-text index of a case (a job the user starts), see what it holds, and
//! search it: words, phrases, AND / OR / NOT, prefixes, or every keyword of a saved list.

use std::path::Path;

use eframe::egui::{self, text::LayoutJob, Color32, RichText, TextFormat};
use egui_extras::{Column, TableBuilder};
use hfs_case::index::{self, IndexHit, IndexInfo, SearchOptions, Tokenizer, MARK_END, MARK_START};
use hfs_case::keywords::{self, KeywordList};

use crate::columns::{Key, TableState};
use crate::fmt;
use crate::keyword_ui::VolumeChoice;

const WARN: Color32 = Color32::from_rgb(220, 160, 60);
const BAD: Color32 = Color32::from_rgb(200, 60, 60);
const GOOD: Color32 = Color32::from_rgb(90, 180, 110);
const DELETED: Color32 = Color32::from_rgb(210, 90, 90);
const MARK: Color32 = Color32::from_rgb(230, 190, 40);

/// What the tab asks the application to run.
#[derive(Debug, Clone)]
pub struct IndexRequest {
    pub targets: Vec<(i64, usize)>,
    pub tokenizer: Tokenizer,
    pub deleted: bool,
    pub max_file_mb: u64,
    /// Strings of files that are not text (`None`: skip them).
    pub strings: Option<index::StringsPlan>,
    /// Strings of unallocated space.
    pub unallocated: bool,
    /// Folders, file names and wildcards to leave out (one per entry).
    pub exclude: Vec<String>,
}

struct Row {
    keyword: String,
    hit: IndexHit,
}

struct BuildDialog {
    ticked: Vec<bool>,
    substring: bool,
    deleted: bool,
    max_file_mb: u64,
    strings: bool,
    plan: index::StringsPlan,
    unallocated: bool,
    /// One pattern per line.
    exclude: String,
}

pub struct IndexUi {
    loaded: bool,
    info: Option<IndexInfo>,
    info_error: String,
    query: String,
    rows: Vec<Row>,
    total: u64,
    note: String,
    last_query: String,
    saved: Vec<KeywordList>,
    list_pick: usize,
    counts: Vec<(String, u64)>,
    table: TableState,
    sel: Option<usize>,
    build: Option<BuildDialog>,
    confirm_delete: bool,
    /// (evidence id, partition) -> the case's volume id, to tell which volumes the index covers.
    vol_ids: std::collections::HashMap<(i64, usize), i64>,
    /// Something changed in the case (bookmarks, index deleted): the application should reload.
    pub changed: bool,
}

impl IndexUi {
    pub fn new() -> Self {
        IndexUi {
            loaded: false,
            info: None,
            info_error: String::new(),
            query: String::new(),
            rows: Vec::new(),
            total: 0,
            note: String::new(),
            last_query: String::new(),
            saved: keywords::library(),
            list_pick: 0,
            counts: Vec::new(),
            table: TableState::new(5, None).named("index"),
            sel: None,
            build: None,
            confirm_delete: false,
            vol_ids: Default::default(),
            changed: false,
        }
    }

    /// A job finished: read the index status again.
    pub fn invalidate(&mut self) {
        self.loaded = false;
    }

    fn load(&mut self, case_path: &Path) {
        self.info = None;
        self.info_error.clear();
        match hfs_case::Case::open(case_path).and_then(|c| index::info(&c)) {
            Ok(i) => self.info = i,
            Err(e) => self.info_error = e.to_string(),
        }
        self.vol_ids.clear();
        if let Ok(t) = hfs_case::query_values(case_path, "SELECT evidence_id, idx, id FROM volumes", &[]) {
            for r in t.rows {
                if let [hfs_case::SqlValue::Integer(e), hfs_case::SqlValue::Integer(i), hfs_case::SqlValue::Integer(v)] = r[..] {
                    self.vol_ids.insert((e, i as usize), v);
                }
            }
        }
        self.loaded = true;
    }

    /// Does the index already hold a complete build of this volume?
    fn indexed(&self, v: &VolumeChoice) -> bool {
        let id = self.vol_ids.get(&(v.0, v.1));
        self.info.as_ref().is_some_and(|i| i.volumes.iter().any(|x| x.complete && Some(&x.volume_id) == id))
    }

    fn run_query(&mut self, case_path: &Path, query: &str) {
        self.note.clear();
        self.counts.clear();
        self.rows.clear();
        self.sel = None;
        self.table.invalidate();
        self.last_query = query.to_string();
        let o = SearchOptions::default();
        match hfs_case::Case::open(case_path).and_then(|c| index::search(&c, query, &o)) {
            Ok(r) => {
                self.total = r.total;
                self.rows = r.hits.into_iter().map(|hit| Row { keyword: query.trim().to_string(), hit }).collect();
                if r.total as usize > self.rows.len() {
                    self.note = format!("Showing the best {} of {} matching documents; make the query more specific.", fmt::thousands(self.rows.len() as u64), fmt::thousands(r.total));
                }
            }
            Err(e) => {
                self.total = 0;
                self.note = e.to_string();
            }
        }
    }

    fn run_list(&mut self, case_path: &Path) {
        let Some(list) = self.saved.get(self.list_pick).cloned() else { return };
        self.note.clear();
        self.rows.clear();
        self.sel = None;
        self.table.invalidate();
        self.last_query = format!("list {}", list.name);
        let o = SearchOptions { limit: 2000, ..Default::default() };
        match hfs_case::Case::open(case_path).and_then(|c| index::search_list(&c, &list.terms, &o)) {
            Ok((hits, counts, problems)) => {
                self.total = counts.iter().map(|c| c.1).sum();
                self.rows = hits.into_iter().map(|(i, hit)| Row { keyword: list.terms[i].clone(), hit }).collect();
                self.counts = counts;
                if !problems.is_empty() {
                    self.note = format!("Not searched: {}", problems.join("; "));
                }
            }
            Err(e) => self.note = e.to_string(),
        }
    }

    /// Draw the tab. `request` receives an index build to run; `go` a file to show in the File System tab.
    pub fn show(&mut self, ui: &mut egui::Ui, case_path: &Path, volumes: &[VolumeChoice], busy: bool, request: &mut Option<IndexRequest>, go: &mut Option<(i64, String)>) {
        if !self.loaded {
            self.load(case_path);
        }
        self.build_window(ui.ctx(), volumes, busy, request);
        egui::Panel::top("ix_status").resizable(false).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading("Full-text index");
                if ui.add_enabled(!busy && !volumes.is_empty(), egui::Button::new(if self.info.is_some() { "Add or rebuild volumes..." } else { "Build index..." })).on_hover_text("Reading and extracting the text of every file takes time (about as long as a hash scan); the index is optional").clicked() {
                    self.build = Some(BuildDialog {
                        ticked: volumes.iter().map(|v| !self.indexed(v)).collect(),
                        substring: self.info.as_ref().is_some_and(|i| i.tokenizer == Tokenizer::Substring),
                        deleted: true,
                        max_file_mb: 64,
                        strings: true,
                        plan: index::StringsPlan::default(),
                        unallocated: true,
                        exclude: String::new(),
                    });
                }
                if self.info.is_some() {
                    if self.confirm_delete {
                        ui.label(RichText::new("Delete the index file?").color(BAD));
                        if ui.add_enabled(!busy, egui::Button::new("Yes, delete")).clicked() {
                            match hfs_case::Case::open(case_path).and_then(|c| index::delete(&c)) {
                                Ok(_) => self.note = "index deleted".into(),
                                Err(e) => self.note = e.to_string(),
                            }
                            self.confirm_delete = false;
                            self.changed = true;
                            self.loaded = false;
                        }
                        if ui.button("Keep it").clicked() {
                            self.confirm_delete = false;
                        }
                    } else if ui.add_enabled(!busy, egui::Button::new("Delete index")).on_hover_text("Removes the index file and frees its space; the case is not changed").clicked() {
                        self.confirm_delete = true;
                    }
                }
            });
            if !self.info_error.is_empty() {
                ui.label(RichText::new(&self.info_error).color(BAD));
            }
            match &self.info {
                None if self.info_error.is_empty() => {
                    ui.label(format!("No index for this case. It would be kept in {}, beside the case file, and can be deleted at any time. Searching it is near-instant; the keyword search tab needs no index.", index::index_path(case_path).display()));
                }
                None => {}
                Some(i) => {
                    ui.label(format!("{}  -  {} ({} documents, {} characters of text), {} matching, built {}", i.path.display(), fmt::human(i.size_bytes), fmt::thousands(i.docs), fmt::thousands(i.text_chars), i.tokenizer.label(), i.created_at));
                    ui.horizontal_wrapped(|ui| {
                        for v in &i.volumes {
                            let t = format!("volume {}: {} files with text{}", v.volume_id, fmt::thousands(v.files_read), if v.complete { "" } else { " (STOPPED: incomplete)" });
                            ui.label(if v.complete { RichText::new(t).color(GOOD) } else { RichText::new(t).color(WARN) }).on_hover_text(format!("built {}\nnot indexed:\n{}", v.built_at, v.skipped));
                        }
                    });
                    let no_deleted: Vec<String> = i.volumes.iter().filter(|v| !v.with_deleted).map(|v| v.volume_id.to_string()).collect();
                    if !no_deleted.is_empty() {
                        ui.label(RichText::new(format!("Volume {} was indexed WITHOUT deleted files (including files in the Recycle Bin that Windows has emptied): words only found in those are not in this index. Use \"Add or rebuild volumes...\" with \"Include deleted files\" ticked.", no_deleted.join(", "))).color(WARN));
                    }
                }
            }
        });
        egui::CentralPanel::default().show(ui, |ui| {
            let enabled = self.info.is_some();
            ui.add_enabled_ui(enabled, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let r = ui.add(egui::TextEdit::singleline(&mut self.query).desired_width(420.0).hint_text("words, \"a phrase\", a OR b, NOT c, pre*"));
                    let go_now = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if (ui.button("Search").clicked() || go_now) && !self.query.trim().is_empty() {
                        let q = self.query.clone();
                        self.run_query(case_path, &q);
                    }
                    ui.separator();
                    ui.label("Saved list:");
                    let names: Vec<String> = self.saved.iter().map(|l| format!("{} ({})", l.name, l.terms.len())).collect();
                    egui::ComboBox::from_id_salt("ix_list").selected_text(names.get(self.list_pick).cloned().unwrap_or_else(|| "none yet".into())).show_ui(ui, |ui| {
                        for (i, n) in names.iter().enumerate() {
                            ui.selectable_value(&mut self.list_pick, i, n);
                        }
                    });
                    if ui.add_enabled(self.list_pick < self.saved.len(), egui::Button::new("Run list")).on_hover_text("Search the index for each keyword of the list; the counts per keyword show below").clicked() {
                        self.run_list(case_path);
                    }
                });
            });
            ui.collapsing("Query help", |ui| {
                ui.label("Several words must all be in the document. \"Quotes\" make a phrase. Capitals AND, OR, NOT combine, with ( ) to group. pre* matches words that begin with pre (whole-word indexes). Case and accents are ignored. Punctuation inside a word splits it, so AntiRenzik is one word and renzik does not match it; build the index with substring matching to find text inside words. A hit in unallocated space shows its offset in the volume (use the Carved Files or hex tools to look at it).");
            });
            if !self.counts.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    for (k, n) in &self.counts {
                        ui.label(RichText::new(format!("{k}: {}", fmt::thousands(*n))).strong());
                    }
                });
            }
            if !self.last_query.is_empty() {
                ui.label(RichText::new(format!("{}: {} matching document(s)", self.last_query, fmt::thousands(self.total))).weak());
            }
            if !self.note.is_empty() {
                ui.label(RichText::new(&self.note).color(WARN));
            }
            ui.horizontal(|ui| {
                let file_selected = self.sel.and_then(|i| self.rows.get(i)).is_some_and(|r| !r.hit.unallocated);
                if ui.add_enabled(file_selected, egui::Button::new("Show in File System")).clicked() {
                    if let Some(r) = self.sel.and_then(|i| self.rows.get(i)) {
                        *go = Some((r.hit.volume_id, r.hit.path.clone()));
                    }
                }
                if ui.add_enabled(!busy && !self.rows.is_empty(), egui::Button::new("Bookmark the files found")).on_hover_text("One bookmark per file, in a bookmark folder named after the query").clicked() {
                    let hits: Vec<IndexHit> = self.table.visible.iter().map(|&i| self.rows[i].hit.clone()).collect();
                    let q = self.last_query.clone();
                    self.note = match hfs_case::Case::open(case_path).and_then(|mut c| index::bookmark_hits(&mut c, &q, &hits)) {
                        Ok(n) => format!("{n} bookmark(s) added"),
                        Err(e) => e.to_string(),
                    };
                    self.changed = true;
                }
            });
            const HEADERS: [&str; 5] = ["Keyword", "File", "In", "Rank", "Text"];
            let rows = &self.rows;
            {
                let text = |r: usize, c: usize| -> String {
                    let x = &rows[r];
                    match c {
                        0 => x.keyword.clone(),
                        1 => x.hit.path.clone(),
                        2 => x.hit.part.clone(),
                        3 => format!("{:.2}", -x.hit.rank),
                        _ => x.hit.snippet.replace([MARK_START, MARK_END], ""),
                    }
                };
                let key = |r: usize, c: usize| -> Key {
                    match c {
                        3 => Key::Num(-rows[r].hit.rank),
                        _ => Key::text(&text(r, c)),
                    }
                };
                self.table.update(rows.len(), &text, &key, None);
                self.table.status(ui, rows.len(), "index-results", &HEADERS, &text);
            }
            let selected = self.sel;
            let (mut clicked, mut open) = (None, None);
            let mut hit_bm: Option<(usize, String)> = None;
            let TableState { view, visible, .. } = &mut self.table;
            let specs = [
                Column::initial(100.0).at_least(40.0).clip(true),
                Column::initial(320.0).at_least(80.0).clip(true),
                Column::initial(110.0).at_least(40.0).clip(true),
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
                        let r = &rows[shown];
                        row.set_selected(selected == Some(shown));
                        let mut cells = crate::columns::Cells::new();
                        cells.col(|ui| {
                            ui.label(RichText::new(&r.keyword).strong());
                        });
                        cells.col(|ui| {
                            let t = RichText::new(&r.hit.path);
                            ui.label(if r.hit.deleted { t.color(DELETED) } else { t });
                        });
                        cells.col(|ui| {
                            ui.label(&r.hit.part);
                        });
                        cells.col(|ui| {
                            ui.label(format!("{:.2}", -r.hit.rank));
                        });
                        cells.col(|ui| {
                            ui.label(snippet_job(&r.hit.snippet, ui.visuals().weak_text_color()));
                        });
                        cells.flush(&mut row, &shown_cols);
                        if row.response().clicked() {
                            clicked = Some(shown);
                        }
                        if row.response().double_clicked() && !r.hit.unallocated {
                            open = Some((r.hit.volume_id, r.hit.path.clone()));
                        }
                        row.response().context_menu(|ui| {
                            let in_file = !r.hit.unallocated;
                            if ui.add_enabled(in_file, egui::Button::new("Go to containing file")).on_hover_text("Show this file in the File System tab").clicked() {
                                open = Some((r.hit.volume_id, r.hit.path.clone()));
                                ui.close();
                            }
                            ui.separator();
                            if in_file {
                                ui.label(RichText::new("Bookmark this hit with its text").weak());
                                if let Some(flag) = crate::flagui::bookmark_menu(ui) {
                                    hit_bm = Some((shown, flag));
                                }
                            } else {
                                ui.label(RichText::new("A hit in unallocated space is not a file: it cannot be bookmarked here").weak());
                            }
                        });
                    });
                });
            if let Some((i, flag)) = hit_bm {
                let r = &self.rows[i];
                let excerpt = r.hit.snippet.replace([MARK_START, MARK_END], "");
                let comment = format!("index hit for \"{}\"{}", r.keyword, if r.hit.part.is_empty() { String::new() } else { format!(" in {}", r.hit.part) });
                let folder = format!("Index hits: {}", self.last_query);
                let offset = r.hit.offset.map(|o| o as i64);
                self.note = match hfs_case::Case::open(case_path).and_then(|mut c| c.bookmark_file_excerpt(r.hit.file_id, "index-hit", &excerpt, offset, None, &folder, &comment, &flag)) {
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
    }

    fn build_window(&mut self, ctx: &egui::Context, volumes: &[VolumeChoice], busy: bool, request: &mut Option<IndexRequest>) {
        let Some(d) = self.build.as_mut() else { return };
        let (mut start, mut close) = (false, false);
        let locked = self.info.as_ref().map(|i| i.tokenizer);
        let screen = ctx.content_rect();
        let width = (screen.width() - 80.0).clamp(300.0, 820.0);
        let body_h = (screen.height() - 190.0).max(120.0);
        egui::Window::new("Build the full-text index").collapsible(false).resizable(true).default_width(width).max_width(screen.width() - 40.0).max_height(screen.height() - 40.0).show(ctx, |ui| {
            egui::ScrollArea::vertical().max_height(body_h).auto_shrink([false, true]).show(ui, |ui| {
            ui.label("Everything is searched by default: deleted files, the strings inside non-text files, and unallocated space. Untick or exclude below what you do not need (it makes a smaller, faster index). Building takes longer than a hash scan; you can stop it, and what was built so far still works. The index is stored beside the case file and can be deleted later.");
            ui.separator();
            ui.label("Volumes:");
            egui::ScrollArea::vertical().max_height(120.0).show(ui, |ui| {
                for (i, v) in volumes.iter().enumerate() {
                    if i < d.ticked.len() {
                        ui.checkbox(&mut d.ticked[i], &v.2);
                    }
                }
            });
            ui.separator();
            match locked {
                Some(t) => {
                    ui.label(format!("Matching: {} (this index already uses it; delete the index to change it)", t.label()));
                    d.substring = t == Tokenizer::Substring;
                }
                None => {
                    ui.radio_value(&mut d.substring, false, "Whole words (smaller, faster)");
                    ui.radio_value(&mut d.substring, true, "Substring: finds text inside words, e.g. crypt in VeraCrypt (about three times larger)");
                }
            }
            ui.checkbox(&mut d.deleted, "Include deleted files");
            ui.horizontal(|ui| {
                ui.label("Skip files larger than");
                ui.add(egui::DragValue::new(&mut d.max_file_mb).range(1..=1024).suffix(" MB"));
            });
            ui.label(RichText::new("Indexed: text files (UTF-8, UTF-16, Windows-1252), HTML, RTF, PDF (page by page), zip-based documents (docx, xlsx, pptx, odt) and old Word, Excel, PowerPoint and Outlook files, part by part. Password-protected files are counted, not read. Pictures, audio, video and archives are never read.").weak());
            ui.separator();
            ui.checkbox(&mut d.strings, "Also index the readable strings of files that are not text").on_hover_text("Finds names, paths, addresses and messages inside registry hives, event logs, databases, shortcuts, dumps and programs. It reads many more files, takes longer and makes the index much larger.");
            if d.strings {
                ui.indent("ix_strings", |ui| {
                    ui.checkbox(&mut d.plan.data_files, "Data files (registry hives, event logs, databases, shortcuts, Prefetch, dumps)");
                    ui.checkbox(&mut d.plan.other_files, "Other files that turn out not to be text");
                    ui.checkbox(&mut d.plan.programs, "Programs and libraries (exe, dll, sys, ...)");
                    ui.add_enabled(d.plan.programs, egui::Checkbox::new(&mut d.plan.skip_os_programs, "...but not those in the Windows and Program Files folders"));
                    ui.horizontal(|ui| {
                        ui.label("Shortest string:");
                        ui.add(egui::DragValue::new(&mut d.plan.min_len).range(4..=20).suffix(" characters"));
                    });
                });
            }
            ui.checkbox(&mut d.unallocated, "Index the strings of unallocated space").on_hover_text("Reads all the free space of the volume (deleted files' leftovers) and indexes its readable strings; a volume whose file system cannot be read is read whole. Hits show the offset in the volume.");
            ui.separator();
            ui.label("Leave out (optional, one per line):").on_hover_text("A folder from the volume root (Windows, Users/Public/Music), a file name or wildcard (*.dll, thumbs.db, ~$*), or a wildcard path (Users/*/AppData/*). Case is ignored. Everything below an excluded folder is left out.");
            ui.add(egui::TextEdit::multiline(&mut d.exclude).desired_rows(3).desired_width(f32::INFINITY).hint_text("Windows\n*.dll\nProgram Files"));
            });
            ui.separator();
            ui.horizontal(|ui| {
                if ui.add_enabled(!busy && d.ticked.iter().any(|t| *t), egui::Button::new("Build")).clicked() {
                    start = true;
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
        if start {
            *request = Some(IndexRequest {
                targets: volumes.iter().zip(&d.ticked).filter(|(_, t)| **t).map(|(v, _)| (v.0, v.1)).collect(),
                tokenizer: if d.substring { Tokenizer::Substring } else { Tokenizer::Words },
                deleted: d.deleted,
                max_file_mb: d.max_file_mb,
                strings: (d.strings && (d.plan.data_files || d.plan.other_files || d.plan.programs)).then(|| d.plan.clone()),
                unallocated: d.unallocated,
                exclude: d.exclude.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect(),
            });
            self.build = None;
        } else if close {
            self.build = None;
        }
    }
}

fn snippet_job(s: &str, plain_color: Color32) -> LayoutJob {
    let mut job = LayoutJob::default();
    let plain = TextFormat { font_id: egui::FontId::proportional(13.0), color: plain_color, ..Default::default() };
    let hit = TextFormat { font_id: egui::FontId::proportional(13.0), color: Color32::BLACK, background: MARK, ..Default::default() };
    let mut on = false;
    for part in s.split_inclusive([MARK_START, MARK_END]) {
        let (text, marker) = match part.chars().last() {
            Some(c) if c == MARK_START || c == MARK_END => (&part[..part.len() - c.len_utf8()], Some(c)),
            _ => (part, None),
        };
        if !text.is_empty() {
            job.append(text, 0.0, if on { hit.clone() } else { plain.clone() });
        }
        match marker {
            Some(MARK_START) => on = true,
            Some(_) => on = false,
            None => {}
        }
    }
    job
}

impl IndexUi {
    /// Test hook: type this query and run it.
    pub fn run_hook(&mut self, case_path: &Path, query: &str) {
        self.load(case_path);
        self.query = query.to_string();
        self.run_query(case_path, query);
    }

    /// Test hook: run the saved list at this position.
    pub fn run_list_hook(&mut self, case_path: &Path, pick: usize) {
        self.load(case_path);
        self.list_pick = pick;
        self.run_list(case_path);
    }
}
