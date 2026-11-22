//! The Hash Sets tab: the library of hash sets on this computer (import lists, NSRL and Project VIC files),
//! matching a set against the case, and the files that matched.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use hfs_analyze::hashlib::Kind;
use hfs_case::hashsets::{self, CaseSet, LibraryEntry};
use hfs_case::{query_values, SqlValue};

use crate::columns::{Key, TableState};
use crate::fmt;
use crate::worker::{HsCreate, HsSource};

const BAD: Color32 = Color32::from_rgb(200, 60, 60);
const GOOD: Color32 = Color32::from_rgb(90, 180, 110);
const WARN: Color32 = Color32::from_rgb(220, 160, 60);
const DELETED: Color32 = Color32::from_rgb(210, 90, 90);

/// Most matches loaded into the table.
const HIT_LIMIT: usize = 200_000;

struct Hit {
    file_id: i64,
    set: String,
    kind: String,
    volume_id: i64,
    path: String,
    stream: String,
    size: u64,
    deleted: bool,
    md5: String,
}

struct ImportDialog {
    files: Vec<PathBuf>,
    name: String,
    kind: Kind,
    error: String,
    running: Option<Receiver<Result<String, String>>>,
}

pub struct HashSetsUi {
    /// Set by the right-click "Show in Timeline": volume, path of the file.
    pub timeline_file: Option<(i64, String)>,
    loaded: bool,
    library: Vec<LibraryEntry>,
    sets: Vec<CaseSet>,
    hits: Vec<Hit>,
    hits_note: String,
    checked: BTreeSet<String>,
    table: TableState,
    sel: Option<usize>,
    import: Option<ImportDialog>,
    make: Option<MakeDialog>,
}

/// The "make a hash set from files" window.
struct MakeDialog {
    source: HsSource,
    what: String,
    /// The source is folders or files by path, so deleted files under folders are a choice.
    folders: bool,
    add: bool,
    name: String,
    existing: Vec<(String, Kind)>,
    pick: usize,
    kind: Kind,
    hash_missing: bool,
    deleted: bool,
}

fn kind_color(k: &str) -> Color32 {
    match k {
        "bad" | "Known bad" => BAD,
        "good" | "Known good" => GOOD,
        _ => WARN,
    }
}

fn kind_label(k: &str) -> &'static str {
    Kind::from_key(k).map_or("Notable", Kind::label)
}

impl HashSetsUi {
    pub fn new() -> Self {
        Self { timeline_file: None, loaded: false, library: Vec::new(), sets: Vec::new(), hits: Vec::new(), hits_note: String::new(), checked: BTreeSet::new(), table: TableState::new(7, None).named("hashsets"), sel: None, import: None, make: None }
    }

    /// Open the window that makes a hash set from files of the case (or adds them to one).
    pub fn open_make(&mut self, source: HsSource, what: String, folders: bool) {
        let existing: Vec<(String, Kind)> = hashsets::library().into_iter().map(|e| (e.meta.name, e.meta.kind)).collect();
        self.make = Some(MakeDialog { source, what, folders, add: false, name: String::new(), existing, pick: 0, kind: Kind::KnownBad, hash_missing: true, deleted: false });
    }

    /// Draw the make-a-set window; returns the request when Create is pressed.
    pub fn make_window(&mut self, ctx: &egui::Context, busy: bool) -> Option<HsCreate> {
        let d = self.make.as_mut()?;
        let (mut create, mut close) = (false, false);
        egui::Window::new("Make a hash set from files").collapsible(false).resizable(false).show(ctx, |ui| {
            ui.label(format!("From: {}", d.what));
            ui.horizontal(|ui| {
                ui.radio_value(&mut d.add, false, "New set");
                ui.add_enabled_ui(!d.existing.is_empty(), |ui| ui.radio_value(&mut d.add, true, "Add to an existing set"));
            });
            if d.add {
                egui::ComboBox::from_id_salt("hs_make_pick").selected_text(d.existing.get(d.pick).map(|e| e.0.as_str()).unwrap_or("")).show_ui(ui, |ui| {
                    for (i, e) in d.existing.iter().enumerate() {
                        ui.selectable_value(&mut d.pick, i, format!("{} ({})", e.0, e.1.label()));
                    }
                });
                ui.label(RichText::new("The set keeps its kind; the new hashes are added to the ones it has.").weak());
            } else {
                ui.horizontal(|ui| {
                    ui.label("Name:");
                    ui.add(egui::TextEdit::singleline(&mut d.name).desired_width(260.0));
                });
                ui.horizontal(|ui| {
                    ui.label("Kind:");
                    for k in [Kind::KnownGood, Kind::KnownBad, Kind::Notable] {
                        ui.selectable_value(&mut d.kind, k, k.label());
                    }
                });
                if d.existing.iter().any(|e| e.0.eq_ignore_ascii_case(d.name.trim())) {
                    ui.label(RichText::new("A set with this name already exists: choose another name, or add to it.").color(WARN));
                }
            }
            ui.checkbox(&mut d.hash_missing, "Hash files that are not hashed yet (reads them from the evidence)");
            if d.folders {
                ui.checkbox(&mut d.deleted, "Include deleted files inside folders");
            }
            ui.label(RichText::new("Each file adds its MD5, SHA-1 and SHA-256. Zero-byte files are left out. The set can then be matched against any case.").weak());
            ui.horizontal(|ui| {
                let ok = !busy && if d.add { d.pick < d.existing.len() } else { !d.name.trim().is_empty() && !d.existing.iter().any(|e| e.0.eq_ignore_ascii_case(d.name.trim())) };
                if ui.add_enabled(ok, egui::Button::new("Create")).clicked() {
                    create = true;
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
                if busy {
                    ui.label(RichText::new("another job is running").weak());
                }
            });
        });
        if create {
            let d = self.make.take()?;
            let (name, kind) = if d.add { d.existing[d.pick].clone() } else { (d.name.trim().to_string(), d.kind) };
            self.loaded = false;
            return Some(HsCreate { source: d.source, name, kind, add: d.add, hash_missing: d.hash_missing, deleted: d.deleted });
        }
        if close {
            self.make = None;
        }
        None
    }

    /// The case changed (a job finished): read everything again the next time the tab is shown.
    pub fn invalidate(&mut self) {
        self.loaded = false;
    }

    fn load(&mut self, case: &Path) {
        self.library = hashsets::library();
        self.checked.retain(|n| self.library.iter().any(|e| &e.meta.name == n));
        self.sets = hfs_case::Case::open(case).and_then(|c| c.hash_sets()).unwrap_or_default();
        self.hits.clear();
        self.hits_note.clear();
        let sql = format!(
            "SELECT s.name, s.kind, f.volume_id, f.path, h.stream, f.size, f.deleted, COALESCE(x.md5, ''), f.id
             FROM hash_hits h JOIN hashsets s ON s.id = h.set_id JOIN files f ON f.id = h.file_id
             LEFT JOIN hashes x ON x.file_id = h.file_id AND x.stream = h.stream
             WHERE {}
             ORDER BY s.kind = 'bad' DESC, s.name, f.path LIMIT {}",
            crate::data::active("f.volume_id"),
            HIT_LIMIT + 1
        );
        match query_values(case, &sql, &[]) {
            Ok(t) => {
                let text = |v: &SqlValue| match v {
                    SqlValue::Text(s) => s.clone(),
                    _ => String::new(),
                };
                let int = |v: &SqlValue| if let SqlValue::Integer(i) = v { *i } else { 0 };
                for r in t.rows.iter().take(HIT_LIMIT) {
                    self.hits.push(Hit { file_id: int(&r[8]), set: text(&r[0]), kind: text(&r[1]), volume_id: int(&r[2]), path: text(&r[3]), stream: text(&r[4]), size: int(&r[5]).max(0) as u64, deleted: int(&r[6]) != 0, md5: text(&r[7]) });
                }
                if t.rows.len() > HIT_LIMIT {
                    self.hits_note = format!("Showing the first {} matches; use the SQL tab (view hash_hit_files) for all of them.", fmt::thousands(HIT_LIMIT as u64));
                }
            }
            Err(e) => self.hits_note = e.to_string(),
        }
        self.table.invalidate();
        self.sel = None;
        self.loaded = true;
    }

    /// Draw the tab. `new_job` receives a request to match sets; `go` a file to show in the File System tab.
    pub fn show(&mut self, ui: &mut egui::Ui, case: &Path, busy: bool, new_job: &mut Option<Vec<PathBuf>>, go: &mut Option<(i64, String)>) {
        if !self.loaded {
            self.load(case);
        }
        self.import_window(ui.ctx());
        egui::Panel::top("hs_library").resizable(true).default_size(210.0).size_range(120.0..=520.0).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading("Hash set library");
                if ui.button("Import list...").on_hover_text("Make a hash set from a list of hashes, an NSRL file or a Project VIC file").clicked() {
                    if let Some(files) = rfd::FileDialog::new().set_title("Choose hash lists (text, CSV, NSRL .db or .txt, Project VIC .json)").pick_files() {
                        let name = files.first().and_then(|f| f.file_stem()).map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                        self.import = Some(ImportDialog { files, name, kind: Kind::KnownBad, error: String::new(), running: None });
                    }
                }
                let n = self.checked.len();
                if ui.add_enabled(!busy && n > 0, egui::Button::new(format!("Match {n} chosen set(s) against this case"))).on_hover_text("Compare every stored hash (and carved file) with the ticked sets; run the hash scan first").clicked() {
                    *new_job = Some(self.library.iter().filter(|e| self.checked.contains(&e.meta.name)).map(|e| e.path.clone()).collect());
                }
                if ui.add_enabled(!self.hits.is_empty(), egui::Button::new("Make a set from the rows shown...")).on_hover_text("A custom hash set of the files in the table below (as sorted and filtered)").clicked() {
                    let ids: Vec<i64> = self.table.visible.iter().map(|&i| self.hits[i].file_id).collect();
                    let n = ids.len();
                    self.open_make(HsSource::FileIds(ids), format!("the {} file(s) shown in the Hash Sets table", fmt::thousands(n as u64)), false);
                }
                if ui.add_enabled(self.sel.is_some(), egui::Button::new("Show in File System")).clicked() {
                    if let Some(h) = self.sel.and_then(|i| self.hits.get(i)) {
                        *go = Some((h.volume_id, h.path.clone()));
                    }
                }
                ui.label(RichText::new(hashsets::library_dir().display().to_string()).weak());
            });
            ui.label(RichText::new("Known good sets (such as NSRL) mark files you can set aside; known bad sets mark files to look at; notable sets are your own interest. Matches use MD5, SHA-1 or SHA-256 from the hash scan, and each is recorded with the set's name and SHA-256 in the audit log.").weak());
            egui::ScrollArea::vertical().id_salt("hs_lib_scroll").show(ui, |ui| {
                if self.library.is_empty() {
                    ui.label("No hash sets yet. Press Import list... to make one.");
                }
                egui::Grid::new("hs_lib").striped(true).num_columns(6).show(ui, |ui| {
                    for h in ["Match", "Name", "Kind", "Hashes", "In this case", "Last matched"] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for e in &self.library {
                        let mut on = self.checked.contains(&e.meta.name);
                        if ui.checkbox(&mut on, "").changed() {
                            if on {
                                self.checked.insert(e.meta.name.clone());
                            } else {
                                self.checked.remove(&e.meta.name);
                            }
                        }
                        ui.label(&e.meta.name).on_hover_text(format!("{}\nsource: {}\ncreated {}", e.path.display(), e.meta.source, e.meta.created));
                        ui.label(RichText::new(e.meta.kind.label()).color(kind_color(e.meta.kind.key())));
                        ui.label(fmt::thousands(e.meta.total()));
                        match self.sets.iter().find(|s| s.name.eq_ignore_ascii_case(&e.meta.name)) {
                            Some(s) => {
                                ui.label(format!("{} file(s), {} carved", fmt::thousands(s.files), fmt::thousands(s.carved)));
                                ui.label(&s.matched_at);
                            }
                            None => {
                                ui.label(RichText::new("not matched").weak());
                                ui.label("");
                            }
                        }
                        ui.end_row();
                    }
                });
            });
        });
        egui::CentralPanel::default().show(ui, |ui| {
            ui.label(RichText::new(format!("{} matching file(s)", fmt::thousands(self.hits.len() as u64))).strong());
            if !self.hits_note.is_empty() {
                ui.label(RichText::new(&self.hits_note).color(WARN));
            }
            const HEADERS: [&str; 7] = ["Hash set", "Kind", "Path", "Stream", "Size", "Deleted", "MD5"];
            let hits = &self.hits;
            {
                let text = |r: usize, c: usize| -> String {
                    let h = &hits[r];
                    match c {
                        0 => h.set.clone(),
                        1 => kind_label(&h.kind).to_string(),
                        2 => h.path.clone(),
                        3 => h.stream.clone(),
                        4 => fmt::thousands(h.size),
                        5 => if h.deleted { "deleted".into() } else { String::new() },
                        _ => h.md5.clone(),
                    }
                };
                let key = |r: usize, c: usize| -> Key {
                    let h = &hits[r];
                    match c {
                        0 => Key::text(&h.set),
                        1 => Key::text(kind_label(&h.kind)),
                        2 => Key::text(&h.path),
                        3 => Key::text(&h.stream),
                        4 => Key::Num(h.size as f64),
                        5 => Key::Num(f64::from(u8::from(h.deleted))),
                        _ => Key::text(&h.md5),
                    }
                };
                self.table.update(hits.len(), &text, &key, None);
                self.table.status(ui, hits.len(), "hash-matches", &HEADERS, &text);
            }
            let selected = self.sel;
            let mut clicked = None;
            let mut open = None;
            let TableState { view, visible, .. } = &mut self.table;
            let specs = [
                Column::initial(150.0).at_least(60.0),
                Column::initial(80.0).at_least(40.0),
                Column::initial(420.0).at_least(100.0).clip(true),
                Column::initial(90.0).at_least(40.0),
                Column::initial(90.0).at_least(40.0),
                Column::initial(70.0).at_least(40.0),
                Column::remainder().at_least(100.0).clip(true),
            ];
            let shown_cols = view.shown();
            let table = TableBuilder::new(ui).striped(true).resizable(true).sense(egui::Sense::click());
            view.add_columns(table, &specs)
                .header(22.0, |mut h| view.header_cells(&mut h, &HEADERS))
                .body(|body| {
                    body.rows(20.0, visible.len(), |mut row| {
                        let shown = visible[row.index()];
                        let h = &hits[shown];
                        row.set_selected(selected == Some(shown));
                        let mut cells = crate::columns::Cells::new();
                        cells.col(|ui| {
                            ui.label(&h.set);
                        });
                        cells.col(|ui| {
                            ui.label(RichText::new(kind_label(&h.kind)).color(kind_color(&h.kind)));
                        });
                        cells.col(|ui| {
                            let t = RichText::new(&h.path);
                            ui.label(if h.deleted { t.color(DELETED) } else { t });
                        });
                        cells.col(|ui| {
                            ui.label(&h.stream);
                        });
                        cells.col(|ui| {
                            ui.label(fmt::thousands(h.size));
                        });
                        cells.col(|ui| {
                            ui.label(if h.deleted { "deleted" } else { "" });
                        });
                        cells.col(|ui| {
                            ui.label(&h.md5);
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
                        });
                    });
                });
            if let Some(c) = clicked {
                self.sel = Some(c);
            }
            if open.is_some() {
                *go = open;
            }
        });
    }

    fn import_window(&mut self, ctx: &egui::Context) {
        let Some(d) = self.import.as_mut() else { return };
        let mut close = false;
        let mut done = false;
        if let Some(rx) = &d.running {
            match rx.try_recv() {
                Ok(Ok(_)) => done = true,
                Ok(Err(e)) => {
                    d.error = e;
                    d.running = None;
                }
                Err(_) => {}
            }
        }
        egui::Window::new("Import a hash set").collapsible(false).resizable(false).show(ctx, |ui| {
            ui.label(format!("{} file(s): {}", d.files.len(), d.files.iter().filter_map(|f| f.file_name()).map(|n| n.to_string_lossy().into_owned()).collect::<Vec<_>>().join(", ")));
            ui.horizontal(|ui| {
                ui.label("Name:");
                ui.add_enabled(d.running.is_none(), egui::TextEdit::singleline(&mut d.name).desired_width(260.0));
            });
            ui.horizontal(|ui| {
                ui.label("Kind:");
                for k in [Kind::KnownGood, Kind::KnownBad, Kind::Notable] {
                    ui.selectable_value(&mut d.kind, k, k.label());
                }
            });
            ui.label(RichText::new("Known good: files to set aside (NSRL). Known bad: files to alert on. Notable: anything else you want flagged.").weak());
            if !d.error.is_empty() {
                ui.label(RichText::new(&d.error).color(BAD));
            }
            ui.horizontal(|ui| {
                if d.running.is_some() {
                    ui.spinner();
                    ui.label("Importing (large lists take a while)...");
                } else {
                    if ui.add_enabled(!d.name.trim().is_empty(), egui::Button::new("Import")).clicked() {
                        let (files, name, kind) = (d.files.clone(), d.name.trim().to_string(), d.kind);
                        let (tx, rx) = channel();
                        let ctx = ctx.clone();
                        std::thread::spawn(move || {
                            let r = hashsets::import(&files, &name, kind).map(|r| format!("{} hashes", r.meta.total())).map_err(|e| e.to_string());
                            let _ = tx.send(r);
                            ctx.request_repaint();
                        });
                        d.running = Some(rx);
                        d.error.clear();
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                }
            });
        });
        if d.running.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(300));
        }
        if done || close {
            self.import = None;
            self.loaded = false;
        }
    }
}
