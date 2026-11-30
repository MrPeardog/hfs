//! The Timeline tab: every timestamp in the case (file times, change journal, Windows artifacts, event logs) in one
//! list, with a graph of how many there are per hour / day / month ... above it. Drag across the graph to choose a range
//! (handles on its edges and a bar under the graph adjust it), Shift+drag to move the view, scroll to
//! zoom, click a bar to start the list there, or pick a date range with the calendar.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, Color32, FontId, Pos2, Rect, RichText, Sense, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};
use hfs_fs::time::Zone;

use crate::calendar::{self, DatePicker, PickerResult};
use crate::columns::{Key, TableState};
use crate::fmt;
use crate::tl_data::{self, Bucket, Detail, Filter, Row, GROUPS};
use crate::tl_work::{self, GroupBy, GroupHead, Item, Rel, GROUP_CHOICES, REL_ANCHORS, REL_UNITS};

/// One colour per category (the legend chips, the graph bars and the category column use them).
pub const COLORS: [Color32; tl_data::NG] = [
    Color32::from_rgb(110, 140, 170), // File system
    Color32::from_rgb(214, 64, 64),   // Program execution
    Color32::from_rgb(230, 140, 50),  // File/folder opening
    Color32::from_rgb(150, 70, 70),   // Deleted file
    Color32::from_rgb(150, 100, 200), // Device
    Color32::from_rgb(50, 160, 165),  // Network
    Color32::from_rgb(90, 170, 90),   // Account
    Color32::from_rgb(120, 120, 140), // System
    Color32::from_rgb(200, 165, 40),  // Event log
    Color32::from_rgb(70, 130, 220),  // Web activity
    Color32::from_rgb(200, 90, 150),  // Email
    Color32::from_rgb(140, 110, 80),  // Carved file
    Color32::from_rgb(110, 190, 60),  // Keyword hit
    Color32::from_rgb(160, 160, 60),  // Imported (tool CSV)
];

const WARN: Color32 = Color32::from_rgb(220, 160, 60);
const DELETED: Color32 = Color32::from_rgb(210, 90, 90);
const LIMIT: usize = 100_000;
const HEADERS: [&str; 6] = ["\u{2605}", "Date/time (evidence zone)", "Zone", "Category", "Source", "Item"];
pub(crate) const GOLD: Color32 = Color32::from_rgb(235, 190, 40);
/// The highlight of the row the Timeline was opened at.
const YELLOW: Color32 = Color32::from_rgb(255, 235, 59);

/// Fill the cell (a little beyond it, over the gaps between cells) in yellow, under whatever is drawn next.
fn paint_yellow(ui: &egui::Ui) {
    ui.painter().rect_filled(ui.max_rect().expand2(egui::vec2(4.0, 1.0)), 0.0, YELLOW);
}

/// What `show` did that the rest of the program needs to know about.
#[derive(Default)]
pub struct TlOut {
    /// A file row was double-clicked: (volume id, path).
    pub goto: Option<(i64, String)>,
    /// How many rows were newly bookmarked (the Bookmarks tab must be read again).
    pub bookmarked: usize,
    /// "Open with" / "Send to" on file rows: (volume id, tool, volume paths, open its program).
    pub tool: Option<(i64, String, Vec<String>, bool)>,
    /// "Choose tools folder..." was picked.
    pub pick_tools_dir: bool,
}

/// A five-pointed star drawn as shapes (the star character is not in the font). Returns its response for tooltips.
pub(crate) fn star(ui: &mut egui::Ui, size: f32, color: Color32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let c = rect.center();
    let (outer, inner) = (size * 0.5, size * 0.21);
    let pts: Vec<Pos2> = (0..10)
        .map(|i| {
            let a = -std::f32::consts::FRAC_PI_2 + i as f32 * std::f32::consts::PI / 5.0;
            let r = if i % 2 == 0 { outer } else { inner };
            Pos2::new(c.x + r * a.cos(), c.y + r * a.sin())
        })
        .collect();
    // Ten convex triangles from the centre make the concave outline.
    for i in 0..10 {
        ui.painter().add(egui::Shape::convex_polygon(vec![c, pts[i], pts[(i + 1) % 10]], color, Stroke::NONE));
    }
    resp
}

fn marked(marks: &tl_data::Marks, r: &Row) -> bool {
    marks.items.contains(&r.key()) || (r.origin == 'f' && marks.files.contains(&format!("{}|{}", r.volume_id, r.name)))
}

pub struct TimelineUi {
    filter: Filter,
    /// The search box as typed (applied on Enter or when it loses focus).
    text_box: String,
    bucket: Bucket,
    /// The bucket follows the zoom until the user picks one with the - / + buttons.
    auto_bucket: bool,
    /// Earliest, latest and number of rows of the whole filtered timeline.
    span: Option<(i64, i64, i64)>,
    hist: Vec<(i64, [i64; tl_data::NG])>,
    /// What `hist` was read for: bucket and the time range queried (a little wider than the window).
    hist_for: Option<(Bucket, i64, i64)>,
    /// The part of the timeline the graph shows.
    window: Option<(i64, i64)>,
    rows: Vec<Row>,
    state: Option<Result<(), String>>,
    table: TableState,
    sel: Option<usize>,
    detail: Option<(usize, Result<Detail, String>)>,
    picker: DatePicker,
    picker_pos: Pos2,
    loaded: bool,
    /// When the window last changed: the histogram is read again shortly after the movement stops.
    moved_at: Option<Instant>,
    /// The filter the loaded data belongs to.
    sig: String,
    /// HFS_GUI_TLROW: select this row of the table once it is drawn.
    pending_select: Option<usize>,
    /// How many rows each source has (for the volume chosen).
    sources: tl_data::Sources,
    sources_for: Option<Option<i64>>,
    /// `Some` forces the "Build the timeline from" section open or shut once (the screenshot hook).
    sources_open: Option<bool>,
    /// The ticked rows (indexes into `rows`); `sel` is the one the details pane shows, `anchor` where shift-click extends from.
    multi: BTreeSet<usize>,
    anchor: Option<usize>,
    marks: tl_data::Marks,
    /// The bookmark bar: folder and comment for the next bookmark, and the last result.
    folder: String,
    comment: String,
    flag: String,
    note: String,
    /// A bookmark was opened: select this row (time, name) once the list is loaded.
    pending_focus: Option<(i64, String)>,
    /// The row the Timeline was opened at (time, name, source), kept in yellow so it is not lost among its neighbours.
    pinned: Option<(i64, String, String)>,
    /// Scroll the list to this position (in the order shown) at the next draw.
    scroll_to: Option<usize>,
    /// HFS_GUI_TLBOOKMARK: tick these rows of the list and bookmark them (rows, folder, comment).
    auto_bookmark: Option<(Vec<usize>, String, String)>,
    bookmark_now: bool,
    /// What the right-click menu asked for during the last draw of the table.
    tool_out: Option<(i64, String, Vec<String>, bool)>,
    pick_dir: bool,
    /// "Around the selected row": the amount as typed and the unit (index into `AROUND_UNITS`).
    around_n: String,
    around_unit: usize,
    /// HFS_GUI_TLAROUND: select this list row, then show this many seconds either side of it.
    auto_around: Option<(usize, i64)>,
    /// The range being dragged on the graph (start, end in UTC seconds); applied to the list when the mouse is released.
    drag_range: Option<(i64, i64)>,
    /// Where a new range was started on the graph (time under the pointer when the drag began).
    drag_anchor: Option<i64>,
    /// A handle was released this frame: apply `drag_range` to the list.
    pending_commit: bool,
    /// The thread that reads rows, counts and the graph (none in tests: requests are then answered at once).
    worker: Option<tl_work::Worker>,
    /// Numbers of the newest requests sent; an answer carrying an older number is stale and dropped.
    gen_rows: u64,
    gen_hist: u64,
    /// The list is being read again (the old rows are still shown until the new ones arrive).
    loading_rows: bool,
    /// The span and source counts have been asked for and not yet received; `pending_sources` is the volume the counts are for.
    span_pending: bool,
    pending_sources: Option<Option<i64>>,
    last_case: std::path::PathBuf,
    /// How the list is grouped, which groups are open, and the grouped layout as last built (with what it was built from).
    group_by: GroupBy,
    open_groups: HashSet<String>,
    open_all: bool,
    layout: Option<((u64, usize, u64, GroupBy, u64), Vec<GroupHead>, Vec<Item>)>,
    layout_rev: u64,
    rows_rev: u64,
    /// The relative-time bar as set, the relative range now in force, and one waiting for the data's span (a saved filter).
    rel: Rel,
    rel_n: String,
    rel_active: Option<Rel>,
    pending_rel: Option<Rel>,
    /// Saved filters of this case, the name typed for the next one, and the last message about them.
    saved: Vec<(String, String)>,
    saved_loaded: bool,
    save_name: String,
    filter_note: String,
    /// `Some` opens or shuts the "Saved filters, relative time..." section once.
    more_open: Option<bool>,
    /// An imported CSV waiting for "Yes, remove".
    confirm_import: Option<i64>,
}

/// What a drag on the graph changes.
#[derive(Clone, Copy, Debug, PartialEq)]
enum RangeEdit {
    /// Drag across the graph: a new range from `anchor` to the pointer.
    New(i64),
    /// The left handle follows the pointer.
    Start,
    /// The right handle follows the pointer.
    End,
    /// The whole range moves with the pointer (the bar under the graph).
    Move,
}

/// The range after a drag step: `base` is the range so far, `at` the time under the pointer, `delta` how far the pointer moved (seconds) in this step.
/// A handle cannot pass the other one; the range is never empty.
fn edit_range(edit: RangeEdit, base: (i64, i64), at: i64, delta: i64) -> (i64, i64) {
    let (a, b) = base;
    match edit {
        RangeEdit::New(anchor) => (anchor.min(at), anchor.max(at)),
        RangeEdit::Start => (at.min(b - 1), b),
        RangeEdit::End => (a, at.max(a + 1)),
        RangeEdit::Move => (a + delta, b + delta),
    }
}

const AROUND_UNITS: [(&str, i64); 4] = [("seconds", 1), ("minutes", 60), ("hours", 3_600), ("days", 86_400)];

/// The time range `n` units either side of `center`; None for an amount that is not a positive whole number.
fn around_range(center: i64, n: &str, unit: usize) -> Option<(i64, i64)> {
    let k: i64 = n.trim().parse().ok().filter(|k| *k > 0 && *k <= 100_000)?;
    let secs = k * AROUND_UNITS.get(unit)?.1;
    Some((center - secs, center + secs))
}

fn nice_step(x: f64, steps: &[i64]) -> i64 {
    steps.iter().copied().find(|&s| s as f64 >= x).unwrap_or(*steps.last().unwrap())
}

/// Axis ticks for a window: (time, label), at calendar boundaries.
fn ticks(vs: i64, ve: i64) -> Vec<(i64, String)> {
    let width = (ve - vs).max(1);
    let mut out = Vec::new();
    let month = |m: u32| &calendar::MONTHS[m as usize - 1][..3];
    if width > 3 * 365 * 86_400 {
        let step = nice_step(width as f64 / (365.0 * 86_400.0) / 8.0, &[1, 2, 5, 10, 20, 50, 100]);
        let (y0, _, _) = calendar::civil_from_days(vs.div_euclid(86_400));
        let mut y = y0.div_euclid(step) * step;
        while calendar::days_from_civil(y, 1, 1) * 86_400 <= ve {
            let t = calendar::days_from_civil(y, 1, 1) * 86_400;
            if t >= vs {
                out.push((t, format!("{y}")));
            }
            y += step;
        }
    } else if width > 100 * 86_400 {
        let step = nice_step(width as f64 / (30.0 * 86_400.0) / 8.0, &[1, 2, 3, 6]) as u32;
        let (mut y, mut m, _) = calendar::civil_from_days(vs.div_euclid(86_400));
        m = (m - 1) / step * step + 1;
        loop {
            let t = calendar::days_from_civil(y, m, 1) * 86_400;
            if t > ve {
                break;
            }
            if t >= vs {
                out.push((t, format!("{} {y}", month(m))));
            }
            let (ny, nm) = calendar::shift_month(y, m, i64::from(step));
            (y, m) = (ny, nm);
        }
    } else if width > 4 * 86_400 {
        let step = nice_step(width as f64 / 86_400.0 / 8.0, &[1, 2, 7, 14]);
        let mut d = vs.div_euclid(86_400 * step) * step;
        while d * 86_400 <= ve {
            if d * 86_400 >= vs {
                let (_, m, day) = calendar::civil_from_days(d);
                out.push((d * 86_400, format!("{} {day}", month(m))));
            }
            d += step;
        }
    } else {
        let step = nice_step(width as f64 / 3_600.0 / 8.0, &[1, 2, 3, 6, 12]) * 3_600;
        let mut t = vs.div_euclid(step) * step;
        while t <= ve {
            if t >= vs {
                let (_, m, day) = calendar::civil_from_days(t.div_euclid(86_400));
                let h = t.rem_euclid(86_400) / 3_600;
                out.push((t, if h == 0 { format!("{} {day}", month(m)) } else { format!("{h:02}:00") }));
            }
            t += step;
        }
    }
    out
}

/// A length of time in words: "2 days 3 h", "45 min", "30 s".
/// "7 days before the newest event".
fn rel_text(r: &Rel) -> String {
    format!("{} {} {} {}", r.n, REL_UNITS[r.unit.min(REL_UNITS.len() - 1)].0, if r.before { "before" } else { "after" }, REL_ANCHORS[r.anchor.min(REL_ANCHORS.len() - 1)])
}

fn span_text(secs: i64) -> String {
    let s = secs.max(0);
    let (d, h, m) = (s / 86_400, s % 86_400 / 3_600, s % 3_600 / 60);
    if d > 0 {
        format!("{d} d {h} h")
    } else if h > 0 {
        format!("{h} h {m} min")
    } else if m > 0 {
        format!("{m} min {} s", s % 60)
    } else {
        format!("{s} s")
    }
}

fn date_time(t: i64) -> String {
    format!("{} UTC", fmt::time(Some(t)))
}

impl TimelineUi {
    pub fn new() -> Self {
        Self {
            filter: Filter { groups: [true; tl_data::NG], ..Default::default() },
            text_box: String::new(),
            bucket: Bucket::Month,
            auto_bucket: true,
            span: None,
            hist: Vec::new(),
            hist_for: None,
            window: None,
            rows: Vec::new(),
            state: None,
            table: TableState::new(6, None).named("timeline"),
            sel: None,
            detail: None,
            picker: DatePicker::new(),
            picker_pos: Pos2::ZERO,
            loaded: false,
            moved_at: None,
            sig: String::new(),
            pending_select: None,
            sources: tl_data::Sources::default(),
            sources_for: None,
            sources_open: None,
            multi: BTreeSet::new(),
            anchor: None,
            marks: tl_data::Marks::default(),
            folder: "Timeline".to_string(),
            comment: String::new(),
            flag: String::new(),
            note: String::new(),
            pending_focus: None,
            pinned: None,
            scroll_to: None,
            auto_bookmark: None,
            bookmark_now: false,
            tool_out: None,
            pick_dir: false,
            around_n: "15".to_string(),
            around_unit: 1,
            auto_around: None,
            drag_range: None,
            drag_anchor: None,
            pending_commit: false,
            worker: None,
            gen_rows: 0,
            gen_hist: 0,
            loading_rows: false,
            span_pending: true,
            pending_sources: None,
            last_case: std::path::PathBuf::new(),
            group_by: GroupBy::None,
            open_groups: HashSet::new(),
            open_all: false,
            layout: None,
            layout_rev: 0,
            rows_rev: 0,
            rel: Rel { before: true, n: 7, unit: 2, anchor: 0 },
            rel_n: "7".to_string(),
            rel_active: None,
            pending_rel: None,
            saved: Vec::new(),
            saved_loaded: false,
            save_name: String::new(),
            filter_note: String::new(),
            more_open: None,
            confirm_import: None,
        }
    }

    /// Set from the HFS_GUI_TIMELINE screenshot hook: volume, from, to (UTC dates), text, categories as the digits 0-9 and letters a-d.
    pub fn hook(&mut self, volume: Option<i64>, from: &str, to: &str, text: &str, groups: &str, sources: &str) {
        self.filter.volume = volume;
        self.filter.from = fmt::parse_time(from);
        self.filter.to = fmt::parse_time(to).map(|t| if to.contains([' ', 'T']) { t } else { t + 86_399 });
        self.text_box = text.to_string();
        self.filter.text = text.to_string();
        if !groups.is_empty() {
            for (i, g) in self.filter.groups.iter_mut().enumerate() {
                *g = groups.contains(char::from_digit(i as u32, 36).unwrap_or('?'));
            }
        }
        // Sources as letters: C created, M modified, A accessed, F MFT changed, J journal, E events, L email, K keyword hits, R carved; + opens the section.
        if !sources.is_empty() {
            for (i, l) in ['C', 'M', 'A', 'F'].into_iter().enumerate() {
                self.filter.file_times[i] = sources.contains(l);
            }
            self.filter.journal = sources.contains('J');
            self.filter.events = sources.contains('E');
            self.filter.email = sources.contains('L');
            self.filter.keywords = sources.contains('K');
            self.filter.carved = sources.contains('R');
            self.sources_open = Some(sources.contains('+'));
        }
        self.loaded = false;
    }

    /// Screenshot hooks (HFS_GUI_TLPICKER, HFS_GUI_TLROW).
    pub fn shot_picker(&mut self) {
        self.picker_pos = Pos2::new(160.0, 100.0);
        let (a, z) = self.filter.from.zip(self.filter.to).unwrap_or((0, 86_400));
        self.picker.open_with(a.div_euclid(86_400), z.div_euclid(86_400));
    }

    pub fn shot_select(&mut self, row: usize) {
        self.pending_select = Some(row);
    }

    /// Open the timeline at a bookmarked row: switch on whatever source it comes from, show an hour either side and select it.
    pub fn focus_time(&mut self, time: i64, kind: &str, category: &str, source: &str, name: &str) {
        match kind {
            "file" => {
                if let Some(i) = ["Created", "Modified", "Accessed", "MFT changed"].iter().position(|s| *s == source) {
                    self.filter.file_times[i] = true;
                }
                self.filter.groups[0] = true;
            }
            "journal" => {
                self.filter.journal = true;
                self.filter.groups[0] = true;
            }
            "artifact" => {
                self.filter.artifacts_off.retain(|c| c != source);
                if let Some(g) = GROUPS.iter().position(|g| *g == category) {
                    self.filter.groups[g] = true;
                }
            }
            "email" => {
                self.filter.email = true;
                self.filter.groups[10] = true;
            }
            "keyword" => {
                self.filter.keywords = true;
                self.filter.groups[12] = true;
            }
            "carved" => {
                self.filter.carved = true;
                self.filter.groups[11] = true;
            }
            "import" => {
                self.filter.imports_off.clear();
                self.filter.groups[13] = true;
            }
            // A bare moment (a time cell in a tool result): leave the chosen sources alone, just move to the time.
            "around" => {}
            _ => {
                self.filter.events = true;
                self.filter.groups[8] = true;
            }
        }
        self.filter.text.clear();
        self.text_box.clear();
        self.filter.from = Some(time - 3_600);
        self.filter.to = Some(time + 3_600);
        self.window = Some((time - 4 * 3_600, time + 4 * 3_600));
        self.auto_bucket = true;
        self.pick_bucket();
        self.hist_for = None;
        self.pending_focus = Some((time, name.to_string()));
        self.pinned = Some((time, name.to_string(), source.to_string()));
        self.loaded = false;
    }

    /// HFS_GUI_TLAROUND: select this row of the list (by position), then show `secs` either side of it.
    pub fn shot_around(&mut self, row: usize, secs: i64) {
        self.auto_around = Some((row, secs));
    }

    /// Show only what happened within `from..=to` (UTC seconds), keeping the sources as they are, and select the row again.
    fn show_around(&mut self, case: &Path, center: i64, name: &str, from: i64, to: i64) {
        self.filter.from = Some(from);
        self.filter.to = Some(to);
        let pad = ((to - from) / 10).max(60);
        let (a, b) = (from - pad, to + pad);
        self.window = Some((a, b));
        self.auto_bucket = true;
        self.pick_bucket();
        self.hist_for = None;
        self.pending_focus = Some((center, name.to_string()));
        self.reload_rows(case);
    }

    /// HFS_GUI_TLBOOKMARK: tick these rows of the list (by position) and bookmark them.
    pub fn shot_bookmark(&mut self, rows: Vec<usize>, folder: &str, comment: &str) {
        self.auto_bookmark = Some((rows, folder.to_string(), comment.to_string()));
    }

    /// The case changed (a job finished): read everything again.
    pub fn invalidate(&mut self) {
        self.loaded = false;
        self.sources_for = None;
    }

    /// The table's column state (for the HFS_GUI_COLUMNS screenshot hook).
    pub fn table_mut(&mut self) -> &mut TableState {
        &mut self.table
    }

    fn signature(&self) -> String {
        let f = &self.filter;
        format!("{:?}|{}|{:?}|{:?}|{}|{:?}|{}|{}|{}|{}|{:?}", f.volume, f.text, f.groups, f.file_times, f.journal, f.artifacts_off, f.events, f.email, f.keywords, f.carved, f.imports_off)
    }

    fn full_window(&self) -> (i64, i64) {
        match self.span {
            Some((a, b, _)) => {
                let pad = ((b - a) / 50).max(43_200);
                (a - pad, b + pad)
            }
            None => (0, 86_400),
        }
    }

    /// Choose the bucket that gives a readable number of bars in the window.
    fn pick_bucket(&mut self) {
        if !self.auto_bucket {
            return;
        }
        let (a, b) = self.window.unwrap_or_else(|| self.full_window());
        let width = (b - a) as f64;
        // The finest bucket (ALL runs from years to minutes, so scan it backwards) that still gives a readable bar count.
        self.bucket = Bucket::ALL.into_iter().rev().find(|k| width / k.seconds() as f64 <= 240.0).unwrap_or(Bucket::Year);
    }

    /// Read everything again for the filter as it is now (the rows, the span, the source counts). The answer comes back through
    /// `apply`. The selection is dropped at once: it points into rows that are about to be replaced.
    fn reload(&mut self, case: &Path) {
        self.loaded = true;
        self.sig = self.signature();
        self.sel = None;
        self.detail = None;
        self.multi.clear();
        self.anchor = None;
        self.load_marks(case);
        if self.sources_for != Some(self.filter.volume) {
            self.pending_sources = Some(self.filter.volume);
            self.sources_for = Some(self.filter.volume);
        }
        self.span_pending = true;
        self.hist_for = None;
        self.request_rows(case);
    }

    /// Ask for the rows (and the span and source counts too while those are still outstanding).
    fn request_rows(&mut self, case: &Path) {
        self.gen_rows += 1;
        self.loading_rows = true;
        self.last_case = case.to_path_buf();
        let (gen, case, filter) = (self.gen_rows, case.to_path_buf(), self.filter.clone());
        let req = if self.span_pending { tl_work::Req::Full { gen, case, filter, limit: LIMIT, sources_for: self.pending_sources } } else { tl_work::Req::Rows { gen, case, filter, limit: LIMIT } };
        self.send(req);
    }

    /// Hand a request to the worker thread (or answer it here when there is no worker, as in tests).
    fn send(&mut self, req: tl_work::Req) {
        match &self.worker {
            Some(w) => w.send(req),
            None => {
                let resp = tl_work::run(req);
                self.apply(resp);
            }
        }
    }

    /// Take the answers the worker has ready.
    fn poll(&mut self) {
        let Some(w) = &self.worker else { return };
        let got: Vec<tl_work::Resp> = w.rx.try_iter().collect();
        for r in got {
            self.apply(r);
        }
    }

    /// One answer. An answer to a request that was since replaced is dropped.
    fn apply(&mut self, resp: tl_work::Resp) {
        match resp {
            tl_work::Resp::Full { gen, sources, span, rows } => {
                if gen != self.gen_rows {
                    return;
                }
                if let Some((v, s)) = sources {
                    self.sources = s;
                    self.sources_for = Some(v);
                    self.pending_sources = None;
                }
                self.span = span;
                self.span_pending = false;
                if self.window.is_none() {
                    // A chosen range (the screenshot hook) is shown with a little margin; otherwise everything.
                    self.window = Some(match (self.filter.from, self.filter.to) {
                        (Some(a), Some(b)) if b > a => (a - ((b - a) / 20).max(3_600), b + ((b - a) / 20).max(3_600)),
                        _ => self.full_window(),
                    });
                }
                self.pick_bucket();
                self.set_rows(rows);
                self.hist_for = None;
                // A saved filter with a relative range: now that the data's span is known, work the range out and read the rows for it.
                if let Some(rel) = self.pending_rel.take() {
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
                    if let Some((a, b)) = tl_work::resolve_rel(&rel, self.span, None, now) {
                        let case = self.last_case.clone();
                        self.set_range(&case, a, b);
                        self.rel_active = Some(rel);
                    }
                }
            }
            tl_work::Resp::Rows { gen, rows } => {
                if gen == self.gen_rows {
                    self.set_rows(rows);
                }
            }
            tl_work::Resp::Hist { gen, hist, .. } => {
                if gen == self.gen_hist {
                    self.hist = hist;
                }
            }
        }
    }

    fn set_rows(&mut self, rows: Result<Vec<Row>, String>) {
        self.loading_rows = false;
        self.multi.clear();
        self.anchor = None;
        self.sel = None;
        self.detail = None;
        self.rows = Vec::new();
        self.state = Some(rows.map(|r| {
            self.rows = r;
        }));
        self.rows_rev += 1;
        self.table.invalidate();
    }

    /// Bookmarks were changed elsewhere: read the stars again.
    pub fn refresh_marks(&mut self, case: &Path) {
        self.load_marks(case);
    }

    fn load_marks(&mut self, case: &Path) {
        self.marks = tl_data::marks(case).unwrap_or_default();
    }

    /// The list is read again (a new range or filter); the selection goes.
    fn reload_rows(&mut self, case: &Path) {
        self.rel_active = None;
        self.request_rows(case);
        self.multi.clear();
        self.anchor = None;
        self.sel = None;
        self.detail = None;
    }

    /// Show only `a..=b` (UTC seconds): the list narrows and the graph zooms to it with a little margin.
    fn set_range(&mut self, case: &Path, a: i64, b: i64) {
        self.filter.from = Some(a);
        self.filter.to = Some(b);
        let pad = ((b - a) / 20).max(60);
        self.window = Some((a - pad, b + pad));
        self.auto_bucket = true;
        self.pick_bucket();
        self.hist_for = None;
        self.reload_rows(case);
    }

    fn reload_hist(&mut self, case: &Path) {
        let (a, b) = self.window.unwrap_or_else(|| self.full_window());
        let w = b - a;
        let (qa, qb) = (a - w / 2, b + w / 2);
        self.gen_hist += 1;
        self.hist_for = Some((self.bucket, qa, qb));
        let req = tl_work::Req::Hist { gen: self.gen_hist, case: case.to_path_buf(), filter: self.filter.clone(), bucket: self.bucket, qa, qb };
        self.send(req);
    }

    fn set_window(&mut self, a: i64, b: i64) {
        let (fa, fb) = self.full_window();
        let w = (b - a).clamp(3_600, (fb - fa) * 4);
        let mid = (a + b) / 2;
        let (a, b) = (mid - w / 2, mid + w / 2);
        // Keep some of the data in view.
        let (s0, s1) = self.span.map(|s| (s.0, s.1)).unwrap_or((fa, fb));
        let shift = if b < s0 { s0 - b } else if a > s1 { s1 - a } else { 0 };
        self.window = Some((a + shift, b + shift));
        self.moved_at = Some(Instant::now());
        self.pick_bucket();
    }

    fn view_all(&mut self, case: &Path) {
        self.filter.from = None;
        self.filter.to = None;
        let (a, b) = self.full_window();
        self.window = Some((a, b));
        self.auto_bucket = true;
        self.pick_bucket();
        self.hist_for = None;
        self.reload_rows(case);
    }

    fn apply_range(&mut self, case: &Path, start_day: i64, end_day: i64) {
        self.filter.from = Some(start_day * 86_400);
        self.filter.to = Some(end_day * 86_400 + 86_399);
        let (a, b) = (start_day * 86_400, end_day * 86_400 + 86_399);
        let pad = ((b - a) / 20).max(3_600);
        self.set_window(a - pad, b + pad);
        self.hist_for = None;
        self.reload_rows(case);
    }

    /// Draw the tab. Returns a file to show in the File System tab (volume id, path) when a file row is double-clicked.
    pub fn show(&mut self, ui: &mut egui::Ui, case: &Path, volumes: &[(i64, String)], zones: &HashMap<i64, Zone>) -> TlOut {
        if self.worker.is_none() {
            self.worker = Some(tl_work::Worker::start(ui.ctx().clone()));
        }
        self.poll();
        if !self.loaded || self.sig != self.signature() {
            self.reload(case);
        }
        let mut goto = None;
        let mut bookmarked = 0;

        // Details of the selected row on the right.
        egui::Panel::right("tl_details").resizable(true).default_size(360.0).show(ui, |ui| self.details_panel(ui));

        egui::CentralPanel::default().show(ui, |ui| {
            self.controls(ui, case, volumes);
            ui.add_space(2.0);
            self.graph(ui, case);
            ui.add_space(4.0);
            bookmarked = self.bookmark_bar(ui, case);
            goto = self.table(ui, case, zones);
        });

        // The calendar popup.
        let pos = self.picker_pos;
        match self.picker.show(ui.ctx(), pos) {
            PickerResult::Ok(a, b) => self.apply_range(case, a, b),
            PickerResult::All => self.view_all(case),
            _ => {}
        }
        // The graph's counts are read again a moment after the window stops moving.
        if let Some(t) = self.moved_at {
            if t.elapsed() > Duration::from_millis(250) && !self.loading_rows {
                self.moved_at = None;
                let (a, b) = self.window.unwrap_or_else(|| self.full_window());
                let outside = self.hist_for.is_none_or(|(k, qa, qb)| k != self.bucket || a < qa || b > qb);
                if outside {
                    self.reload_hist(case);
                }
            } else {
                ui.ctx().request_repaint_after(Duration::from_millis(100));
            }
        }
        if self.hist_for.is_none() && self.moved_at.is_none() && !self.loading_rows {
            self.reload_hist(case);
        }
        if self.loading_rows {
            ui.ctx().request_repaint_after(Duration::from_millis(150));
        }
        TlOut { goto, bookmarked, tool: self.tool_out.take(), pick_tools_dir: std::mem::take(&mut self.pick_dir) }
    }

    /// The bookmark bar above the list: ticked rows go into a bookmark folder with a comment.
    fn bookmark_bar(&mut self, ui: &mut egui::Ui, case: &Path) -> usize {
        let n = self.multi.len();
        let ctrl_b = ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::B));
        let (mut add, mut remove) = (ctrl_b && n > 0 || std::mem::take(&mut self.bookmark_now), false);
        let any_marked = self.multi.iter().any(|&i| self.rows.get(i).is_some_and(|r| marked(&self.marks, r)));
        ui.horizontal_wrapped(|ui| {
            star(ui, 13.0, GOLD);
            ui.label(RichText::new("BOOKMARK").strong().small().color(GOLD));
            ui.label(RichText::new(if n == 0 { "click rows to select (Ctrl or Shift for several)".to_string() } else { format!("{n} selected") }).weak());
            ui.add(egui::TextEdit::singleline(&mut self.folder).hint_text("folder").desired_width(120.0));
            ui.menu_button("\u{25BE}", |ui| {
                for f in self.marks.folders.clone() {
                    if ui.button(&f).clicked() {
                        self.folder = f;
                    }
                }
            })
            .response
            .on_hover_text("Existing bookmark folders");
            ui.add(egui::TextEdit::singleline(&mut self.comment).hint_text("comment (optional)").desired_width(260.0));
            crate::flagui::picker(ui, "timeline", &mut self.flag);
            add |= ui.add_enabled(n > 0, egui::Button::new("Bookmark selected")).on_hover_text("Ctrl+B").clicked();
            remove = ui.add_enabled(any_marked, egui::Button::new("Remove bookmark")).on_hover_text("Remove the bookmarks of the selected rows (in every folder)").clicked();
            if ui.button("Bookmarked only").on_hover_text("Show only starred rows; click again to show all").clicked() {
                let f = &mut self.table.view.filters[0];
                *f = if f.is_empty() { "\u{2605}".to_string() } else { String::new() };
                self.table.view.rev += 1;
            }
        });
        if !self.note.is_empty() {
            ui.label(RichText::new(&self.note).color(GOLD).small());
        }
        self.around_bar(ui, case);
        let picked: Vec<tl_data::Row> = self.multi.iter().filter_map(|&i| self.rows.get(i).cloned()).collect();
        let mut added = 0;
        if add && !picked.is_empty() {
            let folder = if self.folder.trim().is_empty() { "Timeline".to_string() } else { self.folder.trim().to_string() };
            let marks: Vec<_> = picked.iter().map(|r| r.mark()).collect();
            match hfs_case::Case::open(case).and_then(|mut c| c.bookmark_timeline_flagged(&marks, &folder, self.comment.trim(), &self.flag)) {
                Ok(k) => {
                    added = k;
                    self.note = if k == picked.len() { format!("{k} bookmarked in \"{folder}\"") } else { format!("{k} bookmarked in \"{folder}\" ({} were already there)", picked.len() - k) };
                    self.load_marks(case);
                }
                Err(e) => self.note = format!("could not bookmark: {e}"),
            }
        }
        if remove && !picked.is_empty() {
            let marks: Vec<_> = picked.iter().map(|r| r.mark()).collect();
            match hfs_case::Case::open(case).and_then(|mut c| c.unbookmark_timeline(&marks)) {
                Ok(k) => {
                    self.note = format!("{k} bookmark(s) removed");
                    self.load_marks(case);
                    added = 1; // the Bookmarks tab needs to read again
                }
                Err(e) => self.note = format!("could not remove: {e}"),
            }
        }
        added
    }

    /// "Around the selected row": narrow the list to a time either side of the row last clicked.
    fn around_bar(&mut self, ui: &mut egui::Ui, case: &Path) {
        let row = self.sel.and_then(|i| self.rows.get(i)).map(|r| (r.time, r.name.clone()));
        let mut go: Option<(i64, i64)> = None;
        let mut all = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("AROUND THE SELECTED ROW").strong().small());
            ui.label("\u{00B1}");
            ui.add(egui::TextEdit::singleline(&mut self.around_n).desired_width(44.0));
            egui::ComboBox::from_id_salt("tl_around_unit").selected_text(AROUND_UNITS[self.around_unit].0).width(80.0).show_ui(ui, |ui| {
                for (i, (label, _)) in AROUND_UNITS.iter().enumerate() {
                    ui.selectable_value(&mut self.around_unit, i, *label);
                }
            });
            let valid = row.as_ref().and_then(|(t, _)| around_range(*t, &self.around_n, self.around_unit));
            let tip = match (&row, valid) {
                (None, _) => "Click a row first".to_string(),
                (_, None) => "Type a whole number above 0".to_string(),
                (Some(_), Some((a, b))) => format!("{} - {} (UTC)", fmt::time(Some(a)), fmt::time(Some(b))),
            };
            if ui.add_enabled(valid.is_some(), egui::Button::new("Show events around it")).on_hover_text(tip).clicked() {
                go = valid;
            }
            for (label, secs) in [("1 min", 60), ("5 min", 300), ("1 hour", 3_600), ("1 day", 86_400)] {
                if ui.add_enabled(row.is_some(), egui::Button::new(label).small()).clicked() {
                    go = row.as_ref().map(|(t, _)| (t - secs, t + secs));
                }
            }
            if (self.filter.from.is_some() || self.filter.to.is_some()) && ui.button("Show whole timeline").clicked() {
                all = true;
            }
        });
        if let (Some((a, b)), Some((t, name))) = (go, row) {
            self.show_around(case, t, &name, a, b);
        } else if all {
            self.view_all(case);
        }
    }

    fn controls(&mut self, ui: &mut egui::Ui, case: &Path, volumes: &[(i64, String)]) {
        let range = match (self.filter.from, self.filter.to, self.span) {
            (Some(a), Some(b), _) => format!("{} - {}", fmt::time(Some(a)), fmt::time(Some(b))),
            (Some(a), None, Some((_, e, _))) => format!("{} - {}", fmt::time(Some(a)), fmt::time(Some(e))),
            (None, Some(b), Some((s, _, _))) => format!("{} - {}", fmt::time(Some(s)), fmt::time(Some(b))),
            (None, None, Some((s, e, _))) => format!("{} - {}", fmt::time(Some(s)), fmt::time(Some(e))),
            _ => "no timestamps".to_string(),
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(range).strong());
            ui.label(RichText::new("UTC").weak());
            ui.add_space(12.0);
            ui.label(RichText::new("GO TO DATE").small());
            let b = ui.button("Calendar");
            if b.clicked() {
                self.picker_pos = b.rect.left_bottom() + Vec2::new(0.0, 4.0);
                let (a, z) = match (self.filter.from, self.filter.to, self.window) {
                    (Some(a), Some(z), _) => (a, z),
                    (_, _, Some((a, z))) => (a, z),
                    _ => (0, 86_400),
                };
                self.picker.open_with(a.div_euclid(86_400), z.div_euclid(86_400));
            }
            ui.add_space(12.0);
            // Zoom: how much time the graph shows.
            ui.label(RichText::new("ZOOM").small());
            let (fa, fb) = self.full_window();
            let full = (fb - fa).max(1) as f64;
            let (wa, wb) = self.window.unwrap_or((fa, fb));
            let min = 6.0 * 3_600.0;
            let mut z = (((wb - wa) as f64 / full).max(min / full).ln() / (min / full).ln()).clamp(0.0, 1.0) as f32;
            if ui.add(egui::Slider::new(&mut z, 0.0..=1.0).show_value(false)).changed() {
                let width = (full * (min / full).powf(f64::from(z))) as i64;
                let mid = (wa + wb) / 2;
                self.set_window(mid - width / 2, mid + width / 2);
            }
            let i = Bucket::ALL.iter().position(|k| *k == self.bucket).unwrap_or(0);
            if ui.add_enabled(i + 1 < Bucket::ALL.len(), egui::Button::new("\u{2212}")).clicked() {
                self.bucket = Bucket::ALL[i + 1];
                self.auto_bucket = false;
                self.hist_for = None;
            }
            ui.label(RichText::new(self.bucket.label()).strong());
            if ui.add_enabled(i > 0, egui::Button::new("+")).clicked() {
                self.bucket = Bucket::ALL[i - 1];
                self.auto_bucket = false;
                self.hist_for = None;
            }
            ui.add_space(12.0);
            ui.label(RichText::new("PAGE").small());
            let (wa, wb) = self.window.unwrap_or((fa, fb));
            if ui.button("\u{25C0}").clicked() {
                self.set_window(wa - (wb - wa), wb - (wb - wa));
            }
            if ui.button("\u{25B6}").clicked() {
                self.set_window(wa + (wb - wa), wb + (wb - wa));
            }
        });
        ui.horizontal_wrapped(|ui| {
            let all = "All volumes".to_string();
            let selected = self.filter.volume.and_then(|id| volumes.iter().find(|v| v.0 == id)).map_or(all.clone(), |v| v.1.clone());
            egui::ComboBox::from_id_salt("tl_volume").selected_text(selected).show_ui(ui, |ui| {
                if ui.selectable_label(self.filter.volume.is_none(), all).clicked() {
                    self.filter.volume = None;
                }
                for (id, label) in volumes {
                    if ui.selectable_label(self.filter.volume == Some(*id), label).clicked() {
                        self.filter.volume = Some(*id);
                    }
                }
            });
            let r = ui.add(egui::TextEdit::singleline(&mut self.text_box).hint_text("name or path contains").desired_width(190.0));
            if (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) || (r.lost_focus() && self.text_box != self.filter.text) {
                self.filter.text = self.text_box.clone();
            }
            // The legend doubles as the category filter.
            for (i, name) in GROUPS.iter().enumerate() {
                let on = self.filter.groups[i];
                let label = RichText::new(*name).color(if on { Color32::WHITE } else { ui.visuals().weak_text_color() }).small();
                let b = egui::Button::new(label).fill(if on { COLORS[i] } else { Color32::TRANSPARENT }).stroke(Stroke::new(1.0, COLORS[i]));
                if ui.add(b).on_hover_text("Show or hide this category").clicked() {
                    self.filter.groups[i] = !on;
                }
            }
            let _ = case;
        });
        self.source_choices(ui, case);
        self.more_section(ui, case);
        match &self.state {
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(WARN));
            }
            _ => {
                let n = self.rows.len();
                let total = self.span.map_or(0, |s| s.2);
                ui.horizontal(|ui| {
                    if self.loading_rows {
                        ui.spinner();
                        ui.label(RichText::new("Reading the timeline...").color(WARN));
                    }
                    ui.label(RichText::new(format!("{} events in the list of {} in the case{}", fmt::thousands(n as u64), fmt::thousands(total as u64), if n >= LIMIT { " (earliest shown: narrow the dates)" } else { "" })).weak());
                });
            }
        }
    }

    /// Which timestamps make timeline rows: the four file times, the change journal, each artifact category, events, email,
    /// keyword hits, carved files and imported tool CSVs.
    fn source_choices(&mut self, ui: &mut egui::Ui, case: &Path) {
        let summary = {
            let f = &self.filter;
            let names: Vec<&str> = ["created", "modified", "accessed", "MFT changed"].into_iter().zip(f.file_times).filter(|(_, on)| *on).map(|(n, _)| n).collect();
            let mut parts = Vec::new();
            if !names.is_empty() {
                parts.push(format!("file {}", names.join(", ")));
            }
            if f.journal {
                parts.push("journal".to_string());
            }
            let cats = self.sources.artifacts.iter().filter(|(c, _)| !f.artifacts_off.contains(c)).count();
            if cats > 0 {
                parts.push(format!("{cats} of {} artifact categories", self.sources.artifacts.len()));
            }
            if f.events {
                parts.push("event logs".to_string());
            }
            if f.email {
                parts.push("email".to_string());
            }
            if f.keywords {
                parts.push("keyword hits".to_string());
            }
            if f.carved {
                parts.push("carved files".to_string());
            }
            let imps = self.sources.imports.iter().filter(|i| !f.imports_off.contains(&i.0)).count();
            if imps > 0 {
                parts.push(format!("{imps} of {} imported CSVs", self.sources.imports.len()));
            }
            if parts.is_empty() {
                "nothing selected".to_string()
            } else {
                parts.join("; ")
            }
        };
        let mut removed_import: Option<i64> = None;
        egui::CollapsingHeader::new(RichText::new("Build the timeline from...").strong()).open(self.sources_open.take()).show(ui, |ui| {
            let s = self.sources.clone();
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Presets").weak());
                if ui.small_button("Created + modified (default)").clicked() {
                    self.filter = Filter { volume: self.filter.volume, from: self.filter.from, to: self.filter.to, text: self.filter.text.clone(), groups: self.filter.groups, ..Default::default() };
                }
                if ui.small_button("All four file times").clicked() {
                    self.filter.file_times = [true; 4];
                }
                if ui.small_button("File system only").clicked() {
                    self.filter.file_times = [true, true, false, false];
                    self.filter.journal = true;
                    self.filter.artifacts_off = s.artifacts.iter().map(|a| a.0.clone()).collect();
                    self.filter.events = false;
                    self.filter.email = false;
                    self.filter.keywords = false;
                    self.filter.carved = false;
                    self.filter.imports_off = s.imports.iter().map(|i| i.0).collect();
                }
                if ui.small_button("User activity (artifacts, events, email)").clicked() {
                    self.filter.file_times = [false; 4];
                    self.filter.journal = false;
                    self.filter.artifacts_off.clear();
                    self.filter.events = true;
                    self.filter.email = true;
                    self.filter.keywords = false;
                    self.filter.carved = false;
                    self.filter.imports_off.clear();
                }
                if ui.small_button("Everything").clicked() {
                    self.filter.file_times = [true; 4];
                    self.filter.journal = true;
                    self.filter.artifacts_off.clear();
                    self.filter.events = true;
                    self.filter.email = true;
                    self.filter.keywords = true;
                    self.filter.carved = true;
                    self.filter.imports_off.clear();
                }
            });
            ui.columns(3, |cols| {
                cols[0].label(RichText::new("FILE SYSTEM TIMES").strong().small());
                for (i, name) in ["Created", "Modified", "Accessed", "MFT changed"].into_iter().enumerate() {
                    cols[0].checkbox(&mut self.filter.file_times[i], format!("{name} ({})", fmt::thousands(s.files[i] as u64)));
                }
                cols[0].checkbox(&mut self.filter.journal, format!("Change journal ({})", fmt::thousands(s.journal as u64)));
                cols[0].label(RichText::new("Accessed times are off by default: there are very many and Windows may not update them. MFT changed is when the record itself last changed.").weak().small());

                cols[1].horizontal(|ui| {
                    ui.label(RichText::new("ARTIFACTS (REGISTRY, WEB AND MORE)").strong().small());
                    if ui.small_button("All").clicked() {
                        self.filter.artifacts_off.clear();
                    }
                    if ui.small_button("None").clicked() {
                        self.filter.artifacts_off = s.artifacts.iter().map(|a| a.0.clone()).collect();
                    }
                });
                if s.artifacts.is_empty() {
                    cols[1].label(RichText::new("No artifacts with a time yet (Artifacts tab: Read artifacts).").weak().small());
                }
                // Two columns of categories keep the section short.
                cols[1].columns(2, |half| {
                    let per = s.artifacts.len().div_ceil(2).max(1);
                    for (i, (cat, n)) in s.artifacts.iter().enumerate() {
                        let mut on = !self.filter.artifacts_off.contains(cat);
                        let resp = half[i / per].checkbox(&mut on, format!("{cat} ({})", fmt::thousands(*n as u64)));
                        if resp.changed() {
                            if on {
                                self.filter.artifacts_off.retain(|c| c != cat);
                            } else {
                                self.filter.artifacts_off.push(cat.clone());
                            }
                        }
                        resp.context_menu(|ui| {
                            if !crate::artifact_info::menu(ui, cat) {
                                ui.label(RichText::new("No definition for this category").weak());
                            }
                        });
                    }
                });

                cols[2].label(RichText::new("EVENTS, EMAIL AND OTHER").strong().small());
                cols[2].checkbox(&mut self.filter.events, format!("Windows events ({})", fmt::thousands(s.events as u64)));
                cols[2].checkbox(&mut self.filter.email, format!("Email ({})", fmt::thousands(s.email as u64))).on_hover_text("Messages read from mail files (Email tab), placed at their Date header");
                cols[2].checkbox(&mut self.filter.keywords, format!("Keyword search hits ({})", fmt::thousands(s.keywords as u64))).on_hover_text("One row per hit, placed at the hit file's modified time. There can be very many, so this is off by default.");
                cols[2].checkbox(&mut self.filter.carved, format!("Carved files ({})", fmt::thousands(s.carved as u64))).on_hover_text("Placed at the moment HFS carved them: carved files carry no times of their own. Off by default.");
                if !s.imports.is_empty() {
                    cols[2].add_space(4.0);
                    cols[2].label(RichText::new("IMPORTED TOOL CSVs").strong().small());
                    for (id, name, rows) in &s.imports {
                        cols[2].horizontal(|ui| {
                            let mut on = !self.filter.imports_off.contains(id);
                            if ui.checkbox(&mut on, format!("{name} ({})", fmt::thousands(*rows as u64))).changed() {
                                if on {
                                    self.filter.imports_off.retain(|i| i != id);
                                } else {
                                    self.filter.imports_off.push(*id);
                                }
                            }
                            if ui.small_button("Remove").on_hover_text("Take this CSV out of the case's Timeline (the CSV file itself is not touched)").clicked() {
                                self.confirm_import = Some(*id);
                            }
                        });
                        if self.confirm_import == Some(*id) {
                            cols[2].horizontal(|ui| {
                                ui.colored_label(WARN, "Remove its rows from the case?");
                                if ui.small_button("Yes, remove").clicked() {
                                    removed_import = Some(*id);
                                }
                                if ui.small_button("Keep").clicked() {
                                    self.confirm_import = None;
                                }
                            });
                        }
                    }
                }
                cols[2].add_space(8.0);
                cols[2].label(RichText::new("Each choice adds one row per timestamp. A file with created, modified and accessed times shows up three times, once per time, with the time type in the Source column. Tool CSVs are added from the Tool Results tab (Add to Timeline...) and belong to no volume.").weak().small());
            });
        })
        .header_response
        .on_hover_text(summary.clone());
        if let Some(id) = removed_import {
            self.confirm_import = None;
            match hfs_case::Case::open(case).and_then(|mut c| c.delete_timeline_import(id)) {
                Ok(n) => {
                    self.filter_note = format!("{} imported row(s) removed from the Timeline", fmt::thousands(n as u64));
                    self.filter.imports_off.retain(|i| *i != id);
                    self.invalidate();
                }
                Err(e) => self.filter_note = format!("could not remove the import: {e}"),
            }
        }
        ui.label(RichText::new(format!("From: {summary}")).weak().small());
    }

    /// Saved filters, a time range relative to the data, grouping of the list and export of the bookmarked rows.
    fn more_section(&mut self, ui: &mut egui::Ui, case: &Path) {
        if !self.saved_loaded {
            self.saved = hfs_case::Case::open(case).and_then(|c| c.timeline_filters()).unwrap_or_default();
            self.saved_loaded = true;
        }
        let mut now_on = Vec::new();
        if self.group_by != GroupBy::None {
            now_on.push(format!("grouped by {}", GROUP_CHOICES.iter().find(|g| g.0 == self.group_by).map_or("", |g| g.1).to_lowercase()));
        }
        if let Some(r) = &self.rel_active {
            now_on.push(rel_text(r));
        }
        let title = if now_on.is_empty() { "Saved filters, relative time, grouping and export".to_string() } else { format!("Saved filters, relative time, grouping and export ({})", now_on.join("; ")) };
        egui::CollapsingHeader::new(RichText::new(title).strong()).open(self.more_open.take()).show(ui, |ui| {
            self.saved_bar(ui, case);
            self.relative_bar(ui, case);
            self.view_bar(ui, case);
        });
        if !self.filter_note.is_empty() {
            ui.label(RichText::new(&self.filter_note).color(GOLD).small());
        }
    }

    /// The filter as it is, saved in the case under a name, and the saved ones to apply or delete.
    fn saved_bar(&mut self, ui: &mut egui::Ui, case: &Path) {
        let mut apply: Option<usize> = None;
        let mut delete: Option<String> = None;
        let mut save = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("SAVED FILTERS").strong().small());
            egui::ComboBox::from_id_salt("tl_saved").selected_text(if self.saved.is_empty() { "none saved yet" } else { "apply one..." }).width(170.0).show_ui(ui, |ui| {
                for (i, (name, _)) in self.saved.iter().enumerate() {
                    if ui.selectable_label(false, name).clicked() {
                        apply = Some(i);
                    }
                }
            });
            ui.menu_button("Delete...", |ui| {
                if self.saved.is_empty() {
                    ui.label(RichText::new("nothing saved").weak());
                }
                for (name, _) in &self.saved {
                    if ui.button(name).on_hover_text("Delete this saved filter").clicked() {
                        delete = Some(name.clone());
                        ui.close();
                    }
                }
            });
            ui.add(egui::TextEdit::singleline(&mut self.save_name).hint_text("name for the current filter").desired_width(200.0));
            save = ui.add_enabled(!self.save_name.trim().is_empty(), egui::Button::new("Save current filter")).on_hover_text("Saves the volume, text, categories, sources, date range (or relative range) in this case; a filter with the same name is replaced").clicked();
        });
        if save {
            let json = tl_work::settings_to_json(&self.filter, &self.sources.imports, self.rel_active.as_ref());
            let name = self.save_name.trim().to_string();
            match hfs_case::Case::open(case).and_then(|mut c| c.save_timeline_filter(&name, &json).and_then(|_| c.timeline_filters())) {
                Ok(list) => {
                    self.saved = list;
                    self.filter_note = format!("filter \"{name}\" saved");
                }
                Err(e) => self.filter_note = format!("could not save the filter: {e}"),
            }
        }
        if let Some(name) = delete {
            match hfs_case::Case::open(case).and_then(|mut c| c.delete_timeline_filter(&name).and_then(|_| c.timeline_filters())) {
                Ok(list) => {
                    self.saved = list;
                    self.filter_note = format!("filter \"{name}\" deleted");
                }
                Err(e) => self.filter_note = format!("could not delete the filter: {e}"),
            }
        }
        if let Some(i) = apply {
            self.apply_saved(i);
        }
    }

    /// Make a saved filter the current one. A relative range is worked out once the data's span has been read.
    fn apply_saved(&mut self, i: usize) {
        let Some((name, json)) = self.saved.get(i).cloned() else { return };
        match tl_work::settings_from_json(&json, &self.sources.imports) {
            Some((f, rel)) => {
                self.filter = f;
                self.text_box = self.filter.text.clone();
                self.window = None;
                self.auto_bucket = true;
                self.rel_active = None;
                self.pending_rel = rel;
                self.hist_for = None;
                self.loaded = false;
                self.filter_note = format!("filter \"{name}\" applied");
            }
            None => self.filter_note = format!("filter \"{name}\" could not be read"),
        }
    }

    /// "Show the 7 days before the newest event": a range measured from the data, a row or the clock.
    fn relative_bar(&mut self, ui: &mut egui::Ui, case: &Path) {
        let selected = self.sel.and_then(|i| self.rows.get(i)).map(|r| r.time);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        let mut go: Option<Rel> = None;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("RELATIVE TIME").strong().small());
            ui.label("Show the");
            ui.add(egui::TextEdit::singleline(&mut self.rel_n).desired_width(40.0));
            egui::ComboBox::from_id_salt("tl_rel_unit").selected_text(REL_UNITS[self.rel.unit].0).width(80.0).show_ui(ui, |ui| {
                for (i, (label, _)) in REL_UNITS.iter().enumerate() {
                    ui.selectable_value(&mut self.rel.unit, i, *label);
                }
            });
            egui::ComboBox::from_id_salt("tl_rel_dir").selected_text(if self.rel.before { "before" } else { "after" }).width(70.0).show_ui(ui, |ui| {
                ui.selectable_value(&mut self.rel.before, true, "before");
                ui.selectable_value(&mut self.rel.before, false, "after");
            });
            egui::ComboBox::from_id_salt("tl_rel_anchor").selected_text(REL_ANCHORS[self.rel.anchor]).width(140.0).show_ui(ui, |ui| {
                for (i, label) in REL_ANCHORS.iter().enumerate() {
                    ui.selectable_value(&mut self.rel.anchor, i, *label);
                }
            });
            self.rel.n = self.rel_n.trim().parse::<i64>().unwrap_or(0).max(0);
            let rel = Rel { n: self.rel.n.max(1), ..self.rel.clone() };
            let range = (self.rel.n > 0).then(|| tl_work::resolve_rel(&rel, self.span, selected, now)).flatten();
            let tip = match range {
                Some((a, b)) => format!("{} - {} (UTC)", fmt::time(Some(a)), fmt::time(Some(b))),
                None if self.rel.n == 0 => "Type a whole number above 0".to_string(),
                None if self.rel.anchor == 2 => "Click a row first".to_string(),
                None => "There is nothing in the timeline to measure from".to_string(),
            };
            if ui.add_enabled(range.is_some(), egui::Button::new("Show")).on_hover_text(tip).clicked() {
                go = Some(rel);
            }
            ui.label(RichText::new("quick:").weak().small());
            for (label, n, unit) in [("1 hour", 1, 1), ("1 day", 1, 2), ("7 days", 7, 2), ("30 days", 30, 2), ("1 year", 1, 5)] {
                if ui.add_enabled(self.span.is_some(), egui::Button::new(label).small()).on_hover_text("before the newest event").clicked() {
                    go = Some(Rel { before: true, n, unit, anchor: 0 });
                }
            }
        });
        if let Some(rel) = go {
            if let Some((a, b)) = tl_work::resolve_rel(&rel, self.span, selected, now) {
                self.set_range(case, a, b);
                // Measured from the selected row it is an ordinary range; from the data or the clock it is kept as a relative one.
                self.rel_active = (rel.anchor != 2).then_some(rel);
            }
        }
    }

    /// Grouping of the list and the export of what is bookmarked.
    fn view_bar(&mut self, ui: &mut egui::Ui, case: &Path) {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("GROUP THE LIST BY").strong().small());
            let label = GROUP_CHOICES.iter().find(|g| g.0 == self.group_by).map_or("", |g| g.1);
            egui::ComboBox::from_id_salt("tl_group").selected_text(label).width(130.0).show_ui(ui, |ui| {
                for (g, name) in GROUP_CHOICES {
                    if ui.selectable_label(self.group_by == g, name).clicked() && self.group_by != g {
                        self.group_by = g;
                        self.open_groups.clear();
                        self.open_all = false;
                        self.layout_rev += 1;
                    }
                }
            });
            if self.group_by != GroupBy::None {
                if ui.small_button("Expand all").clicked() {
                    self.open_all = true;
                    self.layout_rev += 1;
                }
                if ui.small_button("Collapse all").clicked() {
                    self.open_all = false;
                    self.open_groups.clear();
                    self.layout_rev += 1;
                }
                ui.label(RichText::new("click a group's line to open or close it").weak().small());
            }
            ui.add_space(16.0);
            if ui.button("Export bookmarked rows...").on_hover_text("Write only the bookmarked timeline rows to a CSV, in time order, with their folder and comment").clicked() {
                if let Some(p) = rfd::FileDialog::new().set_title("Save the bookmarked timeline rows as CSV").set_file_name("timeline-bookmarks.csv").add_filter("CSV", &["csv"]).save_file() {
                    // The dialog has already asked about replacing a file.
                    let _ = std::fs::remove_file(&p);
                    self.filter_note = match hfs_case::Case::open(case).and_then(|c| c.export_bookmarked_timeline(&p)) {
                        Ok(n) => format!("{n} bookmarked row(s) written to {}", p.display()),
                        Err(e) => format!("could not export: {e}"),
                    };
                }
            }
        });
    }

    fn graph(&mut self, ui: &mut egui::Ui, case: &Path) {
        let height = 150.0;
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height + 40.0), Sense::click_and_drag());
        let plot = Rect::from_min_size(rect.min, Vec2::new(rect.width(), height));
        let strip = Rect::from_min_size(Pos2::new(plot.left(), plot.bottom() + 22.0), Vec2::new(plot.width(), 14.0));
        let painter = ui.painter_at(rect);
        painter.rect_filled(plot, 2.0, ui.visuals().extreme_bg_color);
        let (vs, ve) = self.window.unwrap_or_else(|| self.full_window());
        let per_sec = plot.width() as f64 / (ve - vs).max(1) as f64;
        let x = |t: i64| plot.left() + ((t - vs) as f64 * per_sec) as f32;
        let time_at = |px: f32| vs + ((px - plot.left()) as f64 / per_sec) as i64;

        // Interaction: drag across the bars to choose a range, Shift+drag (or right/middle button) to move the view,
        // scroll to zoom around the pointer, double-click to see everything.
        let pan = resp.dragged_by(egui::PointerButton::Secondary) || resp.dragged_by(egui::PointerButton::Middle) || (resp.dragged_by(egui::PointerButton::Primary) && ui.input(|i| i.modifiers.shift));
        if pan {
            let dt = (-resp.drag_delta().x as f64 / per_sec) as i64;
            if dt != 0 {
                let w = ve - vs;
                self.set_window(vs + dt, vs + dt + w);
            }
        } else if resp.dragged_by(egui::PointerButton::Primary) {
            if resp.drag_started() {
                self.drag_anchor = ui.input(|i| i.pointer.press_origin()).filter(|p| plot.contains(*p)).map(|p| time_at(p.x));
            }
            if let (Some(anchor), Some(p)) = (self.drag_anchor, resp.interact_pointer_pos()) {
                self.drag_range = Some(edit_range(RangeEdit::New(anchor), (anchor, anchor), time_at(p.x.clamp(plot.left(), plot.right())), 0));
            }
        }
        if resp.drag_stopped() {
            let long_enough = self.drag_range.is_some_and(|(a, b)| ((b - a) as f64 * per_sec) >= 4.0);
            if self.drag_anchor.take().is_some() && !long_enough {
                self.drag_range = None;
            }
        }

        // The chosen range, with handles: grips on its two edges and a bar underneath that moves the whole range.
        let current = self.drag_range.or_else(|| match (self.filter.from, self.filter.to) {
            (None, None) => None,
            (a, b) => Some((a.unwrap_or(vs), b.unwrap_or(ve))),
        });
        if let Some((a, b)) = current {
            let (xa, xb) = (x(a).clamp(plot.left(), plot.right()), x(b).clamp(plot.left(), plot.right()));
            let id = ui.scope_id().with("tl_range");
            let grab = |r: Rect, name: &str, cursor: egui::CursorIcon| ui.interact(r, id.with(name), Sense::drag()).on_hover_cursor(cursor);
            let edge = |px: f32| Rect::from_center_size(Pos2::new(px, plot.center().y), Vec2::new(8.0, plot.height()));
            let grip = |px: f32| Rect::from_center_size(Pos2::new(px, strip.center().y), Vec2::new(8.0, strip.height()));
            let left_a = grab(edge(xa), "ea", egui::CursorIcon::ResizeHorizontal);
            let right_a = grab(edge(xb), "eb", egui::CursorIcon::ResizeHorizontal);
            let left_b = grab(grip(xa), "ga", egui::CursorIcon::ResizeHorizontal);
            let right_b = grab(grip(xb), "gb", egui::CursorIcon::ResizeHorizontal);
            let body = grab(Rect::from_min_max(Pos2::new(xa + 4.0, strip.top()), Pos2::new((xb - 4.0).max(xa + 4.0), strip.bottom())), "body", egui::CursorIcon::Grab);
            let handles = [(&left_a, RangeEdit::Start), (&left_b, RangeEdit::Start), (&right_a, RangeEdit::End), (&right_b, RangeEdit::End), (&body, RangeEdit::Move)];
            for (r, edit) in handles {
                if r.dragged() {
                    if let Some(p) = r.interact_pointer_pos() {
                        let base = self.drag_range.unwrap_or((a, b));
                        let delta = (r.drag_delta().x as f64 / per_sec) as i64;
                        self.drag_range = Some(edit_range(edit, base, time_at(p.x), delta));
                    }
                }
                if r.drag_stopped() {
                    self.pending_commit = true;
                }
            }
        }
        if resp.drag_stopped() && self.drag_range.is_some() {
            self.pending_commit = true;
        }
        if self.pending_commit {
            self.pending_commit = false;
            if let Some((a, b)) = self.drag_range.take() {
                self.filter.from = Some(a);
                self.filter.to = Some(b);
                self.hist_for = None;
                self.reload_rows(case);
            }
        }
        if resp.hovered() {
            let scroll = ui.input(|i| i.smooth_scroll_delta.y);
            if scroll != 0.0 {
                let f = 0.9f64.powf(f64::from(scroll) / 40.0);
                let at = resp.hover_pos().map_or((vs + ve) / 2, |p| vs + ((p.x - plot.left()) as f64 / per_sec) as i64);
                self.set_window(at - ((at - vs) as f64 * f) as i64, at + ((ve - at) as f64 * f) as i64);
            }
        }
        if resp.double_clicked() {
            let (a, b) = self.full_window();
            self.window = Some((a, b));
            self.auto_bucket = true;
            self.pick_bucket();
            self.hist_for = None;
        }

        // Draw the chosen range: a tinted band over the bars, grips on its edges, and the move bar underneath.
        let blue = Color32::from_rgb(70, 130, 220);
        painter.rect_filled(strip, 3.0, ui.visuals().faint_bg_color);
        if let Some((a, b)) = current {
            let (xa, xb) = (x(a).clamp(plot.left(), plot.right()), x(b).clamp(plot.left(), plot.right()));
            painter.rect_filled(Rect::from_min_max(Pos2::new(xa, plot.top()), Pos2::new(xb, plot.bottom())), 0.0, Color32::from_rgba_unmultiplied(70, 130, 220, 40));
            painter.rect_filled(Rect::from_min_max(Pos2::new(xa, strip.top()), Pos2::new(xb.max(xa + 1.0), strip.bottom())), 3.0, blue.gamma_multiply(0.45));
            for px in [xa, xb] {
                painter.line_segment([Pos2::new(px, plot.top()), Pos2::new(px, plot.bottom())], Stroke::new(2.0, blue));
                painter.rect_filled(Rect::from_center_size(Pos2::new(px, strip.center().y), Vec2::new(6.0, strip.height())), 2.0, blue);
            }
            if self.drag_range.is_some() {
                let label = format!("{}  to  {}  ({})", date_time(a), date_time(b), span_text(b - a));
                let galley = painter.layout_no_wrap(label, FontId::proportional(11.5), Color32::WHITE);
                let pos = Pos2::new(((xa + xb) / 2.0 - galley.size().x / 2.0).clamp(plot.left() + 2.0, (plot.right() - galley.size().x - 2.0).max(plot.left())), plot.top() + 18.0);
                painter.rect_filled(Rect::from_min_size(pos - Vec2::splat(2.0), galley.size() + Vec2::splat(4.0)), 3.0, Color32::from_black_alpha(190));
                painter.galley(pos, galley, Color32::WHITE);
            }
        } else {
            painter.text(strip.center(), Align2::CENTER_CENTER, "drag across the bars to choose a range  -  Shift+drag moves the view  -  scroll zooms", FontId::proportional(10.5), ui.visuals().weak_text_color());
        }

        // Bars: height by the square root of the count (a day with 100,000 file times must not hide the others).
        let bucket_secs = self.bucket.seconds();
        let visible: Vec<&(i64, [i64; tl_data::NG])> = self.hist.iter().filter(|(t, _)| *t + bucket_secs >= vs && *t <= ve).collect();
        let max = visible.iter().map(|(_, c)| c.iter().sum::<i64>()).max().unwrap_or(1).max(1) as f64;
        let scale = |n: i64| (n as f64 / max).sqrt() as f32 * (height - 14.0);
        let bar_w = ((bucket_secs as f64 * per_sec) as f32 - 1.0).max(1.0);
        for (t, counts) in &visible {
            let mut y = plot.bottom();
            let mut acc = 0;
            for (g, n) in counts.iter().enumerate() {
                if *n == 0 {
                    continue;
                }
                let top = plot.bottom() - scale(acc + n);
                let seg = Rect::from_min_max(Pos2::new(x(*t), top), Pos2::new(x(*t) + bar_w, y));
                painter.rect_filled(seg.intersect(plot), 0.0, COLORS[g]);
                y = top;
                acc += n;
            }
        }
        if visible.is_empty() {
            painter.text(plot.center(), Align2::CENTER_CENTER, "nothing in this part of the timeline", FontId::proportional(13.0), ui.visuals().weak_text_color());
        } else {
            painter.text(Pos2::new(plot.left() + 6.0, plot.top() + 3.0), Align2::LEFT_TOP, format!("tallest bar: {} events ({} shown per bar, height is a square root)", fmt::thousands(max as u64), self.bucket.label().to_lowercase().trim_end_matches('s')), FontId::proportional(10.5), ui.visuals().weak_text_color());
        }

        // Bookmarks: a gold marker at the top for each bookmarked row in view.
        let marker_x: Vec<(f32, &String)> = self.marks.points.iter().filter(|(t, _)| *t >= vs && *t <= ve).map(|(t, n)| (x(*t), n)).collect();
        for (mx, _) in &marker_x {
            painter.add(egui::Shape::convex_polygon(vec![Pos2::new(mx - 4.5, plot.top()), Pos2::new(mx + 4.5, plot.top()), Pos2::new(*mx, plot.top() + 8.0)], GOLD, Stroke::NONE));
            painter.line_segment([Pos2::new(*mx, plot.top() + 8.0), Pos2::new(*mx, plot.bottom())], Stroke::new(1.0, GOLD.gamma_multiply(0.35)));
        }

        // Axis.
        for (t, label) in ticks(vs, ve) {
            let tx = x(t);
            painter.line_segment([Pos2::new(tx, plot.bottom()), Pos2::new(tx, plot.bottom() + 4.0)], Stroke::new(1.0, ui.visuals().weak_text_color()));
            painter.text(Pos2::new(tx, plot.bottom() + 5.0), Align2::CENTER_TOP, label, FontId::proportional(10.5), ui.visuals().weak_text_color());
        }

        // Hover: the date and the counts of the bar under the pointer; click starts the list at that bar.
        if let Some(p) = resp.hover_pos().filter(|p| plot.contains(*p)) {
            let t = vs + ((p.x - plot.left()) as f64 / per_sec) as i64;
            painter.line_segment([Pos2::new(p.x, plot.top()), Pos2::new(p.x, plot.bottom())], Stroke::new(1.0, Color32::from_gray(150)));
            if let Some((bt, counts)) = self.hist.iter().find(|(bt, _)| t >= *bt && t < *bt + bucket_secs).copied() {
                let total: i64 = counts.iter().sum();
                resp.clone().on_hover_ui_at_pointer(|ui| {
                    ui.label(RichText::new(format!("{}  -  {} events", date_time(bt), fmt::thousands(total as u64))).strong());
                    for (g, n) in counts.iter().enumerate().filter(|(_, n)| **n > 0) {
                        ui.label(RichText::new(format!("{}: {}", GROUPS[g], fmt::thousands(*n as u64))).color(COLORS[g]));
                    }
                    for (_, name) in marker_x.iter().filter(|(mx, _)| (mx - p.x).abs() < 6.0).take(5) {
                        ui.label(RichText::new(format!("Bookmarked: {name}")).color(GOLD));
                    }
                    ui.label(RichText::new("Click to start the list here").weak().small());
                });
                if resp.clicked() {
                    self.filter.from = Some(bt);
                    self.reload_rows(case);
                }
            }
        }
    }

    fn table(&mut self, ui: &mut egui::Ui, case: &Path, zones: &HashMap<i64, Zone>) -> Option<(i64, String)> {
        let mut goto = None;
        let mut clicked = None;
        let mut menu_tool: Option<(i64, String, Vec<String>, bool)> = None;
        let mut menu_dir = false;
        let mut menu_bookmark: Option<usize> = None;
        let mut toggle_group: Option<String> = None;
        let rows = &self.rows;
        let marks = &self.marks;
        let when = |r: &Row| zones.get(&r.volume_id).map(|z| z.format(r.time)).unwrap_or_else(|| fmt::time(Some(r.time)));
        let zone = |r: &Row| zones.get(&r.volume_id).map_or_else(|| "UTC".to_string(), |z| z.abbreviation(r.time));
        {
            let text = |i: usize, c: usize| -> String {
                let r = &rows[i];
                match c {
                    0 => if marked(marks, r) { "\u{2605}".to_string() } else { String::new() },
                    1 => when(r),
                    2 => zone(r),
                    3 => GROUPS[r.group].to_string(),
                    4 => r.source.clone(),
                    _ => r.name.clone(),
                }
            };
            let key = |i: usize, c: usize| -> Key {
                match c {
                    1 => Key::Num(rows[i].time as f64),
                    _ => Key::text(&text(i, c)),
                }
            };
            self.table.update(rows.len(), &text, &key, None);
            self.table.status(ui, rows.len(), "timeline", &HEADERS, &text);
        }
        if let Some((_, name, _)) = &self.pinned {
            let mut clear = false;
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!(" {} ", name)).color(Color32::BLACK).background_color(YELLOW));
                ui.label(RichText::new("is the row you came from, kept in yellow.").weak());
                clear = ui.small_button("Clear highlight").clicked();
            });
            if clear {
                self.pinned = None;
            }
        }
        let grouped = self.group_by != GroupBy::None;
        // A bookmark was opened: select its row once the list holds it (and open its group when the list is grouped).
        if !self.rows.is_empty() && !self.loading_rows {
            if let Some((t, name)) = self.pending_focus.take() {
                let pos = self.table.visible.iter().position(|&i| self.rows[i].time == t && self.rows[i].name == name).or_else(|| self.table.visible.iter().position(|&i| self.rows[i].time == t));
                if let Some(v) = pos {
                    let i = self.table.visible[v];
                    self.multi = BTreeSet::from([i]);
                    self.anchor = Some(i);
                    self.sel = Some(i);
                    self.detail = Some((i, tl_data::detail(case, &self.rows[i])));
                    self.scroll_to = Some(i);
                    if grouped && !self.open_all && self.open_groups.insert(self.group_by.key(&self.rows[i])) {
                        self.layout_rev += 1;
                    }
                }
            }
            // HFS_GUI_TLAROUND: select a row, then narrow the list around it.
            if let Some((n, secs)) = self.auto_around.take() {
                if let Some(&i) = self.table.visible.get(n) {
                    let (time, name) = (self.rows[i].time, self.rows[i].name.clone());
                    self.show_around(case, time, &name, time - secs, time + secs);
                    ui.ctx().request_repaint();
                }
            }
            // HFS_GUI_TLBOOKMARK: tick rows of the list and bookmark them on the next draw.
            if let Some((idx, folder, comment)) = self.auto_bookmark.take() {
                self.multi = idx.iter().filter_map(|&n| self.table.visible.get(n).copied()).collect();
                self.sel = self.multi.iter().next().copied();
                self.folder = folder;
                self.comment = comment;
                self.bookmark_now = true;
                ui.ctx().request_repaint();
            }
        }
        // The grouped layout is rebuilt only when the rows, their order or the open groups changed.
        if grouped {
            let key = (self.table.view.rev, self.rows.len(), self.rows_rev, self.group_by, self.layout_rev);
            if self.layout.as_ref().map(|l| l.0) != Some(key) {
                let (open_all, open) = (self.open_all, &self.open_groups);
                let (heads, items) = tl_work::build_groups(&self.rows, &self.table.visible, self.group_by, &|k: &str| open_all || open.contains(k));
                self.layout = Some((key, heads, items));
            }
        }
        let empty: (Vec<GroupHead>, Vec<Item>) = (Vec::new(), Vec::new());
        let (heads, items) = match (&self.layout, grouped) {
            (Some((_, h, i)), true) => (h, i),
            _ => (&empty.0, &empty.1),
        };
        let rows = &self.rows;
        let marks = &self.marks;
        let multi = &self.multi;
        let pinned = &self.pinned;
        let (open_all, open_groups) = (self.open_all, &self.open_groups);
        // Where to scroll to, as a line of what is drawn.
        let scroll_to = self.scroll_to.take().and_then(|pos| if grouped { items.iter().position(|i| *i == Item::Row(pos)) } else { self.table.visible.iter().position(|&p| p == pos) });
        let TableState { view, visible, .. } = &mut self.table;
        let specs = [
            Column::exact(22.0),
            Column::initial(160.0).at_least(60.0),
            Column::initial(46.0).at_least(30.0),
            Column::initial(130.0).at_least(60.0),
            Column::initial(150.0).at_least(60.0).clip(true),
            Column::remainder().at_least(100.0).clip(true),
        ];
        let shown_cols = view.shown();
        let mut builder = TableBuilder::new(ui).striped(true).resizable(true).sense(Sense::click());
        if let Some(v) = scroll_to {
            builder = builder.scroll_to_row(v, Some(egui::Align::Center));
        }
        let header_titles: Vec<&str> = HEADERS.iter().enumerate().map(|(i, t)| if i == 0 { "" } else { *t }).collect();
        let mut chooser_titles: Vec<&str> = HEADERS.to_vec();
        chooser_titles[0] = "Bookmark star";
        view.fixed_titles(&chooser_titles);
        let lines = if grouped { items.len() } else { visible.len() };
        view.add_columns(builder, &specs)
            .header(22.0, |mut h| view.header_cells(&mut h, &header_titles))
            .body(|body| {
                body.rows(20.0, lines, |mut row| {
                    let item = if grouped { items[row.index()] } else { Item::Row(visible[row.index()]) };
                    let pos = match item {
                        Item::Row(p) => p,
                        Item::Head(g) => {
                            // A group's line: an arrow, when it starts, how many rows, and its name with when it ends.
                            let h = &heads[g];
                            let open = open_all || open_groups.contains(&h.key);
                            row.set_selected(false);
                            let mut cells = crate::columns::Cells::new();
                            cells.col(move |ui| {
                                ui.label(RichText::new(if open { "\u{25BE}" } else { "\u{25B8}" }).strong());
                            });
                            cells.col(move |ui| {
                                ui.label(RichText::new(fmt::time(Some(h.first))).weak());
                            });
                            cells.col(|_ui| {});
                            cells.col(move |ui| {
                                ui.label(RichText::new(format!("{} row{}", fmt::thousands(h.count as u64), if h.count == 1 { "" } else { "s" })).strong());
                            });
                            cells.col(|_ui| {});
                            cells.col(move |ui| {
                                let tail = if h.last > h.first { format!("   (until {})", fmt::time(Some(h.last))) } else { String::new() };
                                ui.label(RichText::new(format!("{}{tail}", h.key)).strong());
                            });
                            cells.flush(&mut row, &shown_cols);
                            if row.response().clicked() {
                                toggle_group = Some(h.key.clone());
                            }
                            return;
                        }
                    };
                    let r = &rows[pos];
                    row.set_selected(multi.contains(&pos));
                    let yellow = pinned.as_ref().is_some_and(|(t, n, src)| r.time == *t && r.name == *n && (src.is_empty() || r.source == *src));
                    let mut cells = crate::columns::Cells::new();
                    cells.col(|ui| {
                        if yellow {
                            paint_yellow(ui);
                        }
                        if marked(marks, r) {
                            star(ui, 13.0, GOLD).on_hover_text("Bookmarked");
                        }
                    });
                    cells.col(|ui| {
                        if yellow {
                            paint_yellow(ui);
                            ui.label(RichText::new(when(r)).color(Color32::BLACK));
                        } else {
                            ui.label(when(r));
                        }
                    });
                    cells.col(|ui| {
                        if yellow {
                            paint_yellow(ui);
                            ui.label(RichText::new(zone(r)).color(Color32::BLACK));
                        } else {
                            ui.label(zone(r));
                        }
                    });
                    cells.col(|ui| {
                        if yellow {
                            paint_yellow(ui);
                        }
                        ui.label(RichText::new(format!(" {} ", GROUPS[r.group])).color(Color32::WHITE).background_color(COLORS[r.group]).small());
                    });
                    cells.col(|ui| {
                        if yellow {
                            paint_yellow(ui);
                            ui.label(RichText::new(&r.source).color(Color32::BLACK));
                        } else {
                            ui.label(&r.source);
                        }
                    });
                    cells.col(|ui| {
                        if yellow {
                            paint_yellow(ui);
                        }
                        let t = RichText::new(format!("{}{}", r.name, if r.is_dir { "/" } else { "" }));
                        let t = if yellow { t.color(Color32::BLACK).strong() } else { t };
                        let l = ui.label(if r.deleted && !yellow { t.color(DELETED) } else { t });
                        if !r.detail.is_empty() {
                            l.on_hover_text(&r.detail);
                        }
                    });
                    cells.flush(&mut row, &shown_cols);
                    let resp = row.response();
                    if resp.clicked() {
                        clicked = Some(pos);
                    }
                    // File, change-journal and keyword-hit rows name a file by its path in the volume.
                    let is_file = matches!(r.origin, 'f' | 'j' | 'k');
                    if resp.double_clicked() && is_file {
                        goto = Some((r.volume_id, r.name.clone()));
                    }
                    resp.context_menu(|ui| {
                        if ui.add_enabled(is_file, egui::Button::new("Go to file in File System")).on_hover_text(if is_file { "Show this file in the File System tab" } else { "Only file, journal and keyword-hit rows name a file" }).clicked() {
                            goto = Some((r.volume_id, r.name.clone()));
                            ui.close();
                        }
                        if ui.button("Bookmark this row").on_hover_text("Bookmark the selected rows (this row when it is not selected); the same as Ctrl+B").clicked() {
                            menu_bookmark = Some(pos);
                            ui.close();
                        }
                        ui.separator();
                        if is_file {
                            // The selected file rows of this volume when this row is one of them, otherwise just this row.
                            let chosen: Vec<&Row> = if multi.contains(&pos) { multi.iter().filter_map(|&i| rows.get(i)).filter(|x| matches!(x.origin, 'f' | 'j' | 'k') && x.volume_id == r.volume_id).collect() } else { vec![r] };
                            let kinds: Vec<(String, bool)> = chosen.iter().map(|x| (x.name.to_lowercase(), x.is_dir)).collect();
                            match crate::toolmenu::menus(ui, &kinds) {
                                Some(crate::toolmenu::Pick::Run { tool, window }) => menu_tool = Some((r.volume_id, tool, chosen.iter().map(|x| x.name.clone()).collect(), window)),
                                Some(crate::toolmenu::Pick::ChooseDir) => menu_dir = true,
                                None => {}
                            }
                        } else {
                            ui.add_enabled(false, egui::Button::new("Open with / Send to (file rows only)"));
                        }
                    });
                });
            });
        if let Some(g) = toggle_group {
            // Opening or closing one group. When everything was open, "closed" means: open all the others.
            if self.open_all {
                self.open_all = false;
                self.open_groups = self.layout.as_ref().map(|l| l.1.iter().map(|h| h.key.clone()).filter(|k| *k != g).collect()).unwrap_or_default();
            } else if !self.open_groups.remove(&g) {
                self.open_groups.insert(g);
            }
            self.layout_rev += 1;
        }
        if let Some(n) = self.pending_select.take() {
            clicked = self.table.visible.get(n).copied();
        }
        if menu_tool.is_some() {
            self.tool_out = menu_tool;
        }
        if menu_dir {
            self.pick_dir = true;
        }
        if let Some(pos) = menu_bookmark {
            if !self.multi.contains(&pos) {
                self.multi = BTreeSet::from([pos]);
                self.anchor = Some(pos);
                self.sel = Some(pos);
            }
            self.bookmark_now = true;
            ui.ctx().request_repaint();
        }
        if let Some(pos) = clicked {
            // Click selects one row, Ctrl adds or removes it, Shift takes everything from the anchor in the order shown.
            let mods = ui.input(|i| i.modifiers);
            if mods.shift && self.anchor.is_some() {
                // The rows in the order they are drawn: the grouped layout's rows, or the table's visible rows.
                let vis: Vec<usize> = match (&self.layout, grouped) {
                    (Some(l), true) => l.2.iter().filter_map(|i| if let Item::Row(p) = i { Some(*p) } else { None }).collect(),
                    _ => self.table.visible.clone(),
                };
                let a = self.anchor.and_then(|x| vis.iter().position(|&v| v == x));
                let b = vis.iter().position(|&v| v == pos);
                if let (Some(a), Some(b)) = (a, b) {
                    if !mods.command {
                        self.multi.clear();
                    }
                    self.multi.extend(vis[a.min(b)..=a.max(b)].iter().copied());
                }
            } else if mods.command {
                if !self.multi.remove(&pos) {
                    self.multi.insert(pos);
                }
                self.anchor = Some(pos);
            } else {
                self.multi = BTreeSet::from([pos]);
                self.anchor = Some(pos);
            }
            self.sel = Some(pos);
            let row = &self.rows[pos];
            self.detail = Some((pos, tl_data::detail(case, row)));
        }
        goto
    }

    fn details_panel(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        match &self.detail {
            None => {
                ui.label(RichText::new("DETAILS").strong());
                ui.label(RichText::new("Select a row to see what it is, where it came from and which evidence item holds it.").weak());
            }
            Some((_, Err(e))) => {
                ui.colored_label(WARN, e);
            }
            Some((pos, Ok(d))) => {
                if self.multi.len() > 1 {
                    ui.label(RichText::new(format!("{} rows selected; showing the one clicked last", self.multi.len())).weak().small());
                }
                if let Some(r) = self.rows.get(*pos) {
                    ui.label(RichText::new(&d.title).heading());
                    ui.label(RichText::new(format!(" {} ", GROUPS[r.group])).color(Color32::WHITE).background_color(COLORS[r.group]).small());
                }
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (name, items) in &d.sections {
                        ui.add_space(8.0);
                        ui.label(RichText::new(name).strong().small());
                        ui.separator();
                        for (k, v) in items {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(format!("{k}:")).weak());
                                ui.add(egui::Label::new(v.as_str()).selectable(true));
                            });
                        }
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::days_from_civil;

    fn day(y: i64, m: u32, d: u32) -> i64 {
        days_from_civil(y, m, d) * 86_400
    }

    #[test]
    fn dragging_the_range_handles() {
        let base = (1_000, 2_000);
        assert_eq!(edit_range(RangeEdit::New(5_000), base, 4_000, 0), (4_000, 5_000), "dragging leftwards still gives start < end");
        assert_eq!(edit_range(RangeEdit::New(5_000), base, 6_000, 0), (5_000, 6_000));
        assert_eq!(edit_range(RangeEdit::Start, base, 1_500, 0), (1_500, 2_000));
        assert_eq!(edit_range(RangeEdit::Start, base, 9_000, 0), (1_999, 2_000), "the start handle stops at the end handle");
        assert_eq!(edit_range(RangeEdit::End, base, 500, 0), (1_000, 1_001), "the end handle stops at the start handle");
        assert_eq!(edit_range(RangeEdit::End, base, 3_000, 0), (1_000, 3_000));
        assert_eq!(edit_range(RangeEdit::Move, base, 0, -300), (700, 1_700), "moving keeps the length");
    }

    #[test]
    fn span_in_words() {
        assert_eq!(span_text(30), "30 s");
        assert_eq!(span_text(2_700), "45 min 0 s");
        assert_eq!(span_text(3_600 * 5 + 120), "5 h 2 min");
        assert_eq!(span_text(86_400 * 2 + 3_600 * 3), "2 d 3 h");
    }

    #[test]
    fn around_ranges() {
        assert_eq!(around_range(1_000_000, "15", 1), Some((1_000_000 - 900, 1_000_000 + 900)));
        assert_eq!(around_range(1_000_000, " 2 ", 2), Some((1_000_000 - 7_200, 1_000_000 + 7_200)));
        assert_eq!(around_range(0, "1", 3), Some((-86_400, 86_400)));
        assert_eq!(around_range(5, "0", 1), None);
        assert_eq!(around_range(5, "-3", 1), None);
        assert_eq!(around_range(5, "abc", 1), None);
        assert_eq!(around_range(5, "", 1), None);
        assert_eq!(around_range(5, "15", 9), None);
    }

    #[test]
    fn axis_ticks_sit_on_calendar_boundaries() {
        // Decades: year labels at the 1st of January, a handful of them.
        let t = ticks(day(1977, 1, 7), day(2020, 10, 18));
        assert!((4..=12).contains(&t.len()), "{t:?}");
        assert!(t.iter().all(|(s, l)| *s == day(l.parse().unwrap(), 1, 1)), "{t:?}");
        assert!(t.windows(2).all(|w| w[0].0 < w[1].0));
        // A year: month starts.
        let t = ticks(day(2002, 1, 1), day(2003, 1, 1));
        assert!(t.len() >= 4, "{t:?}");
        assert!(t.iter().all(|(s, _)| calendar::civil_from_days(s / 86_400).2 == 1 && s % 86_400 == 0), "{t:?}");
        assert_eq!(t[0].1, "Jan 2002");
        // Two weeks: days at midnight.
        let t = ticks(day(2019, 11, 1), day(2019, 11, 15));
        assert!(t.len() >= 4 && t.iter().all(|(s, _)| s % 86_400 == 0), "{t:?}");
        assert!(t.windows(3).all(|w| w[1].0 - w[0].0 == w[2].0 - w[1].0), "even spacing: {t:?}");
        assert!(t[0].1.starts_with("Nov "));
        // One day: hours.
        let t = ticks(day(2019, 11, 5), day(2019, 11, 6));
        assert!(t.len() >= 4 && t.iter().all(|(s, _)| s % 3_600 == 0), "{t:?}");
        assert_eq!(t[0].1, "Nov 5");
        assert!(t[1].1.ends_with(":00"));
        // A one-second window does not loop or panic.
        assert!(ticks(100, 100).len() < 50);
    }

    fn row(origin: char, source: &str, name: &str) -> Row {
        Row { time: 5, group: 0, source: source.into(), name: name.into(), detail: String::new(), volume_id: 1, deleted: false, is_dir: false, origin, ref_id: 1 }
    }

    #[test]
    fn a_row_is_starred_when_it_or_its_whole_file_is_bookmarked() {
        let mut m = tl_data::Marks::default();
        let (modified, created, art) = (row('f', "Modified", "Users/a.txt"), row('f', "Created", "Users/a.txt"), row('a', "Autorun", "Users/a.txt"));
        assert!(!marked(&m, &modified));
        m.items.insert(modified.key());
        assert!(marked(&m, &modified) && !marked(&m, &created), "one time of the file");
        m.files.insert("1|Users/a.txt".into());
        assert!(marked(&m, &created), "a file bookmarked as a file stars all its times");
        assert!(!marked(&m, &art), "but not an artifact that happens to have the same name");
        assert!(!marked(&m, &Row { volume_id: 2, ..created.clone() }), "another volume is another file");
    }

    #[test]
    fn opening_a_bookmark_switches_its_source_on_and_shows_the_hour_around_it() {
        let mut tl = TimelineUi::new();
        tl.filter.file_times = [false; 4];
        tl.filter.journal = false;
        tl.filter.events = false;
        tl.filter.groups = [false; tl_data::NG];
        tl.filter.text = "something".into();
        tl.filter.artifacts_off = vec!["Jump List".into(), "Autorun".into()];
        tl.focus_time(10_000, "file", "File system", "Accessed", "x");
        assert_eq!(tl.pinned, Some((10_000, "x".to_string(), "Accessed".to_string())), "the row opened at is kept to be drawn in yellow");
        assert_eq!((tl.filter.file_times, tl.filter.groups[0]), ([false, false, true, false], true));
        assert_eq!((tl.filter.from, tl.filter.to), (Some(10_000 - 3_600), Some(10_000 + 3_600)));
        assert!(tl.filter.text.is_empty() && !tl.loaded && tl.pending_focus == Some((10_000, "x".to_string())));
        let (a, b) = tl.window.unwrap();
        assert!(a < 10_000 && b > 10_000 && b - a <= 12 * 3_600);
        tl.focus_time(10_000, "artifact", "File/folder opening", "Jump List", "y");
        assert_eq!(tl.filter.artifacts_off, ["Autorun"]);
        assert!(tl.filter.groups[2]);
        tl.focus_time(10_000, "journal", "File system", "Journal", "z");
        assert!(tl.filter.journal);
        tl.focus_time(10_000, "event", "Event log", "Provider 4624", "e");
        assert!(tl.filter.events && tl.filter.groups[8]);
    }

    #[test]
    fn showing_events_around_a_row_keeps_the_sources_and_narrows_the_range() {
        let (path, _, _) = crate::tl_data::tests::case_for_sources();
        let mut tl = TimelineUi::new();
        tl.filter.file_times = [true, true, false, false];
        tl.reload(&path);
        let all = tl.rows.len();
        let centre = tl.rows.iter().find(|r| r.origin == 'a').expect("an artifact row").clone();
        let (from, to) = around_range(centre.time, "1", 1).unwrap();
        tl.show_around(&path, centre.time, &centre.name, from, to);
        assert_eq!((tl.filter.from, tl.filter.to), (Some(from), Some(to)));
        assert_eq!(tl.filter.file_times, [true, true, false, false], "the sources are not touched");
        assert!(!tl.rows.is_empty() && tl.rows.len() <= all);
        assert!(tl.rows.iter().all(|r| (from..=to).contains(&r.time)));
        assert!(tl.rows.iter().any(|r| r.time == centre.time && r.name == centre.name), "the row itself stays");
        assert_eq!(tl.pending_focus, Some((centre.time, centre.name.clone())));
        let (a, b) = tl.window.unwrap();
        assert!(a < from && b > to, "the graph shows a little more than the range");
        // Back to everything.
        tl.view_all(&path);
        assert!(tl.filter.from.is_none() && tl.rows.len() == all);
    }

    #[test]
    fn nice_steps_round_up() {
        assert_eq!(nice_step(0.3, &[1, 2, 5]), 1);
        assert_eq!(nice_step(3.0, &[1, 2, 5]), 5);
        assert_eq!(nice_step(99.0, &[1, 2, 5]), 5);
    }

    #[test]
    fn opening_a_bookmark_of_the_newer_kinds_switches_them_on() {
        let mut tl = TimelineUi::new();
        tl.filter.email = false;
        tl.filter.keywords = false;
        tl.filter.carved = false;
        tl.filter.imports_off = vec![1, 2];
        tl.filter.groups = [false; tl_data::NG];
        tl.focus_time(10_000, "email", "Email", "Email", "Lunch");
        assert!(tl.filter.email && tl.filter.groups[10]);
        tl.focus_time(10_000, "keyword", "Keyword hit", "Keyword: x", "p");
        assert!(tl.filter.keywords && tl.filter.groups[12]);
        tl.focus_time(10_000, "carved", "Carved file", "Carved by HFS", "p");
        assert!(tl.filter.carved && tl.filter.groups[11]);
        tl.focus_time(10_000, "import", "Imported (tool CSV)", "AmCache", "evil.exe");
        assert!(tl.filter.imports_off.is_empty() && tl.filter.groups[13]);
        // A web artifact opens its own category.
        tl.focus_time(10_000, "artifact", "Web activity", "Web history", "u");
        assert!(tl.filter.groups[9]);
    }

    #[test]
    fn a_bare_moment_moves_the_window_but_leaves_the_sources_alone() {
        let mut tl = TimelineUi::new();
        tl.filter.groups = [false; tl_data::NG];
        tl.filter.groups[3] = true;
        tl.focus_time(50_000, "around", "Tool result", "PECmd - LastRun", "CMD.EXE");
        assert!(tl.filter.groups[3] && tl.filter.groups.iter().filter(|g| **g).count() == 1);
        assert_eq!((tl.filter.from, tl.filter.to), (Some(46_400), Some(53_600)));
        assert_eq!(tl.pending_focus, Some((50_000, "CMD.EXE".to_string())));
    }

    #[test]
    fn the_screenshot_hook_reads_letters_for_the_newer_categories_and_sources() {
        let mut tl = TimelineUi::new();
        tl.hook(None, "", "", "", "09ad", "LKR");
        assert_eq!(tl.filter.groups.iter().enumerate().filter(|(_, g)| **g).map(|(i, _)| i).collect::<Vec<_>>(), [0, 9, 10, 13]);
        assert!(tl.filter.email && tl.filter.keywords && tl.filter.carved && !tl.filter.events && !tl.filter.journal);
    }

    #[test]
    fn a_relative_range_is_measured_from_the_data_and_a_saved_filter_keeps_it_relative() {
        let (path, _, t3) = crate::tl_data::tests::case_for_sources();
        let mut tl = TimelineUi::new();
        tl.reload(&path);
        let (first, last, _) = tl.span.unwrap();
        assert_eq!(last, t3);
        // "1 day before the newest event".
        let rel = Rel { before: true, n: 1, unit: 2, anchor: 0 };
        let (a, b) = tl_work::resolve_rel(&rel, tl.span, None, 0).unwrap();
        tl.set_range(&path, a, b);
        tl.rel_active = Some(rel.clone());
        assert_eq!((tl.filter.from, tl.filter.to), (Some(t3 - 86_400), Some(t3)));
        assert!(tl.rows.iter().all(|r| (a..=b).contains(&r.time)) && !tl.rows.is_empty() && tl.rows.len() < 12);
        assert_eq!(rel_text(&rel), "1 days before the newest event");
        // Saving it keeps the relative form; applying it later works from the data as it is then.
        let json = tl_work::settings_to_json(&tl.filter, &tl.sources.imports, tl.rel_active.as_ref());
        let mut other = TimelineUi::new();
        other.saved = vec![("recent".to_string(), json)];
        other.apply_saved(0);
        assert!(other.filter.from.is_some() && other.pending_rel.is_some() && !other.loaded, "the absolute dates are re-worked, not trusted");
        other.filter.from = None;
        other.filter.to = None;
        other.reload(&path);
        assert_eq!((other.filter.from, other.filter.to), (Some(t3 - 86_400), Some(t3)));
        assert_eq!(other.rel_active, Some(rel));
        assert!(other.pending_rel.is_none() && other.rows.len() == tl.rows.len());
        // A change of range by any other means makes it an ordinary range again.
        other.view_all(&path);
        assert!(other.rel_active.is_none() && other.rows.len() > tl.rows.len());
        assert!(first < t3);
    }

    #[test]
    fn grouping_opens_the_group_of_a_bookmarked_row_and_rebuilds_only_when_needed() {
        let (path, _, _) = crate::tl_data::tests::case_for_sources();
        let mut tl = TimelineUi::new();
        tl.reload(&path);
        tl.group_by = GroupBy::Category;
        let order: Vec<usize> = (0..tl.rows.len()).collect();
        let (heads, items) = tl_work::build_groups(&tl.rows, &order, tl.group_by, &|k: &str| k == "Program execution");
        assert!(heads.len() >= 5 && heads.iter().map(|h| h.count).sum::<usize>() == tl.rows.len());
        assert_eq!(items.iter().filter(|i| matches!(i, Item::Row(_))).count(), 1, "only the open group's row is listed");
    }
}
