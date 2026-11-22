//! Column headers that sort and filter: click a title to sort by it (again to reverse, a third time to drop the sort),
//! and use the small funnel beside it to filter that column.
//!
//! Filter syntax, one box per column (case-insensitive):
//!   text        the cell contains it                 `jpg`
//!   a|b         the cell contains a or b             `jpg|png`
//!   =text       the cell is exactly it               `=png`
//!   !text       the cell does not contain it         `!deleted`
//!   >n  >=n  <n  <=n   a number (or, for dates and other text, an alphabetical comparison)   `>1000000`, `>=2019-11-05 00:30`
//!   -           the cell is empty                    `-`
//! A cell passes only if it passes every column's filter.

use std::cmp::Ordering;

use eframe::egui::{self, Color32, RichText, Sense, Vec2};

/// What a cell sorts by.
#[derive(Debug, Clone, PartialEq)]
pub enum Key {
    Num(f64),
    /// Lower-cased text.
    Text(String),
    /// Blank cells sort last whichever way the column is ordered.
    Empty,
}

impl Key {
    pub fn text(s: &str) -> Self {
        if s.is_empty() {
            Key::Empty
        } else {
            Key::Text(s.to_lowercase())
        }
    }

    pub fn num(n: Option<f64>) -> Self {
        n.map_or(Key::Empty, Key::Num)
    }

    /// A number when the text reads as one (thousands separators allowed), else the text.
    pub fn auto(s: &str) -> Self {
        match parse_number(s) {
            Some(n) => Key::Num(n),
            None => Key::text(s),
        }
    }

    fn cmp_asc(&self, other: &Key) -> Ordering {
        match (self, other) {
            (Key::Num(a), Key::Num(b)) => a.partial_cmp(b).unwrap_or(Ordering::Equal),
            (Key::Text(a), Key::Text(b)) => a.cmp(b),
            // Numbers before text when a column mixes them.
            (Key::Num(_), Key::Text(_)) => Ordering::Less,
            (Key::Text(_), Key::Num(_)) => Ordering::Greater,
            (Key::Empty, Key::Empty) => Ordering::Equal,
            (Key::Empty, _) => Ordering::Greater,
            (_, Key::Empty) => Ordering::Less,
        }
    }
}

fn parse_number(s: &str) -> Option<f64> {
    let t: String = s.chars().filter(|c| !matches!(c, ',' | ' ' | '_')).collect();
    if t.is_empty() || !t.chars().next().is_some_and(|c| c.is_ascii_digit() || c == '-' || c == '.') {
        return None;
    }
    t.parse().ok()
}

/// `*` (any run of characters) and `?` (one character) against the whole text, ignoring case.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) && p[pi] != '*' {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// One alternative of a filter: a plain word is "contains"; a word with `*` or `?` must match the whole cell
/// (`*.docx`, `report*`, `a?c`); put `*` at both ends for "contains" with a wildcard inside (`*inv*2019*`).
fn part_matches(part: &str, lower: &str) -> bool {
    if part.contains(['*', '?']) {
        glob_match(part, lower)
    } else {
        lower.contains(part)
    }
}

/// Does `cell` pass one column's filter? An empty filter passes everything.
pub fn matches(filter: &str, cell: &str) -> bool {
    let f = filter.trim();
    if f.is_empty() {
        return true;
    }
    let lower = cell.to_lowercase();
    if f == "-" {
        return cell.is_empty();
    }
    if let Some(rest) = f.strip_prefix('=') {
        return lower == rest.trim().to_lowercase();
    }
    if let Some(rest) = f.strip_prefix('!') {
        let rest = rest.trim().to_lowercase();
        return rest.is_empty() || !rest.split('|').map(str::trim).filter(|p| !p.is_empty()).any(|p| part_matches(p, &lower));
    }
    // lo..hi: both ends included; either end may be left out (`2026-01-01..2026-03-31`, `1000..`, `..50`).
    if let Some((lo, hi)) = f.split_once("..") {
        let (lo, hi) = (lo.trim(), hi.trim());
        let cmp = |bound: &str| -> Option<Ordering> {
            match (parse_number(cell), parse_number(bound)) {
                (Some(a), Some(b)) => a.partial_cmp(&b),
                _ => (!cell.is_empty()).then(|| lower.as_str().cmp(bound.to_lowercase().as_str())),
            }
        };
        let ok_lo = lo.is_empty() || cmp(lo).is_some_and(Ordering::is_ge);
        // A date bound written without a time covers the whole day: 2026-03-31 includes 2026-03-31 18:00.
        let ok_hi = hi.is_empty() || cmp(hi).is_some_and(|o| o.is_le()) || (!hi.is_empty() && parse_number(cell).is_none() && lower.starts_with(&hi.to_lowercase()));
        return !cell.is_empty() && ok_lo && ok_hi;
    }
    for (op, test) in [(">=", Ordering::is_ge as fn(Ordering) -> bool), ("<=", Ordering::is_le), (">", Ordering::is_gt), ("<", Ordering::is_lt)] {
        if let Some(rest) = f.strip_prefix(op) {
            let rest = rest.trim();
            return match (parse_number(cell), parse_number(rest)) {
                (Some(a), Some(b)) => test(a.partial_cmp(&b).unwrap_or(Ordering::Equal)),
                // Not numbers (dates, names): compare the text, which orders ISO dates correctly.
                _ => !cell.is_empty() && test(lower.as_str().cmp(rest.to_lowercase().as_str())),
            };
        }
    }
    f.to_lowercase().split('|').map(str::trim).filter(|p| !p.is_empty()).any(|p| part_matches(p, &lower))
}

/// The filter text that keeps only rows whose cell is exactly `value`, and the one that drops them.
pub fn keep_filter(value: &str) -> String {
    if value.is_empty() {
        "-".to_string()
    } else {
        format!("={value}")
    }
}

pub fn drop_filter(value: &str) -> String {
    if value.is_empty() {
        // "not empty": everything with some text
        "*?".to_string()
    } else {
        // `!` is "does not contain"; wrapping in `*` keeps wildcard characters in the value literal enough for a filter
        format!("!{value}")
    }
}

/// The right-click item "Filter by this row": for each column "Keep only rows with this value" or "Hide rows with
/// this value". Returns the column and the filter text when one is chosen (hand it to `ColumnView::set_filter`).
pub fn filter_menu(ui: &mut egui::Ui, headers: &[&str], cell: &dyn Fn(usize) -> String) -> Option<(usize, String)> {
    let mut chosen = None;
    ui.menu_button("Filter by this row", |ui| {
        for (c, h) in headers.iter().enumerate() {
            let v = cell(c);
            let shown: String = if v.is_empty() { "(empty)".to_string() } else { v.chars().take(40).collect() };
            ui.menu_button(format!("{h}: {shown}"), |ui| {
                if ui.button("Keep only rows with this value").clicked() {
                    chosen = Some((c, keep_filter(&v)));
                    ui.close();
                }
                if ui.button("Hide rows with this value").clicked() {
                    chosen = Some((c, drop_filter(&v)));
                    ui.close();
                }
            });
        }
    });
    chosen
}

/// The sort and the filters of one table, plus a revision that changes whenever either does.
#[derive(Debug, Clone)]
pub struct ColumnView {
    /// `(column, ascending)`.
    pub sort: Option<(usize, bool)>,
    pub filters: Vec<String>,
    pub rev: u64,
    /// Open this column's filter box at the next draw (used by the screenshot hooks).
    pub open_request: Option<usize>,
    /// The table can wrap one column's long text over several lines (rows then grow to fit); the header menu offers it.
    pub wrappable: bool,
    /// The column whose text is wrapped, if any.
    pub wrap: Option<usize>,
    /// Kinds of the columns for the filter row under the header: 't' text, 'n' number, 'd' date. Empty: the table has no
    /// filter row.
    pub inline_kinds: Vec<char>,
    /// The filter row is shown.
    pub inline_on: bool,
    /// Name this table's layout is remembered under (empty: not remembered).
    pub key: String,
    /// The columns in the order they are shown (a permutation of `0..columns`) and which of them are hidden.
    pub order: Vec<usize>,
    pub hidden: Vec<bool>,
    /// A change made while the table was being drawn; applied at the start of the next frame, because the number of
    /// columns of a table cannot change in the middle of drawing it.
    pending: Option<(Vec<usize>, Vec<bool>)>,
    /// The column titles, as last drawn (for the column chooser).
    titles: Vec<String>,
    /// The chooser's titles were set by `fixed_titles` (a header shows no text for some columns).
    titles_fixed: bool,
    /// A column the table does not draw right now (e.g. Path outside search results); `shown` leaves it out.
    pub inactive: Option<usize>,
    /// Where each header cell was drawn last frame (column, rectangle): the drop targets of a header drag.
    header_rects: Vec<(usize, egui::Rect)>,
}

impl ColumnView {
    pub fn new(columns: usize, sort: Option<(usize, bool)>) -> Self {
        Self { sort, filters: vec![String::new(); columns], rev: 0, open_request: None, wrappable: false, wrap: None, inline_kinds: Vec::new(), inline_on: false, key: String::new(), order: (0..columns).collect(), hidden: vec![false; columns], pending: None, titles: Vec::new(), titles_fixed: false, inactive: None, header_rects: Vec::new() }
    }

    /// Move `col` to where column `target` is now (a header was dragged and dropped there).
    pub fn move_to(&mut self, col: usize, target: usize) {
        if col == target {
            return;
        }
        let (mut order, hidden) = self.draft();
        let (Some(from), Some(to)) = (order.iter().position(|&c| c == col), order.iter().position(|&c| c == target)) else { return };
        let c = order.remove(from);
        order.insert(to, c);
        self.pending = Some((order, hidden));
    }

    /// The column whose header cell is under horizontal position `x` (as drawn last frame).
    fn header_at(&self, x: f32) -> Option<(usize, egui::Rect)> {
        self.header_rects.iter().find(|(_, r)| x >= r.left() && x <= r.right()).copied()
    }

    /// Remember this table's column layout under `key` (and use the one saved earlier, if any).
    pub fn named(mut self, key: &str) -> Self {
        self.key = key.to_string();
        if let Some((order, hidden)) = crate::prefs::column_layout(key, self.order.len()) {
            self.order = order;
            self.hidden = hidden;
        }
        self
    }

    /// Titles for the column chooser when the header cells show something else (e.g. nothing, for a star column).
    pub fn fixed_titles(&mut self, titles: &[&str]) {
        self.titles = titles.iter().map(|t| t.to_string()).collect();
        self.titles_fixed = true;
    }

    /// The columns to draw, left to right.
    pub fn shown(&self) -> Vec<usize> {
        self.order.iter().copied().filter(|&c| !self.hidden.get(c).copied().unwrap_or(false) && self.inactive != Some(c)).collect()
    }

    /// Has the examiner changed the layout from the standard one?
    pub fn customised(&self) -> bool {
        self.hidden.iter().any(|h| *h) || self.order.iter().enumerate().any(|(i, c)| i != *c)
    }

    fn draft(&self) -> (Vec<usize>, Vec<bool>) {
        self.pending.clone().unwrap_or_else(|| (self.order.clone(), self.hidden.clone()))
    }

    /// Take a change made during the last frame. Called before each draw by `TableState::update`.
    pub fn apply_pending(&mut self) {
        let Some((order, hidden)) = self.pending.take() else { return };
        self.order = order;
        self.hidden = hidden;
        // A hidden column can neither filter nor sort what is on screen.
        for (c, h) in self.hidden.iter().enumerate() {
            if *h {
                if let Some(f) = self.filters.get_mut(c) {
                    f.clear();
                }
                if self.sort.is_some_and(|s| s.0 == c) {
                    self.sort = None;
                }
                if self.wrap == Some(c) {
                    self.wrap = None;
                }
            }
        }
        self.rev += 1;
        if !self.key.is_empty() {
            crate::prefs::save_column_layout(&self.key, &self.order, &self.hidden);
        }
    }

    /// Show or hide a column (the last visible column cannot be hidden).
    pub fn set_hidden(&mut self, col: usize, hide: bool) {
        let (order, mut hidden) = self.draft();
        if hide && hidden.iter().enumerate().filter(|(c, h)| !**h && *c != col).count() == 0 {
            return;
        }
        if let Some(h) = hidden.get_mut(col) {
            *h = hide;
        }
        self.pending = Some((order, hidden));
    }

    /// Move a column one place left (`-1`) or right (`1`) among the columns that are shown.
    pub fn move_shown(&mut self, col: usize, delta: i32) {
        let (mut order, hidden) = self.draft();
        let vis: Vec<usize> = order.iter().enumerate().filter(|(_, c)| !hidden[**c]).map(|(i, _)| i).collect();
        let Some(at) = vis.iter().position(|&i| order[i] == col) else { return };
        let to = at as i32 + delta;
        if to < 0 || to as usize >= vis.len() {
            return;
        }
        order.swap(vis[at], vis[to as usize]);
        self.pending = Some((order, hidden));
    }

    /// Move a column one place in the full list (the chooser lists hidden ones too).
    fn move_listed(&mut self, pos: usize, delta: i32) {
        let (mut order, hidden) = self.draft();
        let to = pos as i32 + delta;
        if to < 0 || to as usize >= order.len() {
            return;
        }
        order.swap(pos, to as usize);
        self.pending = Some((order, hidden));
    }

    /// Back to the standard order with every column shown.
    pub fn reset_layout(&mut self) {
        let n = self.order.len();
        self.pending = Some(((0..n).collect(), vec![false; n]));
    }

    /// The column chooser: tick the columns to show, and move them up or down the list.
    pub fn layout_menu(&mut self, ui: &mut egui::Ui) {
        ui.set_min_width(220.0);
        ui.label(RichText::new("Columns").strong());
        ui.label(RichText::new("Tick to show; ^ and v move a column left or right. Or drag a column title onto another column.").weak().small());
        let (order, hidden) = self.draft();
        for (pos, &c) in order.iter().enumerate() {
            ui.horizontal(|ui| {
                let mut on = !hidden[c];
                let title = self.titles.get(c).cloned().unwrap_or_else(|| format!("Column {}", c + 1));
                if ui.checkbox(&mut on, title).changed() {
                    self.set_hidden(c, !on);
                }
                if ui.small_button("^").clicked() {
                    self.move_listed(pos, -1);
                }
                if ui.small_button("v").clicked() {
                    self.move_listed(pos, 1);
                }
            });
        }
        ui.separator();
        if ui.button("Show all and reset the order").clicked() {
            self.reset_layout();
        }
        if !self.key.is_empty() {
            ui.label(RichText::new("Remembered for this table in every case.").weak().small());
        }
        if self.pending.is_some() {
            ui.ctx().request_repaint();
        }
    }

    /// The header cells of the columns that are shown, in their order. `titles[c]` is column `c`'s title.
    pub fn header_cells(&mut self, h: &mut egui_extras::TableRow<'_, '_>, titles: &[&str]) {
        if !self.titles_fixed {
            self.titles = titles.iter().map(|t| t.to_string()).collect();
        }
        for c in self.shown() {
            if let Some(t) = titles.get(c) {
                h.col(|ui| self.header(ui, c, t));
            }
        }
    }

    /// The table's columns for the ones that are shown, in order. `specs[c]` describes column `c`.
    pub fn add_columns<'a>(&self, mut table: egui_extras::TableBuilder<'a>, specs: &[egui_extras::Column]) -> egui_extras::TableBuilder<'a> {
        for c in self.shown() {
            if let Some(spec) = specs.get(c) {
                table = table.column(*spec);
            }
        }
        table
    }

    pub fn is_filtered(&self) -> bool {
        self.filters.iter().any(|f| !f.trim().is_empty())
    }

    /// Set one column's filter (from a right-click menu) and rebuild the table.
    pub fn set_filter(&mut self, col: usize, text: String) {
        if let Some(f) = self.filters.get_mut(col) {
            *f = text;
            self.rev += 1;
        }
    }

    pub fn clear_filters(&mut self) {
        for f in &mut self.filters {
            f.clear();
        }
        self.rev += 1;
    }

    /// Does a row pass every column's filter? `cell(col)` is the text of the row's cell in that column.
    pub fn passes(&self, cell: &dyn Fn(usize) -> String) -> bool {
        self.filters.iter().enumerate().all(|(c, f)| f.trim().is_empty() || matches(f, &cell(c)))
    }

    /// One header cell: the title and funnel, with the filter box under them when the table has a filter row.
    pub fn header(&mut self, ui: &mut egui::Ui, col: usize, title: &str) {
        match self.inline_kinds.get(col).copied().filter(|_| self.inline_on) {
            Some(kind) => {
                ui.vertical(|ui| {
                    self.header_title(ui, col, title);
                    let hint = match kind {
                        'n' => "1-9  >n  a..b",
                        'd' => "date  >=  a..b",
                        _ => "A-Z contains",
                    };
                    if let Some(f) = self.filters.get_mut(col) {
                        let active = !f.trim().is_empty();
                        let edit = ui.add(egui::TextEdit::singleline(f).hint_text(hint).desired_width(f32::INFINITY).text_color(if active { Color32::from_rgb(0, 120, 215) } else { ui.visuals().text_color() }));
                        if edit.changed() {
                            self.rev += 1;
                        }
                    }
                });
            }
            None => self.header_title(ui, col, title),
        }
    }

    /// One header cell: the title (click to sort) and the filter funnel.
    fn header_title(&mut self, ui: &mut egui::Ui, col: usize, title: &str) {
        let sorted = self.sort.filter(|s| s.0 == col);
        let arrow = match sorted {
            Some((_, true)) => " ^",
            Some((_, false)) => " v",
            None => "",
        };
        let active = self.filters.get(col).is_some_and(|f| !f.trim().is_empty());
        let cell_rect = ui.max_rect();
        match self.header_rects.iter_mut().find(|(c, _)| *c == col) {
            Some(e) => e.1 = cell_rect,
            None => self.header_rects.push((col, cell_rect)),
        }
        ui.horizontal(|ui| {
            let label = egui::Label::new(RichText::new(format!("{title}{arrow}")).strong()).sense(Sense::click_and_drag());
            let title_resp = ui.add(label).on_hover_text("Click to sort; click again to reverse, once more to remove the sort. Drag the title to another column to move it. Right-click to move or hide the column.");
            if title_resp.dragged() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
                if let Some((target, rect)) = ui.ctx().pointer_latest_pos().and_then(|p| self.header_at(p.x)) {
                    if target != col {
                        // A bar at the edge the column will land beside.
                        let from = self.order.iter().position(|&c| c == col);
                        let to = self.order.iter().position(|&c| c == target);
                        let x = if from < to { rect.right() } else { rect.left() };
                        let painter = ui.ctx().layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("column-drop-bar")));
                        painter.line_segment([egui::pos2(x, rect.top()), egui::pos2(x, rect.bottom())], egui::Stroke::new(3.0, Color32::from_rgb(0, 120, 215)));
                    }
                }
            }
            if title_resp.drag_stopped() {
                if let Some((target, _)) = ui.ctx().pointer_latest_pos().and_then(|p| self.header_at(p.x)) {
                    self.move_to(col, target);
                }
            }
            title_resp.context_menu(|ui| {
                if ui.button("Move left").clicked() {
                    self.move_shown(col, -1);
                    ui.close();
                }
                if ui.button("Move right").clicked() {
                    self.move_shown(col, 1);
                    ui.close();
                }
                if ui.button("Hide this column").clicked() {
                    self.set_hidden(col, true);
                    ui.close();
                }
                ui.separator();
                self.layout_menu(ui);
            });
            if title_resp.clicked() {
                self.sort = match sorted {
                    None => Some((col, true)),
                    Some((_, true)) => Some((col, false)),
                    Some((_, false)) => None,
                };
                self.rev += 1;
            }
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(14.0, 14.0), Sense::click());
            let color = if active { Color32::from_rgb(0, 120, 215) } else if resp.hovered() { ui.visuals().strong_text_color() } else { ui.visuals().weak_text_color() };
            // A funnel: a wide top narrowing to a stem.
            let c = rect.center();
            ui.painter().add(egui::Shape::convex_polygon(
                vec![c + Vec2::new(-5.5, -4.5), c + Vec2::new(5.5, -4.5), c + Vec2::new(1.0, 0.5), c + Vec2::new(1.0, 5.0), c + Vec2::new(-1.0, 3.5), c + Vec2::new(-1.0, 0.5)],
                color,
                egui::Stroke::NONE,
            ));
            let resp = resp.on_hover_text(if active { "Filtered: click to change" } else { "Click to filter this column" });
            if self.open_request == Some(col) {
                self.open_request = None;
                egui::Popup::open_id(ui.ctx(), egui::Popup::default_response_id(&resp));
            }
            let popup = egui::Popup::from_toggle_button_response(&resp).close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside);
            popup.show(|ui| {
                ui.set_min_width(230.0);
                ui.label(RichText::new(format!("Filter: {title}")).strong());
                let Some(filter) = self.filters.get_mut(col) else { return };
                let edit = ui.add(egui::TextEdit::singleline(filter).hint_text("contains...  =exact  !not  >n  a|b").desired_width(f32::INFINITY));
                if edit.changed() {
                    self.rev += 1;
                }
                ui.horizontal(|ui| {
                    if ui.button("Clear").clicked() {
                        filter.clear();
                        self.rev += 1;
                    }
                    if ui.button("Sort ascending").clicked() {
                        self.sort = Some((col, true));
                        self.rev += 1;
                    }
                    if ui.button("Descending").clicked() {
                        self.sort = Some((col, false));
                        self.rev += 1;
                    }
                });
                if self.wrappable {
                    let mut on = self.wrap == Some(col);
                    if ui.checkbox(&mut on, "Wrap long text in this column").on_hover_text("Show the whole text over several lines; rows grow to fit").changed() {
                        self.wrap = on.then_some(col);
                    }
                }
                ui.label(RichText::new("text = contains, a|b = either, =text exact, !text without, >n >=n <n <=n compare, - empty").weak().small());
            });
        });
    }
}

/// Height of a table row whose text `text` is wrapped to `width`: the taller of `min` and the wrapped text.
pub fn wrapped_height(painter: &egui::Painter, text: &str, width: f32, min: f32) -> f32 {
    if text.is_empty() || width < 20.0 {
        return min;
    }
    let font = egui::TextStyle::Body.resolve(&painter.ctx().global_style());
    let galley = painter.layout(text.to_owned(), font, Color32::WHITE, width - 8.0);
    (galley.size().y + 6.0).max(min)
}

/// A table's view plus the rows currently shown (rebuilt only when something changed).
#[derive(Debug, Clone)]
pub struct TableState {
    pub view: ColumnView,
    pub visible: Vec<usize>,
    built: Option<(u64, usize)>,
    /// What the last CSV export did, shown beside the button.
    pub note: String,
}

impl TableState {
    pub fn new(columns: usize, sort: Option<(usize, bool)>) -> Self {
        Self { view: ColumnView::new(columns, sort), visible: Vec::new(), built: None, note: String::new() }
    }

    /// Remember this table's column layout under `key` in every case (see [`ColumnView::named`]).
    pub fn named(mut self, key: &str) -> Self {
        self.view = self.view.named(key);
        self
    }

    /// The rows changed (new data): rebuild at the next `update`.
    pub fn invalidate(&mut self) {
        self.built = None;
    }

    /// Rebuild `visible` if the sort, a filter or the number of rows changed. `text(row, col)` is a cell as shown,
    /// `key(row, col)` what it sorts by, and `group(row)` an optional coarser order that always wins (folders first).
    pub fn update(&mut self, rows: usize, text: &dyn Fn(usize, usize) -> String, key: &dyn Fn(usize, usize) -> Key, group: Option<&dyn Fn(usize) -> u8>) {
        self.view.apply_pending();
        if self.built == Some((self.view.rev, rows)) {
            return;
        }
        let view = &self.view;
        let mut v: Vec<usize> = (0..rows).filter(|&r| view.passes(&|c| text(r, c))).collect();
        let order = |a: &usize, b: &usize| -> Ordering {
            let g = group.map_or(Ordering::Equal, |g| g(*a).cmp(&g(*b)));
            if g != Ordering::Equal {
                return g;
            }
            let Some((col, asc)) = view.sort else { return Ordering::Equal };
            let (ka, kb) = (key(*a, col), key(*b, col));
            // Blank cells stay last in either direction.
            match (&ka, &kb) {
                (Key::Empty, Key::Empty) => Ordering::Equal,
                (Key::Empty, _) => Ordering::Greater,
                (_, Key::Empty) => Ordering::Less,
                _ if asc => ka.cmp_asc(&kb),
                _ => kb.cmp_asc(&ka),
            }
        };
        v.sort_by(order); // stable: equal rows keep their loaded order
        self.visible = v;
        self.built = Some((self.view.rev, rows));
    }

    /// The line above a table: "12 of 340 shown" with a button to clear the filters when any are set, and
    /// **Export CSV...**, which writes the rows as shown (filtered and sorted) with the column titles.
    /// `text(row, col)` is a cell as displayed.
    pub fn status(&mut self, ui: &mut egui::Ui, total: usize, name: &str, headers: &[&str], text: &dyn Fn(usize, usize) -> String) {
        ui.horizontal(|ui| {
            if self.view.is_filtered() {
                ui.label(RichText::new(format!("{} of {} shown (filtered)", self.visible.len(), total)).color(Color32::from_rgb(0, 120, 215)));
                if ui.small_button("Clear filters").clicked() {
                    self.view.clear_filters();
                }
            }
            if !self.view.inline_kinds.is_empty() {
                let on = self.view.inline_on;
                if ui.selectable_label(on, "Filter row").on_hover_text("A filter box under each column title: text contains, > >= < <= for numbers and dates, a..b for a range, =exact, !not, a|b either").clicked() {
                    self.view.inline_on = !on;
                }
            }
            let cols_btn = ui.small_button(if self.view.customised() { "Columns *" } else { "Columns" }).on_hover_text("Choose which columns to show and in what order");
            egui::Popup::from_toggle_button_response(&cols_btn).close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside).show(|ui| self.view.layout_menu(ui));
            if ui.add_enabled(!self.visible.is_empty(), egui::Button::new("Export CSV...").small()).clicked() {
                if let Some(dest) = rfd::FileDialog::new().add_filter("CSV", &["csv"]).set_file_name(format!("{name}.csv")).save_file() {
                    let shown = self.view.shown();
                    let heads: Vec<&str> = shown.iter().filter_map(|&c| headers.get(c).copied()).collect();
                    let csv = to_csv(&heads, self.visible.iter().map(|&r| shown.iter().map(|&c| text(r, c)).collect::<Vec<_>>()));
                    self.note = match std::fs::write(&dest, csv) {
                        Ok(()) => format!("Saved {} row(s) to {}", self.visible.len(), dest.display()),
                        Err(e) => format!("Could not save {}: {e}", dest.display()),
                    };
                }
            }
            if !self.note.is_empty() {
                ui.label(RichText::new(&self.note).weak());
            }
        });
    }
}

/// The cells of one table row, collected in the table's own column order and then drawn in the chosen order,
/// skipping hidden columns: `cells.col(..)` once per column as the table defines them, then `cells.flush(..)`.
pub struct Cells<'a> {
    items: Vec<Box<dyn FnOnce(&mut egui::Ui) + 'a>>,
}

impl<'a> Cells<'a> {
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// The next column's cell.
    pub fn col(&mut self, add: impl FnOnce(&mut egui::Ui) + 'a) {
        self.items.push(Box::new(add));
    }

    /// Draw the cells of the columns in `shown` (see [`ColumnView::shown`]) into `row`.
    pub fn flush(self, row: &mut egui_extras::TableRow<'_, '_>, shown: &[usize]) {
        let mut slots: Vec<Option<Box<dyn FnOnce(&mut egui::Ui) + 'a>>> = self.items.into_iter().map(Some).collect();
        for &c in shown {
            if let Some(f) = slots.get_mut(c).and_then(Option::take) {
                row.col(f);
            }
        }
    }
}

/// CSV text (UTF-8 with a byte-order mark so Excel reads non-ASCII names correctly, CRLF line ends).
pub fn to_csv<I: IntoIterator<Item = Vec<String>>>(headers: &[&str], rows: I) -> String {
    fn field(s: &str) -> String {
        if s.contains([',', '"', '\n', '\r']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    }
    let mut out = String::from("\u{feff}");
    out.push_str(&headers.iter().map(|h| field(h)).collect::<Vec<_>>().join(","));
    out.push_str("\r\n");
    for r in rows {
        out.push_str(&r.iter().map(|c| field(c)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_range_filter_includes_both_ends_and_whole_days() {
        assert!(matches("10..20", "10") && matches("10..20", "20") && matches("10..20", "15") && !matches("10..20", "21") && !matches("10..20", "9"));
        assert!(matches("1,000..", "5,000") && !matches("1,000..", "999") && matches("..50", "7") && !matches("..50", "51"));
        assert!(matches("2026-01-01..2026-03-31", "2026-03-31 18:00:00") && matches("2026-01-01..2026-03-31", "2026-01-01 00:00:00"));
        assert!(!matches("2026-01-01..2026-03-31", "2026-04-01 00:00:00") && !matches("2026-01-01..2026-03-31", "2025-12-31 23:59:59") && !matches("2026-01-01..2026-03-31", ""));
    }

    use super::*;

    #[test]
    fn dragging_a_header_onto_another_column_puts_it_there() {
        let mut t = TableState::new(5, None);
        t.view.move_to(0, 3); // first column dropped on the fourth
        t.update(0, &|_, _| String::new(), &|_, _| Key::Empty, None);
        assert_eq!(t.view.shown(), vec![1, 2, 3, 0, 4]);
        t.view.move_to(4, 1); // last column dropped on column 1 (second shown)
        t.update(0, &|_, _| String::new(), &|_, _| Key::Empty, None);
        assert_eq!(t.view.shown(), vec![4, 1, 2, 3, 0]);
        t.view.move_to(2, 2);
        t.update(0, &|_, _| String::new(), &|_, _| Key::Empty, None);
        assert_eq!(t.view.shown(), vec![4, 1, 2, 3, 0], "dropped on itself: no change");
    }

    #[test]
    fn columns_move_hide_and_come_back_only_when_a_frame_ends() {
        let mut t = TableState::new(5, Some((3, true)));
        t.view.set_filter(1, "x".into());
        assert_eq!(t.view.shown(), vec![0, 1, 2, 3, 4]);
        t.view.move_shown(0, 1); // 0 swaps with 1
        t.view.set_hidden(3, true);
        assert_eq!(t.view.shown(), vec![0, 1, 2, 3, 4], "nothing changes while the table is being drawn");
        t.update(0, &|_, _| String::new(), &|_, _| Key::Empty, None);
        assert_eq!(t.view.shown(), vec![1, 0, 2, 4], "moved and hidden");
        assert_eq!(t.view.sort, None, "a hidden column cannot sort");
        t.view.move_shown(4, -1); // moves past the hidden column 3
        t.update(0, &|_, _| String::new(), &|_, _| Key::Empty, None);
        assert_eq!(t.view.shown(), vec![1, 0, 4, 2]);
        t.view.set_hidden(1, true);
        t.view.set_hidden(0, true);
        t.view.set_hidden(4, true);
        t.view.set_hidden(2, true); // the last visible column stays
        t.update(0, &|_, _| String::new(), &|_, _| Key::Empty, None);
        assert_eq!(t.view.shown().len(), 1);
        assert_eq!(t.view.filters[1], "", "a hidden column's filter is dropped");
        t.view.reset_layout();
        t.update(0, &|_, _| String::new(), &|_, _| Key::Empty, None);
        assert_eq!((t.view.shown(), t.view.customised()), (vec![0, 1, 2, 3, 4], false));
        t.view.inactive = Some(4);
        assert_eq!(t.view.shown(), vec![0, 1, 2, 3], "a column the table is not drawing is left out");
    }

    #[test]
    fn a_layout_is_remembered_by_name_and_a_wrong_one_is_ignored() {
        let _g = crate::prefs::TEST_ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("hfs_cols_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("HFS_PREFS", &dir);
        let mut t = TableState::new(4, None).named("demo");
        t.view.move_shown(0, 1);
        t.view.set_hidden(2, true);
        t.update(0, &|_, _| String::new(), &|_, _| Key::Empty, None);
        let again = TableState::new(4, None).named("demo");
        assert_eq!(again.view.shown(), vec![1, 0, 3]);
        let other = TableState::new(4, None).named("another");
        assert_eq!(other.view.shown(), vec![0, 1, 2, 3], "layouts are per table");
        let wrong_size = TableState::new(6, None).named("demo");
        assert_eq!(wrong_size.view.shown(), vec![0, 1, 2, 3, 4, 5], "a saved layout for a different number of columns is not used");
        let mut back = TableState::new(4, None).named("demo");
        back.view.reset_layout();
        back.update(0, &|_, _| String::new(), &|_, _| Key::Empty, None);
        assert!(!std::fs::read_to_string(dir.join("columns.txt")).unwrap().contains("demo"), "the standard layout is not stored");
        std::env::remove_var("HFS_PREFS");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn csv_quotes_what_needs_it() {
        let c = to_csv(&["a", "b,c"], [vec!["x\"y".to_string(), "line\nbreak".to_string()], vec!["é".to_string(), String::new()]]);
        assert_eq!(c, "\u{feff}a,\"b,c\"\r\n\"x\"\"y\",\"line\nbreak\"\r\né,\r\n");
    }

    #[test]
    fn wildcards_match_whole_cells_and_plain_words_still_mean_contains() {
        assert!(matches("*.docx", "Report.DOCX") && !matches("*.docx", "Report.docx.bak"));
        assert!(matches("report*", "Report final.doc") && !matches("report*", "my report.doc"));
        assert!(matches("*inv*2019*", "my_invoice_2019_final.pdf"));
        assert!(matches("IMG_????.jpg", "img_0042.JPG") && !matches("IMG_????.jpg", "img_042.jpg"));
        assert!(matches("*.jpg|*.png|notes", "a.PNG") && matches("*.jpg|*.png|notes", "my notes.txt") && !matches("*.jpg|*.png", "a.gif"));
        assert!(matches("!*.tmp", "a.doc") && !matches("!*.tmp", "a.tmp") && matches("!*.tmp|*.bak", "a.tmp.x") && !matches("!*.tmp|*.bak", "z.bak"));
        assert!(glob_match("*", "") && glob_match("a*b*c", "aXXbYYc") && !glob_match("a*b*c", "aXXbYY"));
        assert_eq!((keep_filter("alice"), keep_filter("")), ("=alice".to_string(), "-".to_string()));
        assert!(matches(&drop_filter(""), "x") && !matches(&drop_filter(""), ""));
    }

    #[test]
    fn filters_follow_the_documented_syntax() {
        assert!(matches("", "anything") && matches("   ", ""));
        assert!(matches("JPG", "photo.jpg") && !matches("png", "photo.jpg"));
        assert!(matches("jpg|png", "a.PNG") && matches(" jpg | png ", "a.jpg") && !matches("jpg|png", "a.gif"));
        assert!(matches("=png", "PNG") && !matches("=png", "png file"));
        assert!(matches("!deleted", "live") && !matches("!deleted", "Deleted file") && matches("!", "x"));
        assert!(matches("-", "") && !matches("-", "x"));
        // Numbers compare as numbers, with thousands separators on either side.
        assert!(matches(">1000", "2,000") && !matches(">1000", "999") && matches("<=1000", "1,000") && matches(">=1,000", "1000"));
        assert!(matches("<10", "9") && !matches("<10", "10") && !matches(">5", ""));
        // A cell that is not a number is compared as text against a number-looking bound.
        assert!(matches(">5", "abc"));
        // Text compares alphabetically, which orders ISO dates.
        assert!(matches(">=2019-11-05 00:30", "2019-11-05 00:34:19") && !matches(">=2019-11-05 00:30", "2019-11-04 23:59:59"));
        assert!(matches("<2020", "2019-11-05") && !matches(">2020-01-01", "2019-12-31 23:59:59"));
        assert!(!matches(">2019", ""), "an empty cell is neither greater nor smaller");
    }

    #[test]
    fn keys_sort_numbers_as_numbers_and_blanks_last() {
        assert_eq!(Key::auto("1,234"), Key::Num(1234.0));
        assert_eq!(Key::auto("-5"), Key::Num(-5.0));
        assert_eq!(Key::auto("2019-11-05"), Key::text("2019-11-05"));
        assert_eq!(Key::auto(""), Key::Empty);
        assert_eq!(Key::num(None), Key::Empty);
        assert_eq!(Key::Num(2.0).cmp_asc(&Key::Num(10.0)), Ordering::Less, "2 before 10, not '10' before '2'");
        assert_eq!(Key::text("B").cmp_asc(&Key::text("a")), Ordering::Greater, "case does not matter");
        assert_eq!(Key::Num(1e9).cmp_asc(&Key::text("a")), Ordering::Less);
        assert_eq!(Key::Empty.cmp_asc(&Key::Num(1.0)), Ordering::Greater);
    }

    fn rows() -> Vec<(&'static str, &'static str, Option<f64>)> {
        vec![("beta.jpg", "JPEG", Some(300.0)), ("alpha.png", "PNG", Some(1000.0)), ("gamma.jpg", "JPEG", None), ("Delta.gif", "GIF", Some(20.0)), ("eps.jpg", "JPEG", Some(5.0))]
    }

    fn table(data: &[(&str, &str, Option<f64>)], t: &mut TableState) -> Vec<String> {
        t.update(
            data.len(),
            &|r, c| match c {
                0 => data[r].0.to_string(),
                1 => data[r].1.to_string(),
                _ => data[r].2.map(|n| n.to_string()).unwrap_or_default(),
            },
            &|r, c| match c {
                0 => Key::text(data[r].0),
                1 => Key::text(data[r].1),
                _ => Key::num(data[r].2),
            },
            None,
        );
        t.visible.iter().map(|&i| data[i].0.to_string()).collect()
    }

    #[test]
    fn a_table_sorts_filters_and_rebuilds_only_when_needed() {
        let data = rows();
        let mut t = TableState::new(3, None);
        assert_eq!(table(&data, &mut t), ["beta.jpg", "alpha.png", "gamma.jpg", "Delta.gif", "eps.jpg"], "loaded order without a sort");
        t.view.sort = Some((0, true));
        t.view.rev += 1;
        assert_eq!(table(&data, &mut t), ["alpha.png", "beta.jpg", "Delta.gif", "eps.jpg", "gamma.jpg"]);
        t.view.sort = Some((0, false));
        t.view.rev += 1;
        assert_eq!(table(&data, &mut t), ["gamma.jpg", "eps.jpg", "Delta.gif", "beta.jpg", "alpha.png"]);
        // A numeric column sorts by value, blanks last both ways.
        t.view.sort = Some((2, true));
        t.view.rev += 1;
        assert_eq!(table(&data, &mut t), ["eps.jpg", "Delta.gif", "beta.jpg", "alpha.png", "gamma.jpg"]);
        t.view.sort = Some((2, false));
        t.view.rev += 1;
        assert_eq!(table(&data, &mut t), ["alpha.png", "beta.jpg", "Delta.gif", "eps.jpg", "gamma.jpg"]);
        // Filters combine across columns and with the sort.
        t.view.filters[1] = "jpeg".into();
        t.view.filters[2] = ">=5".into();
        t.view.rev += 1;
        assert_eq!(table(&data, &mut t), ["beta.jpg", "eps.jpg"]);
        assert!(t.view.is_filtered());
        t.view.clear_filters();
        assert!(!t.view.is_filtered());
        assert_eq!(table(&data, &mut t).len(), 5);

        // With the sort, the filters and the row count unchanged, the shown rows are reused (not recomputed every
        // frame, which matters at 100,000 rows); once the owner says the rows changed, they are rebuilt.
        t.view.sort = Some((0, true));
        t.view.rev += 1;
        table(&data, &mut t);
        let cached = t.visible.clone();
        let mut other = data.clone();
        other.swap(0, 1);
        table(&other, &mut t);
        assert_eq!(t.visible, cached, "no rebuild without a change");
        t.invalidate();
        table(&other, &mut t);
        assert_ne!(t.visible, cached, "rebuilt after invalidate");
    }

    #[test]
    fn a_group_orders_before_the_sort_so_folders_stay_on_top() {
        let names = ["b.txt", "zdir", "a.txt", "adir"];
        let mut t = TableState::new(1, Some((0, true)));
        let dirs = |r: usize| u8::from(!names[r].ends_with("dir"));
        t.update(4, &|r, _| names[r].to_string(), &|r, _| Key::text(names[r]), Some(&dirs));
        assert_eq!(t.visible.iter().map(|&i| names[i]).collect::<Vec<_>>(), ["adir", "zdir", "a.txt", "b.txt"]);
        t.view.sort = Some((0, false));
        t.view.rev += 1;
        t.update(4, &|r, _| names[r].to_string(), &|r, _| Key::text(names[r]), Some(&dirs));
        assert_eq!(t.visible.iter().map(|&i| names[i]).collect::<Vec<_>>(), ["zdir", "adir", "b.txt", "a.txt"]);
    }
}
