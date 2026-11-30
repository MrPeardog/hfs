//! The Tool Results tab: what the Eric Zimmerman command-line tools wrote for this case (`<case>.hfsout/eztools/*/`,
//! one folder per run with `run.json`), shown as sortable, filterable tables. A CSV is read in the background into one
//! compact buffer (text plus field end offsets), so a 190,000-row `$MFT` listing stays a few hundred megabytes at most.
//! The selected row's fields are listed below the table; "Check SHA-256" compares the file with the hash recorded when
//! the tool ran, and "Show folder" opens the file's location.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};

use crate::columns::{Key, TableState};
use hfs_fs::time::Zone;

const WARN: Color32 = Color32::from_rgb(220, 160, 60);
const GOOD: Color32 = Color32::from_rgb(70, 160, 90);
const BAD: Color32 = Color32::from_rgb(210, 90, 90);

/// Most rows read from one file; the rest stays in the file on disk.
const MAX_ROWS: usize = 250_000;

#[derive(Debug, Clone)]
struct Output {
    /// Path relative to the run's `out` folder.
    name: String,
    size: u64,
    sha256: String,
}

#[derive(Debug, Clone)]
struct Run {
    folder: PathBuf,
    tool: String,
    version: String,
    when: String,
    command: String,
    exit_code: Option<i64>,
    inputs: u64,
    outputs: Vec<Output>,
}

/// One parsed CSV: the cells of all rows in one string, `ends[i]` being where cell `i` stops.
pub struct Csv {
    pub headers: Vec<String>,
    text: String,
    ends: Vec<u32>,
    pub rows: usize,
    pub truncated: bool,
    /// Rows whose number of cells differed from the header's (padded or cut).
    pub ragged: usize,
}

impl Csv {
    pub fn cell(&self, row: usize, col: usize) -> &str {
        let n = self.headers.len();
        if col >= n || row >= self.rows {
            return "";
        }
        let i = row * n + col;
        let start = if i == 0 { 0 } else { self.ends[i - 1] as usize };
        &self.text[start..self.ends[i] as usize]
    }
}

/// Parse CSV text (quotes, doubled quotes, line breaks inside quotes, CRLF or LF, a leading byte-order mark).
pub fn parse_csv(data: &[u8], max_rows: usize) -> Csv {
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    let mut csv = Csv { headers: Vec::new(), text: String::new(), ends: Vec::new(), rows: 0, truncated: false, ragged: 0 };
    // One record at a time: `buf` is emptied after each, the cells are copied into `csv.text`.
    let mut buf: Vec<u8> = Vec::new();
    let mut record: Vec<u32> = Vec::new(); // ends of this record's cells, offsets into `buf`
    let mut cell_start = 0usize;
    let (mut i, mut in_quotes, mut field_open) = (0usize, false, false);
    let mut starts_of_record = 0usize;
    while i < data.len() {
        let b = data[i];
        if in_quotes {
            if b == b'"' {
                if data.get(i + 1) == Some(&b'"') {
                    buf.push(b'"');
                    i += 1;
                } else {
                    in_quotes = false;
                }
            } else {
                buf.push(b);
            }
        } else {
            match b {
                b'"' if !field_open || buf.len() == cell_start => {
                    in_quotes = true;
                    field_open = true;
                }
                b',' => {
                    record.push(buf.len() as u32);
                    cell_start = buf.len();
                    field_open = false;
                }
                b'\r' | b'\n' => {
                    if b == b'\r' && data.get(i + 1) == Some(&b'\n') {
                        i += 1;
                    }
                    record.push(buf.len() as u32);
                    if !end_record(&mut csv, &buf, &mut record, starts_of_record, max_rows) {
                        return csv;
                    }
                    buf.clear();
                    starts_of_record = 0;
                    record.clear();
                    cell_start = 0;
                    field_open = false;
                }
                _ => {
                    buf.push(b);
                    field_open = true;
                }
            }
        }
        i += 1;
    }
    if !record.is_empty() || buf.len() > starts_of_record {
        record.push(buf.len() as u32);
        end_record(&mut csv, &buf, &mut record, starts_of_record, max_rows);
    }
    csv
}

/// A finished record: the first is the header row, the others are cells. `record` holds the absolute end of each cell
/// in `buf`; `from` is where the record began. Returns false when the row limit is reached.
fn end_record(csv: &mut Csv, buf: &[u8], record: &mut Vec<u32>, from: usize, max_rows: usize) -> bool {
    let cells: Vec<(usize, usize)> = {
        let mut start = from;
        record.iter().map(|&e| {
            let r = (start, e as usize);
            start = e as usize;
            r
        }).collect()
    };
    if csv.headers.is_empty() && cells.len() == 1 && cells[0].0 == cells[0].1 {
        return true; // blank lines before the header
    }
    if csv.headers.is_empty() {
        // The header row: its text is kept apart so the cell buffer holds data rows only.
        csv.headers = cells.iter().map(|&(a, b)| String::from_utf8_lossy(&buf[a..b]).into_owned()).collect();
        return true;
    }
    if cells.len() == 1 && cells[0].0 == cells[0].1 && csv.headers.len() > 1 {
        return true; // a blank line
    }
    if csv.rows >= max_rows {
        csv.truncated = true;
        return false;
    }
    let n = csv.headers.len();
    if cells.len() != n {
        csv.ragged += 1;
    }
    for c in 0..n {
        let piece: &[u8] = cells.get(c).map_or(&[], |&(a, b)| &buf[a..b]);
        csv.text.push_str(&String::from_utf8_lossy(piece));
        csv.ends.push(csv.text.len() as u32);
    }
    csv.rows += 1;
    true
}

/// Header words that suggest a column holds a time.
const TIME_WORDS: [&str; 12] = ["time", "date", "created", "modified", "written", "lastwrite", "last write", "accessed", "start", "end", "when", "stamp"];

/// How many of the first filled cells of a column read as times (0.0 to 1.0).
fn time_share(csv: &Csv, col: usize) -> f64 {
    let (mut seen, mut ok) = (0, 0);
    for r in 0..csv.rows {
        let v = csv.cell(r, col).trim();
        if v.is_empty() {
            continue;
        }
        seen += 1;
        if hfs_case::timeline_extra::parse_time_text(v, 0).is_some() {
            ok += 1;
        }
        if seen >= 25 {
            break;
        }
    }
    if seen == 0 {
        0.0
    } else {
        f64::from(ok) / f64::from(seen)
    }
}

/// The column most likely to hold the event time: a column whose header says so and whose cells read as times, else any
/// column whose cells all read as times.
pub fn guess_time_column(csv: &Csv) -> Option<usize> {
    let named = (0..csv.headers.len()).filter(|&c| TIME_WORDS.iter().any(|w| csv.headers[c].to_lowercase().contains(w))).map(|c| (c, time_share(csv, c))).filter(|x| x.1 >= 0.5).max_by(|a, b| a.1.total_cmp(&b.1).then(b.0.cmp(&a.0)));
    named.map(|x| x.0).or_else(|| (0..csv.headers.len()).find(|&c| time_share(csv, c) >= 0.99))
}

/// The column most likely to say what the row is about (a name, path or message), other than the time column.
pub fn guess_name_column(csv: &Csv, time_col: usize) -> usize {
    const WORDS: [&str; 12] = ["name", "filename", "file name", "path", "fullpath", "sourcefile", "message", "description", "title", "keyname", "target", "command"];
    for w in WORDS {
        if let Some(c) = (0..csv.headers.len()).find(|&c| c != time_col && csv.headers[c].to_lowercase().replace(' ', "") == w.replace(' ', "")) {
            return c;
        }
    }
    (0..csv.headers.len()).find(|&c| c != time_col).unwrap_or(0)
}

/// The zone a run's zone-less times are in: HFS Triage writes them in its evidence item's zone (the run's command names
/// the evidence); any other tool is read as UTC.
fn zone_of_run(run: &Run, zones: &[(i64, String)]) -> Zone {
    if run.tool != "HFS Triage" {
        return Zone::utc();
    }
    let id = run.command.split_whitespace().skip_while(|w| *w != "evidence").nth(1).and_then(|w| w.parse::<i64>().ok());
    id.and_then(|id| zones.iter().find(|z| z.0 == id)).and_then(|z| Zone::parse(&z.1).ok()).unwrap_or_else(Zone::utc)
}

/// The zone the "Add to Timeline" form starts with: the evidence's zone, as the fixed offset (`+hh:mm`) it had at the
/// CSV's first readable time (the import takes one offset, so a zone with daylight saving is pinned to that moment).
/// A run of HFS Triage uses the evidence it names; any other run uses the case's evidence zone when every evidence
/// item has the same one. Falls back to `UTC`.
fn default_import_zone(run: &Run, zones: &[(i64, String)], csv: &Csv, time_col: usize) -> String {
    let zone = if run.tool == "HFS Triage" {
        zone_of_run(run, zones)
    } else {
        match zones.first() {
            Some(first) if zones.iter().all(|z| z.1 == first.1) => Zone::parse(&first.1).unwrap_or_else(|_| Zone::utc()),
            _ => Zone::utc(),
        }
    };
    let wall = (0..csv.rows).find_map(|r| hfs_case::timeline_extra::parse_time_text(csv.cell(r, time_col).trim(), 0));
    let Some(wall) = wall else { return "UTC".to_string() };
    let off = wall - zone.wall_to_unix(wall);
    if off == 0 {
        return "UTC".to_string();
    }
    let (sign, a) = if off < 0 { ('-', -off) } else { ('+', off) };
    format!("{sign}{:02}:{:02}", a / 3600, a % 3600 / 60)
}

/// A time cell as an instant: a time that carries its own zone (Z, +hh:mm, epoch) is taken as written; a zone-less one is
/// a wall-clock time in `zone`.
fn time_cell_instant(text: &str, zone: &Zone) -> Option<i64> {
    let as_utc = hfs_case::timeline_extra::parse_time_text(text, 0)?;
    let zoneless = hfs_case::timeline_extra::parse_time_text(text, 3_600) != Some(as_utc);
    Some(if zoneless { zone.wall_to_unix(as_utc) } else { as_utc })
}

/// The CSV's rows as timeline rows: the time from `time_col` (zone-less times read at `offset` seconds east of UTC), the
/// name from `name_col`, and every other filled column as `Column: value` in the detail. Returns the rows and how many CSV
/// rows had no readable time.
pub fn timeline_rows(csv: &Csv, time_col: usize, name_col: usize, offset: i64) -> (Vec<hfs_case::timeline_extra::ImportRow>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0;
    for r in 0..csv.rows {
        let Some(time) = hfs_case::timeline_extra::parse_time_text(csv.cell(r, time_col), offset) else {
            skipped += 1;
            continue;
        };
        let name = csv.cell(r, name_col).trim().to_string();
        let detail = (0..csv.headers.len()).filter(|&c| c != name_col && !csv.cell(r, c).trim().is_empty()).map(|c| format!("{}: {}", csv.headers[c], csv.cell(r, c).trim())).collect::<Vec<_>>().join("; ");
        out.push(hfs_case::timeline_extra::ImportRow { time, name: if name.is_empty() { format!("row {}", r + 1) } else { name }, detail });
    }
    (out, skipped)
}

fn read_runs(case: &Path) -> Vec<Run> {
    let mut name = case.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    name.push_str(".hfsout");
    let dir = case.with_file_name(name).join("eztools");
    let mut runs = Vec::new();
    let Ok(rd) = std::fs::read_dir(&dir) else { return runs };
    for d in rd.flatten().filter(|d| d.path().is_dir()) {
        let Ok(text) = std::fs::read_to_string(d.path().join("run.json")) else { continue };
        let Ok(j) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        let s = |k: &str| j.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let folder_name = d.file_name().to_string_lossy().into_owned();
        // 2026-10-24-19-04-51-AmcacheParser -> 2026-10-24 19:04:51 UTC
        let when = match folder_name.get(..19) {
            Some(t) if t.len() == 19 => format!("{} {} UTC", &t[..10], t[11..].replace('-', ":")),
            _ => folder_name.clone(),
        };
        let outputs = j
            .get("outputs")
            .and_then(|o| o.as_array())
            .map(|a| a.iter().map(|o| Output { name: o.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(), size: o.get("size").and_then(|v| v.as_u64()).unwrap_or(0), sha256: o.get("sha256").and_then(|v| v.as_str()).unwrap_or("").to_string() }).collect())
            .unwrap_or_default();
        runs.push(Run { folder: d.path(), tool: s("tool"), version: s("version"), when, command: s("command"), exit_code: j.get("exit_code").and_then(|v| v.as_i64()), inputs: j.get("input_files").and_then(|v| v.as_u64()).unwrap_or(0), outputs });
    }
    runs.sort_by(|a, b| b.folder.cmp(&a.folder));
    runs
}

/// Where a triage finding points (from the trailing columns of 01-findings.csv, or its "Where to look" label).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FindingGoto {
    /// "event", "artifact", "file", or "" (no stored row: `source` names the nearest list).
    pub kind: String,
    pub id: i64,
    pub volume: i64,
    pub path: String,
    pub source: String,
}

/// The target of one row of a findings sheet; `None` when the sheet is not a findings sheet.
pub fn finding_goto(csv: &Csv, row: usize) -> Option<FindingGoto> {
    let col = |name: &str| csv.headers.iter().position(|h| h == name);
    let source = csv.cell(row, col("Where to look")?).to_string();
    let get = |name: &str| col(name).map(|c| csv.cell(row, c).to_string()).unwrap_or_default();
    Some(FindingGoto { kind: get("Target kind"), id: get("Target id").parse().unwrap_or(0), volume: get("Volume").parse().unwrap_or(0), path: get("Target path"), source })
}

/// A cell that reads like a Windows/Unix file path or a file name with an extension, as a path inside the evidence
/// (forward slashes, no drive letter, no `\\?\`, `.\` or `%var%` prefix). `None` for anything else (times, hashes, messages).
pub fn evidence_path(cell: &str) -> Option<String> {
    let mut s = cell.trim().trim_matches('"').trim();
    s = s.strip_prefix("\\\\?\\").unwrap_or(s);
    s = s.strip_prefix("\\??\\").unwrap_or(s);
    if s.is_empty() || s.len() > 520 || s.contains(['\n', '\r', '|', '<', '>', '*', '?']) {
        return None;
    }
    // Drive letter ("C:\...") or a leading environment variable ("%systemroot%\...").
    if s.len() >= 2 && s.as_bytes()[1] == b':' && s.as_bytes()[0].is_ascii_alphabetic() {
        s = &s[2..];
    } else if s.starts_with('%') {
        s = s[1..].split_once('%').map_or(s, |(_, rest)| rest);
    }
    let p = s.replace('\\', "/");
    let p = p.trim_start_matches("./").trim_matches('/').to_string();
    let name = p.rsplit('/').next().unwrap_or("");
    // A file name needs a short alphanumeric extension; this rules out times, numbers and sentences.
    let ext_ok = name.rsplit_once('.').is_some_and(|(stem, ext)| !stem.is_empty() && (1..=8).contains(&ext.len()) && ext.chars().all(|c| c.is_ascii_alphanumeric()) && ext.chars().any(|c| c.is_ascii_alphabetic()));
    (ext_ok && (!name.contains(' ') || p.contains('/'))).then_some(p)
}

/// The distinct evidence paths named by the cells of a row (a path column, a target, a source file...).
pub fn row_file_paths(csv: &Csv, row: usize) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for c in 0..csv.headers.len() {
        let cell = csv.cell(row, c);
        if let Some(p) = evidence_path(cell) {
            if !out.iter().any(|(q, _)| q.eq_ignore_ascii_case(&p)) {
                out.push((p, cell.trim().to_string()));
            }
        }
    }
    out
}

/// The filter bar of the Findings view (a findings sheet): severities shown, one area, words in the finding, targeted only.
#[derive(Clone, PartialEq)]
struct FindingFilter {
    /// High, Medium, Info.
    sev: [bool; 3],
    area: String,
    text: String,
    targeted: bool,
}

impl Default for FindingFilter {
    fn default() -> Self {
        Self { sev: [true; 3], area: String::new(), text: String::new(), targeted: false }
    }
}

fn is_findings(csv: &Csv) -> bool {
    ["Severity", "Area", "Finding", "Where to look"].iter().all(|h| csv.headers.iter().any(|x| x == h))
}

/// Rows of each severity (High, Medium, Info) of a findings sheet.
fn severity_counts(csv: &Csv) -> [usize; 3] {
    let Some(c) = csv.headers.iter().position(|h| h == "Severity") else { return [0; 3] };
    let mut n = [0usize; 3];
    for r in 0..csv.rows {
        n[match csv.cell(r, c) {
            "High" => 0,
            "Medium" => 1,
            _ => 2,
        }] += 1;
    }
    n
}

/// The column filters a filter bar stands for, as (column name, filter text).
fn finding_filters(f: &FindingFilter) -> Vec<(&'static str, String)> {
    let names = ["High", "Medium", "Info"];
    let mut v = Vec::new();
    if f.sev != [true; 3] {
        let on: Vec<&str> = (0..3).filter(|&i| f.sev[i]).map(|i| names[i]).collect();
        // No severity ticked: a filter that nothing matches.
        v.push(("Severity", if on.is_empty() { "=none".to_string() } else { on.join("|") }));
    }
    if !f.area.is_empty() {
        v.push(("Area", format!("={}", f.area)));
    }
    if !f.text.trim().is_empty() {
        v.push(("Finding", f.text.trim().to_string()));
    }
    if f.targeted {
        v.push(("Relevance", "=Targeted".to_string()));
    }
    v
}

pub struct ResultsUi {
    ff: FindingFilter,
    fcounts: [usize; 3],
    /// Set by "Go to evidence" on a finding; the app opens the tab and clears it.
    pub goto: Option<FindingGoto>,
    /// Set by "Show file in evidence" on any row: the path (in evidence form) to find in the File System tab.
    pub file_goto: Option<String>,
    /// Set by "Show in Timeline" on a time cell: time, kind, group, source, name. The app opens the Timeline and clears it.
    pub timeline_request: Option<(i64, String, String, String, String)>,
    /// Each evidence item's time zone name (id, IANA name), set by the app: HFS's own sheets show times in that zone.
    pub evidence_zones: Vec<(i64, String)>,
    /// Rows of the file being shown that carry a bookmark, and whether that must be read from the case again.
    marked: std::collections::HashSet<i64>,
    marks_stale: bool,
    scanned: bool,
    runs: Vec<Run>,
    /// (run, output) being shown.
    sel: Option<(usize, usize)>,
    csv: Option<Csv>,
    loading: Option<Receiver<Result<Csv, String>>>,
    table: TableState,
    row: Option<usize>,
    note: String,
    check: Option<(bool, String)>,
    auto: bool,
    want_findings: bool,
    /// The "Add to Timeline" form for the CSV being shown.
    import: Option<ImportForm>,
    /// The timeline import was done: the case must be read again.
    imported: bool,
}

/// The choices for turning a tool CSV into timeline rows.
struct ImportForm {
    time_col: usize,
    name_col: usize,
    /// How times that name no zone are read: `UTC` or `+hh:mm`.
    zone: String,
    name: String,
}

impl ResultsUi {
    pub fn new() -> Self {
        Self { ff: FindingFilter::default(), fcounts: [0; 3], goto: None, file_goto: None, marked: Default::default(), marks_stale: false, scanned: false, runs: Vec::new(), sel: None, csv: None, loading: None, table: TableState::new(0, None), row: None, note: String::new(), check: None, auto: false, want_findings: false, import: None, imported: false, timeline_request: None, evidence_zones: Vec::new() }
    }

    /// Look at the work folder again (after a tool ran).
    pub fn rescan(&mut self) {
        self.scanned = false;
    }

    /// After a triage: show its findings sheet when the tab is next drawn.
    pub fn show_findings_next(&mut self) {
        self.scanned = false;
        self.want_findings = true;
    }

    fn file_of(&self, run: usize, out: usize) -> PathBuf {
        self.runs[run].folder.join("out").join(&self.runs[run].outputs[out].name)
    }

    fn open_output(&mut self, ctx: &egui::Context, run: usize, out: usize) {
        let path = self.file_of(run, out);
        self.sel = Some((run, out));
        self.csv = None;
        self.row = None;
        self.check = None;
        self.note.clear();
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let r = std::fs::read(&path).map(|d| parse_csv(&d, MAX_ROWS)).map_err(|e| format!("{}: {e}", path.display()));
            let _ = tx.send(r);
            ctx.request_repaint();
        });
        self.loading = Some(rx);
    }

    /// Draw the tab. Returns true when bookmarks were added.
    pub fn show(&mut self, ui: &mut egui::Ui, case: &Path) -> bool {
        let mut bm_req: Option<(usize, String)> = None;
        let mut goto_row: Option<usize> = None;
        let mut file_req: Option<String> = None;
        let mut timeline_req: Option<(i64, String, String, String, String)> = None;
        if !self.scanned {
            self.runs = read_runs(case);
            self.scanned = true;
            self.sel = None;
            self.csv = None;
            if std::mem::take(&mut self.want_findings) {
                // The newest run is first; a triage run has its findings sheet as an output.
                let found = self.runs.first().filter(|r| r.tool == "HFS Triage").and_then(|r| r.outputs.iter().position(|o| o.name == "01-findings.csv"));
                if let Some(o) = found {
                    let ctx = ui.ctx().clone();
                    self.open_output(&ctx, 0, o);
                }
            }
        }
        // Screenshot hook: HFS_GUI_RESULTS="tool|file name part|row".
        if !self.auto {
            self.auto = true;
            if let Ok(spec) = std::env::var("HFS_GUI_RESULTS") {
                let parts: Vec<&str> = spec.split('|').collect();
                let tool = parts.first().copied().unwrap_or("");
                let want = parts.get(1).copied().unwrap_or("");
                let found = self.runs.iter().enumerate().find_map(|(r, run)| run.tool.eq_ignore_ascii_case(tool).then(|| run.outputs.iter().position(|o| o.name.to_lowercase().contains(&want.to_lowercase())).map(|o| (r, o))).flatten());
                if let Some((r, o)) = found {
                    let ctx = ui.ctx().clone();
                    self.open_output(&ctx, r, o);
                    self.row = parts.get(2).and_then(|n| n.parse().ok());
                }
            }
        }
        if let Some(rx) = &self.loading {
            if let Ok(r) = rx.try_recv() {
                match r {
                    Ok(csv) => {
                        self.marks_stale = true;
                        self.ff = FindingFilter::default();
                        self.fcounts = severity_counts(&csv);
                        self.table = TableState::new(csv.headers.len(), None);
                        self.csv = Some(csv);
                    }
                    Err(e) => self.note = e,
                }
                self.loading = None;
            } else {
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
            }
        }

        let mut open: Option<(usize, usize)> = None;
        egui::Panel::left("tr_runs").resizable(true).default_size(330.0).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Tool runs").strong());
                if ui.small_button("Refresh").clicked() {
                    self.scanned = false;
                    self.marks_stale = true;
                }
            });
            if self.runs.is_empty() {
                ui.label(RichText::new("Nothing yet. Right-click files in the File System tab > Send to > an Eric Zimmerman tool; what it writes appears here.").weak());
            }
            egui::ScrollArea::vertical().show(ui, |ui| {
                for (r, run) in self.runs.iter().enumerate() {
                    let csvs: Vec<usize> = (0..run.outputs.len()).filter(|&o| run.outputs[o].name.to_lowercase().ends_with(".csv")).collect();
                    let title = format!("{} {} - {}", run.tool, run.version, run.when);
                    let color = if run.exit_code == Some(0) { ui.visuals().text_color() } else { BAD };
                    egui::CollapsingHeader::new(RichText::new(title).color(color)).id_salt(("tr_run", r)).default_open(self.sel.is_some_and(|s| s.0 == r) || r == 0).show(ui, |ui| {
                        ui.label(RichText::new(format!("{} input file(s), exit code {}", run.inputs, run.exit_code.map_or("none".to_string(), |c| c.to_string()))).weak());
                        if csvs.is_empty() {
                            ui.label(RichText::new("No CSV output").weak());
                        }
                        for o in csvs {
                            let out = &run.outputs[o];
                            let selected = self.sel == Some((r, o));
                            let resp = ui.selectable_label(selected, format!("{} ({})", out.name, crate::fmt::human(out.size)));
                            if resp.clicked() && !selected {
                                open = Some((r, o));
                            }
                            resp.context_menu(|ui| {
                                if !crate::artifact_info::menu(ui, &run.tool) && !crate::artifact_info::menu(ui, &out.name) {
                                    ui.label(RichText::new("No definition for this tool's output").weak());
                                }
                            });
                        }
                    });
                }
            });
        });
        if let Some((r, o)) = open {
            let ctx = ui.ctx().clone();
            self.open_output(&ctx, r, o);
        }

        // The selected row's fields.
        egui::Panel::bottom("tr_detail").resizable(true).default_size(170.0).show(ui, |ui| match (&self.csv, self.row) {
            (Some(csv), Some(r)) if r < csv.rows => {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Row {}", r + 1)).strong());
                    if let Some(flag) = crate::flagui::bookmark_menu_button(ui, "Bookmark") {
                        bm_req = Some((r, flag));
                    }
                    if finding_goto(csv, r).is_some() && ui.button("Go to evidence").on_hover_text("Open the row this finding is about in its own tab").clicked() {
                        goto_row = Some(r);
                    }
                    let files = row_file_paths(csv, r);
                    if !files.is_empty() {
                        ui.menu_button("Show file in evidence", |ui| {
                            for (p, shown) in &files {
                                if ui.button(shown).clicked() {
                                    file_req = Some(p.clone());
                                    ui.close();
                                }
                            }
                        });
                    }
                    if ui.small_button("Copy row").clicked() {
                        let text = (0..csv.headers.len()).filter(|&c| !csv.cell(r, c).is_empty()).map(|c| format!("{}: {}", csv.headers[c], csv.cell(r, c))).collect::<Vec<_>>().join("\n");
                        ui.ctx().copy_text(text);
                    }
                });
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for c in 0..csv.headers.len() {
                        let v = csv.cell(r, c);
                        if !v.is_empty() {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(&csv.headers[c]).weak());
                                ui.add(egui::Label::new(v).selectable(true));
                            });
                        }
                    }
                });
            }
            _ => {
                ui.label("Select a row to see all its fields.");
            }
        });

        if std::mem::take(&mut self.marks_stale) {
            self.marked = match self.sel {
                Some((r, o)) if self.csv.is_some() && r < self.runs.len() => {
                    let run = &self.runs[r];
                    hfs_case::Case::open(case).and_then(|c| c.tool_result_marks(&format!("{} - {} ({})", run.tool, run.outputs[o].name, run.when))).unwrap_or_default()
                }
                _ => Default::default(),
            };
        }
        egui::CentralPanel::default().show(ui, |ui| {
            let Some((r, o)) = self.sel else {
                ui.label("Choose a result file on the left.");
                return;
            };
            let (run, out) = (self.runs[r].clone(), self.runs[r].outputs[o].clone());
            let path = self.file_of(r, o);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(&out.name).strong());
                ui.label(RichText::new(format!("from {} {}", run.tool, run.version)).weak());
                if ui.small_button("Check SHA-256").on_hover_text("Compare the file with the hash recorded when the tool ran").clicked() {
                    self.check = Some(match hfs_case::eztools::sha256_file(&path) {
                        Ok(h) if h.eq_ignore_ascii_case(&out.sha256) => (true, "unchanged since the tool ran".to_string()),
                        Ok(_) => (false, "DIFFERENT from the hash recorded when the tool ran".to_string()),
                        Err(e) => (false, format!("could not read: {e}")),
                    });
                }
                if let Some((ok, text)) = &self.check {
                    ui.label(RichText::new(text).color(if *ok { GOOD } else { BAD }));
                }
                if ui.small_button("Show folder").clicked() {
                    let _ = std::process::Command::new("explorer.exe").arg(format!("/select,{}", path.display())).spawn();
                }
            });
            ui.label(RichText::new(&run.command).weak().small());
            if !self.note.is_empty() {
                ui.colored_label(WARN, &self.note);
            }
            let Some(csv) = &self.csv else {
                if self.loading.is_some() {
                    ui.label("Reading...");
                }
                return;
            };
            if csv.truncated {
                ui.colored_label(WARN, format!("Showing the first {} rows; the whole file is on disk (Show folder). Case data over time is in the Timeline tab.", crate::fmt::thousands(csv.rows as u64)));
            }
            if csv.ragged > 0 {
                ui.colored_label(WARN, format!("{} row(s) had a different number of fields than the header and were padded or cut.", csv.ragged));
            }
            // Add the whole CSV to the Timeline as rows of its own (so it plots on the same graph as everything else).
            ui.horizontal_wrapped(|ui| {
                if ui.button("Add to Timeline...").on_hover_text("Turn this CSV into Timeline rows: pick the column that holds the time").clicked() {
                    let tc = guess_time_column(csv).unwrap_or(0);
                    self.import = Some(ImportForm { time_col: tc, name_col: guess_name_column(csv, tc), zone: default_import_zone(&run, &self.evidence_zones, csv, tc), name: format!("{} {}", run.tool, out.name.trim_end_matches(".csv").trim_end_matches(".CSV")) });
                }
                if self.import.is_some() && ui.small_button("Cancel").clicked() {
                    self.import = None;
                }
            });
            let mut do_import = false;
            if let Some(form) = &mut self.import {
                ui.group(|ui| {
                    ui.label(RichText::new("ADD TO TIMELINE").strong().small());
                    let col_pick = |ui: &mut egui::Ui, id: &str, label: &str, v: &mut usize| {
                        ui.horizontal(|ui| {
                            ui.label(label);
                            egui::ComboBox::from_id_salt(id).selected_text(csv.headers.get(*v).cloned().unwrap_or_default()).show_ui(ui, |ui| {
                                for (i, h) in csv.headers.iter().enumerate() {
                                    ui.selectable_value(v, i, h);
                                }
                            });
                        });
                    };
                    col_pick(ui, "tl_imp_time", "Time column", &mut form.time_col);
                    col_pick(ui, "tl_imp_name", "Name column", &mut form.name_col);
                    ui.horizontal(|ui| {
                        ui.label("Times with no zone are");
                        ui.add(egui::TextEdit::singleline(&mut form.zone).desired_width(70.0).hint_text("UTC or +hh:mm"));
                        ui.label("(starts as the evidence's zone; a time that says Z or +hh:mm keeps its own)");
                    });
                    ui.horizontal(|ui| {
                        ui.label("Name in the Timeline");
                        ui.add(egui::TextEdit::singleline(&mut form.name).desired_width(280.0));
                    });
                    let offset = hfs_case::timeline_extra::parse_offset(&form.zone);
                    let share = time_share(csv, form.time_col);
                    let ok = offset.is_some() && !form.name.trim().is_empty() && share > 0.0;
                    if offset.is_none() {
                        ui.colored_label(WARN, "The zone must be UTC or an offset such as +02:00 or -0500.");
                    } else if share < 0.5 {
                        ui.colored_label(WARN, "Few of the first cells in the time column read as times; check the column.");
                    }
                    if csv.truncated {
                        ui.colored_label(WARN, format!("Only the first {} rows are loaded here; only those are added.", crate::fmt::thousands(csv.rows as u64)));
                    }
                    if ui.add_enabled(ok, egui::Button::new("Add to Timeline")).clicked() {
                        do_import = true;
                    }
                });
            }
            if do_import {
                if let Some(form) = self.import.take() {
                    let (rows, skipped) = timeline_rows(csv, form.time_col, form.name_col, hfs_case::timeline_extra::parse_offset(&form.zone).unwrap_or(0));
                    if rows.is_empty() {
                        self.note = "no row of that column has a readable time, nothing was added".to_string();
                    } else {
                        let source = path.display().to_string();
                        let col = csv.headers.get(form.time_col).cloned().unwrap_or_default();
                        match hfs_case::Case::open(case).and_then(|mut c| c.add_timeline_import(&form.name, &source, &run.tool, &col, form.zone.trim(), &rows, skipped)) {
                            Ok(_) => {
                                self.note = format!("{} row(s) added to the Timeline as \"{}\"{}", rows.len(), form.name.trim(), if skipped > 0 { format!(" ({skipped} without a readable time were left out)") } else { String::new() });
                                self.imported = true;
                            }
                            Err(e) => self.note = format!("could not add to the Timeline: {e}"),
                        }
                    }
                }
            }
            // The Findings view: counts, severity / area / word filters, and a hint about the evidence jump.
            if is_findings(csv) {
                let before = self.ff.clone();
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("FINDINGS").strong().small());
                    for (i, (name, color)) in [("High", BAD), ("Medium", WARN), ("Info", Color32::GRAY)].into_iter().enumerate() {
                        ui.checkbox(&mut self.ff.sev[i], RichText::new(format!("{name} ({})", self.fcounts[i])).color(color).strong());
                    }
                    ui.separator();
                    ui.label("Area");
                    let areas: Vec<String> = match csv.headers.iter().position(|h| h == "Area") {
                        Some(c) => (0..csv.rows).map(|r| csv.cell(r, c).to_string()).collect::<std::collections::BTreeSet<_>>().into_iter().collect(),
                        None => Vec::new(),
                    };
                    egui::ComboBox::from_id_salt("fnd_area").selected_text(if self.ff.area.is_empty() { "All" } else { self.ff.area.as_str() }).show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.ff.area, String::new(), "All");
                        for a in areas {
                            ui.selectable_value(&mut self.ff.area, a.clone(), a);
                        }
                    });
                    ui.add(egui::TextEdit::singleline(&mut self.ff.text).desired_width(160.0).hint_text("words in the finding"));
                    if csv.headers.iter().any(|h| h == "Relevance") {
                        ui.checkbox(&mut self.ff.targeted, "Targeted only").on_hover_text("Only hides the other findings in this view; none is removed from the sheet");
                    }
                    if ui.small_button("Reset").clicked() {
                        self.ff = FindingFilter::default();
                    }
                });
                if self.ff != before {
                    // The bar owns the Severity, Area, Finding and Relevance column filters of this table.
                    for name in ["Severity", "Area", "Finding", "Relevance"] {
                        if let Some(c) = csv.headers.iter().position(|h| h == name) {
                            self.table.view.set_filter(c, String::new());
                        }
                    }
                    for (name, text) in finding_filters(&self.ff) {
                        if let Some(c) = csv.headers.iter().position(|h| h == name) {
                            self.table.view.set_filter(c, text);
                        }
                    }
                }
                ui.label(RichText::new("Select a row, then Go to evidence (or double-click it) to open what the finding is about. The sheet is a list of pointers, not conclusions.").weak().small());
            }
            ui.separator();
            let headers: Vec<&str> = csv.headers.iter().map(String::as_str).collect();
            {
                let text = |r: usize, c: usize| csv.cell(r, c).to_string();
                let key = |r: usize, c: usize| Key::auto(csv.cell(r, c));
                self.table.update(csv.rows, &text, &key, None);
                self.table.status(ui, csv.rows, &out.name, &headers, &text);
            }
            let TableState { view, visible, .. } = &mut self.table;
            let findings_sheet = is_findings(csv);
            let mut filter_req: Option<(usize, String)> = None;
            let mut clicked = None;
            let mut goto_pos: Option<usize> = None;
            let selected = self.row;
            let marked = &self.marked;
            let evidence_zones = &self.evidence_zones;
            egui::ScrollArea::horizontal().show(ui, |ui| {
                let table = TableBuilder::new(ui).striped(true).resizable(true).sense(egui::Sense::click()).column(Column::exact(28.0));
                let specs: Vec<Column> = headers.iter().map(|_| Column::initial(140.0).at_least(40.0).clip(true)).collect();
                let shown_cols = view.shown();
                let header_names: Vec<&str> = headers.clone();
                view.add_columns(table, &specs)
                    .header(22.0, |mut h| {
                        h.col(|ui| {
                            ui.label(RichText::new("\u{2605}").strong()).on_hover_text("Bookmarked");
                        });
                        view.header_cells(&mut h, &header_names)
                    })
                    .body(|body| {
                        body.rows(20.0, visible.len(), |mut row| {
                            let pos = visible[row.index()];
                            row.set_selected(selected == Some(pos));
                            row.col(|ui| {
                                if marked.contains(&(pos as i64)) {
                                    ui.label(RichText::new("\u{2605}").color(WARN).strong()).on_hover_text("Bookmarked");
                                }
                            });
                            let mut cells = crate::columns::Cells::new();
                            for c in 0..headers.len() {
                                let sev_col = findings_sheet && headers[c] == "Severity";
                                cells.col(move |ui| {
                                    let v = csv.cell(pos, c);
                                    if sev_col {
                                        let color = match v {
                                            "High" => BAD,
                                            "Medium" => WARN,
                                            _ => Color32::GRAY,
                                        };
                                        ui.label(RichText::new(v).color(color).strong());
                                    } else {
                                        ui.label(v);
                                    }
                                });
                            }
                            cells.flush(&mut row, &shown_cols);
                            if row.response().clicked() {
                                clicked = Some(pos);
                            }
                            if row.response().double_clicked() && finding_goto(csv, pos).is_some() {
                                goto_row = Some(pos);
                            }
                            row.response().context_menu(|ui| {
                                if finding_goto(csv, pos).is_some() && ui.button("Go to evidence").clicked() {
                                    goto_row = Some(pos);
                                    ui.close();
                                }
                                // A category cell (ShimCache, Jump List ...) first; else the tool or file the rows came from.
                                let shown = crate::artifact_info::menu_for_cells(ui, (0..headers.len()).map(|c| csv.cell(pos, c)));
                                if shown == 0 && !crate::artifact_info::menu(ui, &run.tool) {
                                    crate::artifact_info::menu(ui, &out.name);
                                }
                                // Any cell that reads as a time (prefetch LastRun, PreviousRun0..) can open the Timeline on that moment.
                                // HFS's own sheets show times in the evidence item's zone; other tools' zone-less times are read as UTC.
                                let zone = zone_of_run(&run, evidence_zones);
                                let name_col = guess_name_column(csv, usize::MAX);
                                for c in 0..headers.len() {
                                    let v = csv.cell(pos, c).trim();
                                    if v.is_empty() || v.bytes().all(|b| b.is_ascii_digit()) {
                                        continue;
                                    }
                                    let Some(t) = time_cell_instant(v, &zone) else { continue };
                                    if ui.button(format!("Show {} ({}) in Timeline (1 hour either side)", headers[c], v)).on_hover_text(format!("Open the Timeline on this moment so you can see what else happened around it. A time with no zone is read as {}.", zone.name())).clicked() {
                                        let name = csv.cell(pos, name_col).trim();
                                        timeline_req = Some((t, "around".to_string(), "Tool result".to_string(), format!("{} - {}", run.tool, headers[c]), if name.is_empty() { format!("row {}", pos + 1) } else { name.to_string() }));
                                        ui.close();
                                    }
                                }
                                // Any cell that names a file can be shown in the File System tab.
                                for (p, shown) in row_file_paths(csv, pos) {
                                    let label: String = if shown.chars().count() > 70 { format!("...{}", shown.chars().skip(shown.chars().count() - 67).collect::<String>()) } else { shown };
                                    if ui.button(format!("Show file in evidence: {label}")).clicked() {
                                        file_req = Some(p);
                                        goto_pos = Some(pos);
                                        ui.close();
                                    }
                                }
                                let cells: Vec<String> = (0..headers.len()).map(|c| csv.cell(pos, c).to_string()).collect();
                                if let Some(c) = crate::columns::filter_menu(ui, &headers, &|c| cells[c].clone()) {
                                    filter_req = Some(c);
                                }
                                ui.separator();
                                if let Some(flag) = crate::flagui::bookmark_menu(ui) {
                                    bm_req = Some((pos, flag));
                                }
                            });
                        });
                    });
            });
            if let Some((c, t)) = filter_req {
                self.table.view.set_filter(c, t);
            }
            if let Some(p) = clicked.or(goto_pos) {
                self.row = Some(p);
            }
        });
        if let (Some(r), Some(csv)) = (goto_row, &self.csv) {
            self.row = Some(r);
            self.goto = finding_goto(csv, r);
        }
        if file_req.is_some() {
            self.file_goto = file_req;
        }
        if timeline_req.is_some() {
            self.timeline_request = timeline_req;
        }
        let mut changed = std::mem::take(&mut self.imported);
        if let (Some((row, flag)), Some((r, o)), Some(csv)) = (bm_req, self.sel, &self.csv) {
            let run = &self.runs[r];
            let file = &run.outputs[o].name;
            let fields: Vec<String> = (0..csv.headers.len()).filter(|&c| !csv.cell(row, c).is_empty()).map(|c| format!("{}: {}", csv.headers[c], csv.cell(row, c))).collect();
            let summary = (0..csv.headers.len()).map(|c| csv.cell(row, c)).filter(|v| !v.is_empty()).take(3).collect::<Vec<_>>().join(" | ");
            let mark = hfs_case::timemarks::TimelineMark {
                kind: "tool-result".into(),
                volume_id: None,
                ref_id: row as i64,
                time: None,
                category: "Tool result".into(),
                source: format!("{} - {} ({})", run.tool, file, run.when),
                name: format!("row {}: {}", row + 1, summary),
                detail: fields.join("\n"),
            };
            match hfs_case::Case::open(case).and_then(|mut c| c.bookmark_snapshots(&[mark], "Tool results", "", &flag)) {
                Ok(0) => self.note = "that row is already bookmarked".to_string(),
                Ok(_) => {
                    self.note = "row bookmarked in \"Tool results\"".to_string();
                    self.marks_stale = true;
                    changed = true;
                }
                Err(e) => self.note = format!("could not bookmark: {e}"),
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_that_name_files_become_evidence_paths() {
        assert_eq!(evidence_path(r"C:\Users\Bob\Desktop\a.docx").as_deref(), Some("Users/Bob/Desktop/a.docx"));
        assert_eq!(evidence_path(r"\\?\C:\Windows\System32\cmd.exe").as_deref(), Some("Windows/System32/cmd.exe"));
        assert_eq!(evidence_path(r"%systemroot%\system32\calc.exe").as_deref(), Some("system32/calc.exe"));
        assert_eq!(evidence_path(r".\Users\x\y.lnk").as_deref(), Some("Users/x/y.lnk"));
        assert_eq!(evidence_path("setup.exe").as_deref(), Some("setup.exe"));
        for no in ["", "2026-01-02 03:04:05", "1.5", "High", "a message. With words", "d41d8cd98f00b204e9800998ecf8427e", "C:\\Users\\Bob"] {
            assert_eq!(evidence_path(no), None, "{no}");
        }
        let c = parse_csv(b"Name,Path,Other\nx,C:\\a\\b.txt,c:\\A\\B.TXT\n", 10);
        assert_eq!(row_file_paths(&c, 0).len(), 1);
    }

    #[test]
    fn the_findings_bar_makes_column_filters_that_pick_the_right_rows() {
        use crate::columns::matches;
        let c = parse_csv(b"Severity,Area,Finding,Where to look,Relevance
High,Accounts,a,x,Targeted
Medium,Logons,b,x,General
Info,Logons,c,x,General
", 10);
        assert!(is_findings(&c) && !is_findings(&parse_csv(b"A,B
1,2
", 10)));
        assert_eq!(severity_counts(&c), [1, 1, 1]);
        let f = FindingFilter { sev: [true, true, false], area: "Logons".into(), text: String::new(), targeted: false };
        let filters = finding_filters(&f);
        let col = |name: &str| c.headers.iter().position(|h| h == name).unwrap();
        let shown = |row: usize| filters.iter().all(|(n, t)| matches(t, c.cell(row, col(n))));
        assert_eq!((shown(0), shown(1), shown(2)), (false, true, false));
        let none = FindingFilter { sev: [false; 3], ..FindingFilter::default() };
        assert!((0..3).all(|r| !finding_filters(&none).iter().all(|(n, t)| matches(t, c.cell(r, col(n))))));
        assert!(finding_filters(&FindingFilter::default()).is_empty());
        let t = FindingFilter { targeted: true, ..FindingFilter::default() };
        let tf = finding_filters(&t);
        assert_eq!((0..3).filter(|&r| tf.iter().all(|(n, x)| matches(x, c.cell(r, col(n))))).count(), 1);
    }

    #[test]
    fn findings_rows_give_their_link_target_and_other_sheets_give_none() {
        let text = "Severity,Area,Time,Finding,Detail,Where to look,Relevance,Target kind,Target id,Volume,Target path
High,Accounts,t,w,d,Events: account changes,General,event,4087,5,
Medium,File activity,t,w,d,File system: $SI vs $FN times,General,file,,5,Users/a/b.exe
Info,Detections,t,w,d,Antivirus scan (ClamAV),General,,,,
";
        let c = parse_csv(text.as_bytes(), 100);
        let g = finding_goto(&c, 0).unwrap();
        assert_eq!((g.kind.as_str(), g.id, g.volume), ("event", 4087, 5));
        let g = finding_goto(&c, 1).unwrap();
        assert_eq!((g.kind.as_str(), g.id, g.volume, g.path.as_str()), ("file", 0, 5, "Users/a/b.exe"));
        assert_eq!(finding_goto(&c, 2).unwrap().kind, "");
        let other = parse_csv(b"A,B
1,2
", 10);
        assert!(finding_goto(&other, 0).is_none());
        // An old findings sheet (no target columns) still gives its label for the nearest-list jump.
        let old = parse_csv(b"Severity,Where to look
High,Events: PowerShell
", 10);
        assert_eq!(finding_goto(&old, 0).unwrap().source, "Events: PowerShell");
    }

    #[test]
    fn csv_quotes_breaks_and_bom() {
        let text = "\u{feff}A,B,C\r\n1,\"x,y\",3\r\n\"he said \"\"hi\"\"\",\"line1\nline2\",\r\n\r\n4,5,6";
        let c = parse_csv(text.as_bytes(), 100);
        assert_eq!(c.headers, vec!["A", "B", "C"]);
        assert_eq!(c.rows, 3);
        assert_eq!((c.cell(0, 0), c.cell(0, 1), c.cell(0, 2)), ("1", "x,y", "3"));
        assert_eq!((c.cell(1, 0), c.cell(1, 1), c.cell(1, 2)), ("he said \"hi\"", "line1\nline2", ""));
        assert_eq!((c.cell(2, 0), c.cell(2, 2)), ("4", "6"), "the blank line is skipped and the last row needs no line break");
        assert_eq!((c.truncated, c.ragged), (false, 0));
    }

    #[test]
    fn triage_summary_shape_reads_back() {
        let text = "Group,Step,Status,Rows,File,Note\r\nWeb activity,Browser history,done,371,03-web.csv,\r\nWeb activity,\"Cookies, logins\",not yet,0,,\"only visits, downloads\"\r\n";
        let c = parse_csv(text.as_bytes(), 100);
        assert_eq!(c.rows, 2);
        assert_eq!((c.cell(0, 0), c.cell(0, 3), c.cell(0, 4), c.cell(0, 5)), ("Web activity", "371", "03-web.csv", ""));
        assert_eq!((c.cell(1, 1), c.cell(1, 2), c.cell(1, 5)), ("Cookies, logins", "not yet", "only visits, downloads"));
    }

    #[test]
    fn short_and_long_rows_are_padded_or_cut_and_counted() {
        let c = parse_csv(b"A,B\n1\n1,2,3\n", 100);
        assert_eq!(c.rows, 2);
        assert_eq!((c.cell(0, 0), c.cell(0, 1)), ("1", ""));
        assert_eq!((c.cell(1, 0), c.cell(1, 1)), ("1", "2"));
        assert_eq!(c.ragged, 2);
    }

    #[test]
    fn the_row_limit_stops_reading() {
        let c = parse_csv(b"A\n1\n2\n3\n", 2);
        assert_eq!((c.rows, c.truncated), (2, true));
        assert_eq!(c.cell(1, 0), "2");
        assert_eq!(c.cell(5, 0), "", "out of range is empty, not a panic");
    }

    /// Real tool output (`_work/results_corpus`, skipped when absent) against Python's `csv` module: rows, columns,
    /// ragged rows and the total number of characters in all cells agree.
    #[test]
    fn real_tool_output_reads_like_pythons_csv_module() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../_work/results_corpus");
        let expected: [(&str, usize, usize, usize, usize); 6] = [
            ("EvtxECmd.csv", 46106, 27, 0, 33777237),
            ("MFTECmd.csv", 191272, 33, 0, 76255685),
            ("RECmd.csv", 137, 15, 0, 44006),
            ("LECmd.csv", 24, 27, 0, 13856),
            ("AmcacheParser_UnassociatedFileEntries.csv", 104, 21, 0, 37324),
            ("AntiRenzik_UsrClass.csv", 26, 19, 0, 3345),
        ];
        for (name, rows, cols, ragged, chars) in expected {
            let Ok(data) = std::fs::read(dir.join(name)) else { return };
            let c = parse_csv(&data, MAX_ROWS);
            assert_eq!((c.rows, c.headers.len(), c.ragged, c.truncated), (rows, cols, ragged, false), "{name}");
            let total: usize = (0..c.rows).map(|r| (0..cols).map(|k| c.cell(r, k).chars().count()).sum::<usize>()).sum();
            assert_eq!(total, chars, "{name}: characters in all cells");
        }
    }

    #[test]
    fn empty_input_is_an_empty_table() {
        let c = parse_csv(b"", 10);
        assert_eq!((c.rows, c.headers.len()), (0, 0));
    }

    #[test]
    fn a_time_cell_is_read_in_the_evidence_zone_unless_it_carries_its_own() {
        let ny = Zone::parse("America/New_York").unwrap();
        // 2019-11-12 15:20:16 in New York (EST, UTC-5) is 20:20:16 UTC, as the prefetch detail in the owner's case says.
        let utc = time_cell_instant("2019-11-12 20:20:16", &Zone::utc()).unwrap();
        assert_eq!(time_cell_instant("2019-11-12 15:20:16", &ny), Some(utc));
        assert_eq!(time_cell_instant("2019-11-12 20:20:16Z", &ny), Some(utc));
        assert_eq!(time_cell_instant("2019-11-12 20:20:16", &Zone::utc()), Some(utc));
        let run = |tool: &str| Run { folder: PathBuf::new(), tool: tool.into(), version: String::new(), when: String::new(), command: "triage evidence 2 partition 3".into(), exit_code: Some(0), inputs: 0, outputs: Vec::new() };
        let zones = vec![(1, "UTC".to_string()), (2, "America/New_York".to_string())];
        assert_eq!(zone_of_run(&run("HFS Triage"), &zones).name(), "America/New_York");
        assert_eq!(zone_of_run(&run("PECmd"), &zones).name(), "UTC");
    }

    #[test]
    fn a_tool_csv_becomes_timeline_rows() {
        let csv = parse_csv(
            b"ProgramName,FileKeyLastWriteTimestamp,SHA1,Path\r\nevil,2021-03-04 12:34:56,abc,C:\\x\\evil.exe\r\ngood,2021-03-05T01:00:00Z,,C:\\x\\good.exe\r\nno time,not a time,zzz,C:\\y.exe\r\n,2021-03-06 00:00:00,q,\r\n",
            100,
        );
        assert_eq!(guess_time_column(&csv), Some(1), "the header says time and the cells read as times");
        assert_eq!(guess_name_column(&csv, 1), 3, "Path is the best name; the time column is never the name");
        let (rows, skipped) = timeline_rows(&csv, 1, 3, 0);
        assert_eq!(skipped, 1, "the row whose time is not a time is left out");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].name, "C:\\x\\evil.exe");
        assert_eq!(rows[0].time, 1_614_861_296);
        assert_eq!(rows[0].detail, "ProgramName: evil; FileKeyLastWriteTimestamp: 2021-03-04 12:34:56; SHA1: abc");
        assert!(!rows[1].detail.contains("SHA1"), "empty cells are left out of the detail");
        assert_eq!(rows[2].name, "row 4", "a row with no name gets its row number");
        // A zone-less time is read at the chosen offset; one that names its zone keeps it.
        let (shifted, _) = timeline_rows(&csv, 1, 3, 3_600);
        assert_eq!((shifted[0].time, shifted[1].time), (1_614_861_296 - 3_600, rows[1].time));
        // No header suggests a time: a column whose cells all read as times is still found. Text-only CSVs have none.
        let plain = parse_csv(b"a,b\r\nx,1614861296\r\ny,1614861297\r\n", 100);
        assert_eq!(guess_time_column(&plain), Some(1));
        let words = parse_csv(b"a,b\r\nx,hello\r\n", 100);
        assert_eq!(guess_time_column(&words), None);
    }
}
