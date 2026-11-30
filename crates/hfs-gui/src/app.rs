//! The application window: menus, the five modules and the detail panes.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use hfs_fs::time::Zone;

use crate::data::{self, BookmarkItem, CarvedItem, Counts, EntropyItem, EvidenceItem, FileRow, JournalRow, VolumeItem};
use crate::columns::{Key, TableState};
use crate::fmt;
use crate::meta_ui;
use crate::worker::{self, HsSource, CarveChoice, CarveTarget, EntropyRequest, ExportRequest, Job, JobMsg, Loaded, Reader, ReadRequest};

/// How much of a file the hex, text and picture panes read.
const VIEW_LIMIT: usize = 16 << 20;
const TEXT_CHARS: usize = 200_000;
const SEARCH_LIMIT: usize = 20_000;
const JOURNAL_LIMIT: usize = 50_000;
const SQL_LIMIT: usize = 50_000;

/// Zones offered in the evidence tab's drop-down; any IANA name can be typed instead.
const COMMON_ZONES: [&str; 26] = [
    "UTC",
    "America/New_York",
    "America/Chicago",
    "America/Denver",
    "America/Phoenix",
    "America/Los_Angeles",
    "America/Anchorage",
    "Pacific/Honolulu",
    "America/Toronto",
    "America/Mexico_City",
    "America/Sao_Paulo",
    "Europe/London",
    "Europe/Dublin",
    "Europe/Paris",
    "Europe/Berlin",
    "Europe/Moscow",
    "Africa/Cairo",
    "Africa/Johannesburg",
    "Asia/Dubai",
    "Asia/Kolkata",
    "Asia/Bangkok",
    "Asia/Shanghai",
    "Asia/Tokyo",
    "Asia/Seoul",
    "Australia/Sydney",
    "Pacific/Auckland",
];

/// The file list's table: sorted by name, with a filter row under the header (Name, Size, Modified, Created, Accessed,
/// Signature, Type, MD5, Path).
fn file_table_state() -> TableState {
    let mut t = TableState::new(9, Some((0, true))).named("files");
    t.view.inline_kinds = vec!['t', 'n', 'd', 'd', 'd', 't', 't', 't', 't'];
    t.view.inline_on = true;
    t
}

/// The numbers under the file list: `N of M visible (size) | H highlighted | C checked (size)`.
#[derive(Debug, Default, PartialEq)]
struct FooterStats {
    shown: usize,
    total: usize,
    shown_bytes: u64,
    highlighted: usize,
    checked: usize,
    checked_bytes: u64,
}

/// `visible` are indexes into `list` (rows passing every filter); `highlighted` are the selected row ids; `checked` the
/// ids with a Mark tick (bookmarked). Only shown rows count as highlighted or checked.
fn footer_stats(list: &[FileRow], visible: &[usize], highlighted: &BTreeSet<i64>, checked: &HashMap<i64, String>) -> FooterStats {
    let mut st = FooterStats { shown: visible.len(), total: list.len(), ..Default::default() };
    for &i in visible {
        // `visible` can be a frame behind `list` (a folder change swaps the list first), so skip stale indexes.
        let Some(f) = list.get(i) else { continue };
        let size = if f.is_dir { 0 } else { f.size };
        st.shown_bytes += size;
        st.highlighted += usize::from(highlighted.contains(&f.id));
        if checked.contains_key(&f.id) {
            st.checked += 1;
            st.checked_bytes += size;
        }
    }
    st
}

/// The saved panel layout; HFS_GUI_RIGHTPANE="Details|Bookmark|Filter" opens the side pane on that tab (for screenshots).
fn start_layout() -> crate::prefs::Layout {
    let mut l = crate::prefs::layout();
    if let Ok(tab) = std::env::var("HFS_GUI_RIGHTPANE") {
        l.pane_open = true;
        if !tab.trim().is_empty() {
            l.pane_tab = tab.trim().to_string();
        }
    }
    l
}

/// A time on the wall clock of the volume's evidence zone (UTC when the volume is unknown).
/// Is the file list a plain folder (not one inside the Recycle Bin)? Then items that were deleted from that folder
/// are listed in it, under the name they had.
fn recycled_in_place(mode: &ListMode, folder: &str) -> bool {
    matches!(mode, ListMode::Folder) && !folder.to_lowercase().starts_with("$recycle.bin")
}

/// The name a file is listed under: an item in the Recycle Bin that is listed in the folder it was deleted from
/// carries the name it had there (marked), not its `$R...` name.
fn display_name(f: &FileRow, in_place: bool) -> String {
    match (&f.recycled, in_place) {
        (Some(_), true) => format!("[Recycle Bin] {}", original_name(f, in_place)),
        _ => f.name.clone(),
    }
}

/// The same name without the `[Recycle Bin]` tag (the list draws the tag in its own colour).
fn original_name(f: &FileRow, in_place: bool) -> String {
    match (&f.recycled, in_place) {
        (Some((from, _)), true) => hfs_case::zone::original_location(from).map(|x| x.1).unwrap_or_else(|| f.name.clone()),
        _ => f.name.clone(),
    }
}

fn when(zones: &HashMap<i64, Zone>, volume: i64, t: Option<i64>) -> String {
    match zones.get(&volume) {
        Some(zone) => t.map(|t| zone.format(t)).unwrap_or_default(),
        None => fmt::time(t),
    }
}

const DELETED: Color32 = Color32::from_rgb(210, 90, 90);
/// Files ClamAV flagged: a brighter, bolder red than the one for deleted files.
const MALWARE: Color32 = Color32::from_rgb(255, 40, 40);
const WARN: Color32 = Color32::from_rgb(220, 160, 60);
/// The `[Recycle Bin]` tag in a file list: bright orange, so these rows stand out.
const RECYCLED: Color32 = Color32::from_rgb(255, 120, 0);
const GOOD: Color32 = Color32::from_rgb(90, 180, 110);

/// The major tabs: a name and the tabs (sub-tabs) inside it. A group with one tab shows no second row.
const TAB_GROUPS: &[(&str, &[(Tab, &str)])] = &[
    ("Evidence", &[(Tab::Evidence, "Evidence")]),
    ("Files", &[(Tab::Files, "File System"), (Tab::Gallery, "Gallery"), (Tab::Carved, "Carved Files"), (Tab::Journal, "Change Journal")]),
    ("Analysis", &[(Tab::Artifacts, "Artifacts"), (Tab::History, "Internet History"), (Tab::Events, "Events"), (Tab::Mail, "Email"), (Tab::Timeline, "Timeline")]),
    ("Search", &[(Tab::Keywords, "Keyword Search"), (Tab::Index, "Index Search"), (Tab::HashSets, "Hash Sets"), (Tab::Entropy, "Encryption")]),
    ("Results", &[(Tab::Bookmarks, "Bookmarks"), (Tab::Results, "Tool Results")]),
    ("Advanced", &[(Tab::Sql, "SQL")]),
];

fn tab_group(tab: Tab) -> usize {
    TAB_GROUPS.iter().position(|(_, tabs)| tabs.iter().any(|(t, _)| *t == tab)).unwrap_or(0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Evidence,
    Files,
    Journal,
    Timeline,
    Carved,
    Entropy,
    HashSets,
    Keywords,
    Artifacts,
    History,
    Events,
    Mail,
    Results,
    Index,
    Gallery,
    Bookmarks,
    Sql,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Detail {
    Info,
    Hex,
    Text,
    Picture,
    Native,
    Thumbs,
    Metadata,
}

#[derive(Debug)]
enum ListMode {
    Folder,
    Search(String),
    /// Files whose signature analysis gave this status (MISMATCH, NoExt, Unknown, AllZero, ERROR).
    Signature(String),
    /// Files people made or saved themselves (pictures, video, documents...), by extension, outside system folders.
    UserFiles,
    /// One of the built-in filters of `file_filters` (by id), with counts in the Filter menu and the side pane.
    Filter(String),
    /// Files of one type: by extension or by detected signature (`file_types`).
    FileType(crate::file_types::Kind, String),
}

/// Rows per query while exporting (the whole list is never held in memory at once).
const EXPORT_CHUNK: usize = 50_000;

/// Write all rows of `query` to `dest` as CSV (times in UTC), in chunks, updating `note` with the progress.
fn write_list_csv(case: &std::path::Path, query: &data::ListQuery, dest: &std::path::Path, note: &std::sync::Mutex<String>, ctx: &egui::Context) -> Result<u64, String> {
    use std::io::Write;
    fn field(s: &str) -> String {
        if s.contains([',', '"', '\n', '\r']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    }
    let file = std::fs::File::create(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    let mut w = std::io::BufWriter::new(file);
    let heads = ["Path", "Name", "Folder", "Deleted", "Size", "Created (UTC)", "Modified (UTC)", "Accessed (UTC)", "MFT modified (UTC)", "Signature status", "Signature type", "MD5", "SHA-256", "Entropy", "Known", "Antivirus", "Volume id"];
    w.write_all("\u{feff}".as_bytes()).map_err(|e| e.to_string())?;
    w.write_all((heads.join(",") + "\r\n").as_bytes()).map_err(|e| e.to_string())?;
    let mut done = 0u64;
    loop {
        let rows = query.page(case, done as usize, EXPORT_CHUNK)?;
        for f in &rows {
            let cells = [
                f.path.clone(),
                f.name.clone(),
                if f.is_dir { "folder".to_string() } else { String::new() },
                if f.deleted { "yes".to_string() } else { String::new() },
                if f.is_dir { String::new() } else { f.size.to_string() },
                fmt::time(f.created),
                fmt::time(f.modified),
                fmt::time(f.accessed),
                fmt::time(f.mft_modified),
                f.status.clone().unwrap_or_default(),
                f.sig_type.clone().unwrap_or_default(),
                f.md5.clone().unwrap_or_default(),
                f.sha256.clone().unwrap_or_default(),
                f.entropy.map(|e| format!("{e:.3}")).unwrap_or_default(),
                f.known.map(|k| if k { "known" } else { "unknown" }.to_string()).unwrap_or_default(),
                f.av.clone().unwrap_or_default(),
                f.volume_id.to_string(),
            ];
            w.write_all((cells.iter().map(|c| field(c)).collect::<Vec<_>>().join(",") + "\r\n").as_bytes()).map_err(|e| e.to_string())?;
        }
        done += rows.len() as u64;
        *note.lock().unwrap() = format!("Exporting... {} rows written", fmt::thousands(done));
        ctx.request_repaint();
        if rows.len() < EXPORT_CHUNK {
            break;
        }
    }
    w.flush().map_err(|e| e.to_string())?;
    Ok(done)
}

impl ListMode {
    /// A flat list of files from anywhere (with a Path column), not the contents of one folder.
    fn is_flat(&self) -> bool {
        !matches!(self, ListMode::Folder)
    }
}

/// The signature analysis lists: (menu text, status, what it means).
const SIG_VIEWS: &[(&str, &str, &str)] = &[
    ("Mismatches (content does not fit the extension)", "MISMATCH", "Files whose header says one kind of file and whose extension says another: renamed or disguised files"),
    ("No extension", "NoExt", "Files without an extension (the type is only known from the header)"),
    ("Unknown type", "Unknown", "Files whose header is not a known signature"),
    ("All zeros", "AllZero", "Files whose data is all zero bytes"),
    ("Read errors", "ERROR", "Files that could not be read to the end"),
];

/// Quick filters on the Name column: (menu text, filter).
const QUICK_FILTERS: &[(&str, &str)] = &[
    ("All files", ""),
    ("Pictures", "*.jpg|*.jpeg|*.png|*.gif|*.bmp|*.tif|*.tiff|*.heic|*.webp"),
    ("Documents", "*.doc|*.docx|*.xls|*.xlsx|*.ppt|*.pptx|*.pdf|*.txt|*.rtf|*.odt|*.csv"),
    ("Archives", "*.zip|*.rar|*.7z|*.gz|*.tar|*.cab|*.iso"),
    ("Programs and scripts", "*.exe|*.dll|*.sys|*.msi|*.bat|*.cmd|*.ps1|*.vbs|*.js|*.scr"),
    ("Email", "*.eml|*.msg|*.pst|*.ost|*.mbox|*.mbx"),
    ("Audio and video", "*.mp3|*.wav|*.m4a|*.mp4|*.avi|*.mov|*.mkv|*.wmv"),
    ("Databases and logs", "*.db|*.sqlite|*.sqlite3|*.evtx|*.log|*.edb"),
];

/// "Saved automatically": every change is written to the case file when it happens; this says when the last one was.
fn saved_text(case: &Path) -> String {
    let when = std::fs::metadata(case).and_then(|m| m.modified()).ok();
    let ago = when.and_then(|t| std::time::SystemTime::now().duration_since(t).ok()).map(|d| d.as_secs());
    let utc = when.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| hfs_fs::time::format_utc(d.as_secs() as i64));
    match (ago, utc) {
        (Some(a), Some(u)) => {
            let rel = if a < 60 { "just now".to_string() } else if a < 3600 { format!("{} min ago", a / 60) } else if a < 86_400 { format!("{} h ago", a / 3600) } else { format!("{} days ago", a / 86_400) };
            format!("Saved automatically. Last change to the case file: {rel} ({u} UTC)")
        }
        _ => "Saved automatically".to_string(),
    }
}

struct RunningJob {
    title: String,
    rx: Receiver<JobMsg>,
    text: String,
    fraction: Option<f32>,
    started: Instant,
    /// Set by the Cancel button; the job stops at its next progress point.
    cancel: Arc<AtomicBool>,
    cancellable: bool,
}

/// Column names and rows of a finished SQL query.
type SqlTable = (Vec<String>, Vec<Vec<String>>);

struct NewCase {
    number: String,
    name: String,
    examiner: String,
    /// The folder all cases live in.
    cases_dir: Option<PathBuf>,
    /// An image to add as soon as the case exists.
    image: Option<PathBuf>,
    error: String,
}

/// A volume offered in the Carve dialog.
struct CarveVolume {
    evidence: i64,
    part: usize,
    label: String,
    /// Its file system can be read, so its unallocated space is known; otherwise only the whole partition can be searched.
    readable: bool,
    checked: bool,
}

/// The Export dialog's choices.
struct ExportDialog {
    evidence: i64,
    part: usize,
    /// What can be exported: (label, volume path), the selected item first when there is one.
    choices: Vec<(String, Vec<String>)>,
    choice: usize,
    deleted: bool,
    streams: bool,
    full_paths: bool,
    dest: Option<PathBuf>,
    volume_id: i64,
    /// Set when Start was pressed and the selection holds flagged or unscanned files: the confirmation step.
    warn: Option<hfs_case::export::AvPreview>,
    leave_out: bool,
}

/// One bookmark in the Quick Report's check-box list.
struct ReportMark {
    id: i64,
    folder: String,
    label: String,
    flag: String,
    on: bool,
}

fn report_marks(bookmarks: &[data::BookmarkItem]) -> Vec<ReportMark> {
    let mut v: Vec<ReportMark> = bookmarks
        .iter()
        .map(|b| {
            let label = match (&b.path, b.name.is_empty()) {
                (Some(p), _) if !p.is_empty() => p.clone(),
                (_, false) => format!("{}: {}", b.kind, b.name),
                _ => format!("bookmark {}", b.id),
            };
            ReportMark { id: b.id, folder: b.folder.clone(), label, flag: b.flag.clone(), on: true }
        })
        .collect();
    v.sort_by(|a, b| a.folder.to_lowercase().cmp(&b.folder.to_lowercase()));
    v
}

/// The Quick Report dialog's choices.
struct ReportDialog {
    title: String,
    notes: String,
    /// Every bookmark, whether it goes into the report, grouped by folder when shown.
    marks: Vec<ReportMark>,
    opts: hfs_case::report::ReportOptions,
    dest: Option<PathBuf>,
    /// The last result: the report files written, or what went wrong.
    result: Option<Result<Vec<PathBuf>, String>>,
}

/// The Carve dialog's choices.
struct CarveDialog {
    types: BTreeSet<&'static str>,
    /// The user's own saved signatures, each ticked or not.
    custom: Vec<CustomChoice>,
    volumes: Vec<CarveVolume>,
    whole_partition: bool,
    append: bool,
    export_dir: Option<PathBuf>,
}

/// One of the user's saved signatures in the Carve dialog.
struct CustomChoice {
    sig: hfs_carve::CustomSignature,
    checked: bool,
    /// The Delete button was pressed once; a second press deletes it from the library.
    confirm_delete: bool,
}

fn load_custom(checked: &[String]) -> (Vec<CustomChoice>, Option<String>) {
    match hfs_carve::load_library() {
        Ok(lib) => (lib.into_iter().map(|sig| CustomChoice { checked: checked.iter().any(|n| n.eq_ignore_ascii_case(&sig.name)), sig, confirm_delete: false }).collect(), None),
        Err(e) => (Vec::new(), Some(e)),
    }
}

/// File systems whose allocation map is read (so their unallocated space can be listed).
fn readable_fs(fs: &str) -> bool {
    matches!(fs, "NTFS" | "FAT12" | "FAT16" | "FAT32" | "exFAT")
}

struct Shot {
    path: PathBuf,
    started: Instant,
}

/// What the detail panes show for the selected file.
struct View {
    detail: Detail,
    seq: u64,
    /// The (file id, stream) last asked for.
    requested: Option<(i64, String)>,
    stream: String,
    loaded: Option<Result<Loaded, String>>,
    streams: Vec<(String, u64)>,
    hashes: Vec<(String, String, String, String)>,
    bookmark_note: String,
    /// The viewer is frozen on this file (Lock) while the list selection moves on.
    locked: Option<FileRow>,
    /// Panel sizes and the side pane's state (per user, see `prefs::Layout`), and what was last written.
    layout: crate::prefs::Layout,
    saved_layout: crate::prefs::Layout,
    /// The side pane's Bookmark tab: folder and comment.
    pane_folder: String,
    pane_comment: String,
}

struct Open {
    path: PathBuf,
    name: String,
    examiner: String,
    number: String,
    evidence: Vec<EvidenceItem>,
    volumes: Vec<VolumeItem>,
    counts: Counts,
    log: Vec<(String, String, String)>,
    /// Time zone of each volume (that of its evidence item).
    zones: HashMap<i64, Zone>,
    /// Zone text being edited per evidence item, and the last problem with one.
    tz_edit: HashMap<i64, String>,
    tz_note: Option<(i64, String)>,
    /// Show evidence items removed from the case (struck through), and the reason being typed for a removal.
    show_removed: bool,
    remove_form: Option<(i64, String)>,
    /// The open "compare two volumes" form: (evidence id, first partition, second partition).
    vss_compare: Option<(i64, usize, usize)>,

    vol: Option<i64>,
    folder: String,
    children: HashMap<(i64, String), Vec<String>>,
    list: Vec<FileRow>,
    mode: ListMode,
    /// Folder mode lists everything below the selected folder, not just its direct children.
    recursive: bool,
    /// With subfolders included: leave the folder entries out and list only files.
    recursive_files_only: bool,
    /// The page of a long list shown now (0-based; `SEARCH_LIMIT` rows per page) and how many rows the whole list has.
    page: usize,
    page_total: u64,
    /// What the list was built from; when it changes the list goes back to page 1.
    page_key: String,
    /// "Export list" runs in the background: its running flag and the last message.
    export_busy: Arc<AtomicBool>,
    export_note: Arc<std::sync::Mutex<String>>,
    /// Filters look in the whole volume, not just the selected folder and below.
    filter_whole: bool,
    /// The bottom area (viewer + side pane) fills the whole File System tab.
    pane_max: bool,
    /// The bottom area lives in its own window.
    pane_detached: bool,
    /// Live counts for the built-in filters (Filter menu, side pane Filter tab).
    filter_counts: crate::file_filters::Counts,
    type_counts: crate::file_types::Counts,
    type_kind: crate::file_types::Kind,
    type_search: String,
    show_deleted: bool,
    /// The ticked groups of data::USER_GROUPS and whether system, program and AppData folders are included.
    uf_groups: [bool; 6],
    uf_system: bool,
    files_table: TableState,
    selected: Option<FileRow>,
    /// Ids of every ticked row of the file table (the selected row is always one of them), and the row shift-click extends from.
    multi: BTreeSet<i64>,
    anchor: Option<i64>,
    report: Option<ReportDialog>,
    /// The Export button was pressed; the app opens the dialog.
    export_request: bool,
    /// Right-click Export: these volume paths go straight to the case's Exports folder.
    export_quick: Option<Vec<String>>,
    search: String,
    all_volumes: bool,
    view: View,

    j_name: String,
    j_reason: String,
    j_rows: Vec<JournalRow>,
    j_for: Option<i64>,
    j_volumes: Vec<i64>,

    e_rows: Vec<EntropyItem>,
    e_for: Option<i64>,
    e_sel: Option<usize>,
    e_note: String,
    /// The Test entropy button of the detail pane: a volume path to test.
    entropy_request: Option<Vec<String>>,
    /// "Send to" a Zimmerman tool: the tool and the selected volume paths; the app starts the job.
    ez_request: Option<(String, Vec<String>, bool)>,
    /// The File System tab asked for the file signature analysis of the current volume.
    sig_request: bool,
    /// "Show in Timeline" from a file: time, kind, group, source, name.
    tl_request: Option<(i64, String, String, String, String)>,
    /// Why a "Show in Timeline" could not be done (shown in the status bar).
    tl_note: Option<String>,
    /// Ids of the files that carry a bookmark (the Mark column of the file table).
    marked_files: std::collections::HashMap<i64, String>,
    /// Bookmarked carved files: (volume id, offset) -> flag name.
    marked_carved: std::collections::HashMap<(i64, i64), String>,
    c_rows: Vec<CarvedItem>,
    /// Which evidence the rows were read for (`-1` = all); `None` = read them again.
    c_for: Option<i64>,
    /// Evidence shown in the Carved Files tab (`None` = all evidence in the case).
    c_ev: Option<i64>,
    c_sel: Option<usize>,
    c_detail: Detail,
    /// (volume id, offset) of the carved file whose bytes were last asked for.
    c_requested: Option<(i64, u64)>,
    c_note: String,
    /// The text last selected in the Text pane.
    text_sel: Option<TextSel>,
    /// (volume, path) of every flagged file, for the dot in the Encryption tab.
    e_flags: std::collections::HashMap<(i64, String), String>,

    tl: crate::timeline_ui::TimelineUi,

    bookmarks: Vec<BookmarkItem>,
    bookmarks_table: TableState,
    /// Width of the wrapped column in the Bookmarks table as last drawn (row heights are measured with it).
    bookmarks_wrap_w: std::cell::Cell<f32>,
    bookmarks_wrap_init: bool,
    /// The Bookmarks tab's folder manager.
    bm: crate::bookmarks_ui::BmState,
    journal_table: TableState,
    carved_table: TableState,
    entropy_table: TableState,
    hs: crate::hashset_ui::HashSetsUi,
    kw: crate::keyword_ui::KeywordUi,
    art: crate::artifacts_ui::ArtifactsUi,
    hist: crate::artifacts_ui::ArtifactsUi,
    ev: crate::events_ui::EventsUi,
    mail: crate::mail_ui::MailUi,
    results: crate::results_ui::ResultsUi,
    ix: crate::index_ui::IndexUi,
    gal: crate::gallery_ui::GalleryUi,
    hex_files: crate::hex_ui::HexView,
    native: crate::native_ui::NativeView,
    thumbs: crate::thumbs_ui::ThumbsView,
    hex_carved: crate::hex_ui::HexView,
    sql_table: TableState,

    sql_text: String,
    sql_result: Option<Result<SqlTable, String>>,
}

pub struct App {
    ctx: egui::Context,
    reader: Reader,
    open: Option<Open>,
    tab: Tab,
    /// The sub-tab last used in each major tab, so coming back lands where you were.
    last_tab: [Tab; 6],
    status: String,
    new_case: Option<NewCase>,
    carve_dialog: Option<CarveDialog>,
    export_dialog: Option<ExportDialog>,
    sig_dialog: Option<crate::signature_ui::SigDialog>,
    tools: crate::tools_ui::ToolsUi,
    kape: crate::kape_ui::KapeUi,
    wizard: crate::triage_wizard_ui::TriageWizard,
    scripts: crate::script_ui::ScriptPanel,
    notes: crate::notes_ui::NotesPanel,
    /// The kinds of file chosen for the last carve, offered again the next time.
    carve_memory: Option<BTreeSet<&'static str>>,
    job: Option<RunningJob>,
    shot: Option<Shot>,
    /// A ribbon button pressed this frame, carried out at the start of the next one.
    pending_ribbon: Option<crate::ribbon::Act>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, case: Option<String>) -> Self {
        let look = crate::prefs::look();
        crate::prefs::apply_look(&cc.egui_ctx, look);
        let mut app = Self {
            ctx: cc.egui_ctx.clone(),
            reader: Reader::start(cc.egui_ctx.clone()),
            open: None,
            tab: Tab::Evidence,
            last_tab: [Tab::Evidence, Tab::Files, Tab::Artifacts, Tab::Keywords, Tab::Bookmarks, Tab::Sql],
            status: "Open a case (File > Open case) or create one.".into(),
            new_case: None,
            carve_dialog: None,
            export_dialog: None,
            sig_dialog: None,
            tools: Default::default(),
            kape: Default::default(),
            wizard: Default::default(),
            scripts: crate::script_ui::ScriptPanel::new(),
            notes: Default::default(),
            carve_memory: None,
            job: None,
            shot: std::env::var("HFS_GUI_SHOT").ok().map(|p| Shot { path: p.into(), started: Instant::now() }),
            pending_ribbon: None,
        };
        // Unpack the zips of the Zimmerman tools folder (once per zip) so the tools are ready to run.
        app.tools.start_unpack();
        // HFS_GUI_TOOLS=1 opens the Zimmerman tools window (for screenshots).
        app.tools.open = std::env::var_os("HFS_GUI_TOOLS").is_some();
        // HFS_GUI_KAPE=1 opens the KAPE window (for screenshots).
        app.kape.open = std::env::var_os("HFS_GUI_KAPE").is_some();
        // HFS_GUI_NEWCASE=1 opens the New case window (for screenshots).
        if std::env::var_os("HFS_GUI_NEWCASE").is_some() {
            app.new_case = Some(NewCase { number: "2026-014".into(), name: "Smith laptop".into(), examiner: crate::prefs::recent_examiners().first().cloned().unwrap_or_default(), cases_dir: crate::prefs::cases_dir().or_else(|| Some(PathBuf::from("D:/Cases"))), image: None, error: String::new() });
        }
        if let Some(p) = case {
            app.open_case(Path::new(&p));
            app.automation();
            // HFS_GUI_SIGNATURE = sample file paths separated by ';': open the new-signature window with them loaded.
            if let Ok(paths) = std::env::var("HFS_GUI_SIGNATURE") {
                let mut d = crate::signature_ui::SigDialog::new();
                d.add_samples(&paths.split(';').filter(|p| !p.is_empty()).map(PathBuf::from).collect::<Vec<_>>());
                app.sig_dialog = Some(d);
            }
            // HFS_GUI_SCRIPTS = "" opens the Scripts window; "path|args" also runs that script (for screenshots and tests).
            if let Ok(spec) = std::env::var("HFS_GUI_SCRIPTS") {
                match spec.split_once('|') {
                    Some((path, args)) => app.scripts.show_and_run(path.into(), args.to_string()),
                    None if !spec.is_empty() => app.scripts.show_and_run(spec.into(), String::new()),
                    None => app.scripts.show(),
                }
            }
            // HFS_GUI_EXPORT_DIALOG = "volume id|folder": open the Export dialog (for screenshots).
            if let Ok(spec) = std::env::var("HFS_GUI_EXPORT_DIALOG") {
                let (v, folder) = spec.split_once('|').unwrap_or((spec.as_str(), ""));
                if let (Some(open), Ok(v)) = (app.open.as_mut(), v.parse()) {
                    open.select_volume(v);
                    open.folder = folder.to_string();
                }
                app.open_export_dialog();
            }
            // HFS_GUI_CARVE_DIALOG = "" or a group name ("Pictures"): open the Carve dialog (for screenshots).
            if let Ok(group) = std::env::var("HFS_GUI_CARVE_DIALOG") {
                app.open_carve_dialog();
                if let Some(d) = app.carve_dialog.as_mut().filter(|_| !group.is_empty()) {
                    d.types = hfs_carve::catalog().iter().filter(|t| t.group.eq_ignore_ascii_case(&group)).map(|t| t.key).collect();
                }
            }
        }
        app
    }

    /// Environment hooks used to script screenshots: HFS_GUI_TAB, HFS_GUI_GOTO ("volume id|path"), HFS_GUI_DETAIL,
    /// HFS_GUI_SQL, and HFS_GUI_JOB ("add|path", "scan|evidence|partition", ...).
    fn automation(&mut self) {
        let Some(open) = self.open.as_mut() else { return };
        match std::env::var("HFS_GUI_TAB").as_deref() {
            Ok("files") => self.tab = Tab::Files,
            Ok("journal") => self.tab = Tab::Journal,
            Ok("timeline") => self.tab = Tab::Timeline,
            Ok("carved") => self.tab = Tab::Carved,
            Ok("entropy") => self.tab = Tab::Entropy,
            Ok("hashsets") => self.tab = Tab::HashSets,
            Ok("keywords") => self.tab = Tab::Keywords,
            Ok("artifacts") => self.tab = Tab::Artifacts,
            Ok("history") => self.tab = Tab::History,
            Ok("events") => self.tab = Tab::Events,
            Ok("mail") => self.tab = Tab::Mail,
            Ok("results") => self.tab = Tab::Results,
            Ok("index") => self.tab = Tab::Index,
            Ok("gallery") => self.tab = Tab::Gallery,
            Ok("bookmarks") => self.tab = Tab::Bookmarks,
            Ok("sql") => self.tab = Tab::Sql,
            _ => {}
        }
        // HFS_GUI_ARTCAT = a category name ("Shellbag", "ShimCache", "MRU list", ...): the Artifacts tab shows only it.
        if let Ok(c) = std::env::var("HFS_GUI_ARTCAT") {
            open.art.set_category(c);
        }
        // HFS_GUI_ARTROW = n: select the n-th shown row of the Artifacts tab (0 is the first; for screenshots).
        if let Some(n) = std::env::var("HFS_GUI_ARTROW").ok().and_then(|v| v.parse::<usize>().ok()) {
            open.art.select_row(n);
        }
        // HFS_GUI_HSDIALOG = "volume id|path": open the make-a-hash-set window for that folder.
        if let Ok(g) = std::env::var("HFS_GUI_HSDIALOG") {
            if let Some((v, p)) = g.split_once('|') {
                open.hs.open_make(HsSource::Paths { volume_id: v.parse().unwrap_or(0), paths: vec![p.to_string()] }, format!("folder {p}"), true);
            }
        }
        // HFS_GUI_INDEXQ = a query to run on the Index Search tab; HFS_GUI_INDEXLIST = position of a saved list to run.
        if let Ok(q) = std::env::var("HFS_GUI_INDEXQ") {
            open.ix.run_hook(&open.path, &q);
        }
        if let Ok(n) = std::env::var("HFS_GUI_INDEXLIST") {
            open.ix.run_list_hook(&open.path, n.parse().unwrap_or(0));
        }
        // HFS_GUI_HEXSEL = "offset,length": select these bytes in the hex pane when a file is shown.
        if let Ok(h) = std::env::var("HFS_GUI_HEXSEL") {
            if let Some((o, l)) = h.split_once(',') {
                open.hex_files.pending = Some((o.trim().parse().unwrap_or(0), l.trim().parse().unwrap_or(1)));
            }
        }
        // HFS_GUI_GALLERY = "filter|thumbnail size|index of the picture to preview".
        if let Ok(g) = std::env::var("HFS_GUI_GALLERY") {
            let p: Vec<&str> = g.split('|').collect();
            open.gal.hook(p.first().copied().unwrap_or(""), p.get(1).and_then(|v| v.parse().ok()).unwrap_or(0.0), p.get(2).and_then(|v| v.parse().ok()));
        }
        if let Ok(g) = std::env::var("HFS_GUI_GOTO") {
            if let Some((v, path)) = g.split_once('|') {
                if let Ok(v) = v.parse() {
                    open.goto(&self.ctx, v, path);
                    self.tab = Tab::Files;
                }
            }
        }
        // HFS_GUI_REPORT = "file.html": open the Quick Report dialog on the Bookmarks tab and make the report there.
        if let Ok(dest) = std::env::var("HFS_GUI_REPORT") {
            let marks = report_marks(&open.bookmarks);
            let opts = hfs_case::report::ReportOptions::default();
            let dest = PathBuf::from(dest);
            let result = hfs_case::Case::open(&open.path).and_then(|c| hfs_case::report::quick_report(&c, &dest, &opts)).map(|r| vec![r.html]).map_err(|e| format!("could not make the report: {e}"));
            open.report = Some(ReportDialog { title: String::new(), notes: String::new(), marks, opts, dest: Some(dest), result: Some(result) });
            self.tab = Tab::Bookmarks;
        }
        // HFS_GUI_MAIL = "search text|selected row|view (text, html, headers, path, raw)": the Email tab for screenshots.
        if let Ok(v) = std::env::var("HFS_GUI_MAIL") {
            let p: Vec<&str> = v.split('|').collect();
            open.mail.set_filter(p.first().copied().unwrap_or(""), p.get(1).and_then(|x| x.parse().ok()), p.get(2).copied().unwrap_or(""));
        }
        // HFS_GUI_EVENTS = "preset|ids|text|selected row": filter the Events tab for screenshots.
        if let Ok(v) = std::env::var("HFS_GUI_EVENTS") {
            let p: Vec<&str> = v.split('|').collect();
            open.ev.set_filter(p.first().copied().unwrap_or(""), p.get(1).copied().unwrap_or(""), p.get(2).copied().unwrap_or(""), p.get(3).and_then(|x| x.parse().ok()));
        }
        // HFS_GUI_MULTI = "n": tick the first n rows of the open folder (screenshots of multi-select).
        if let Some(n) = std::env::var("HFS_GUI_MULTI").ok().and_then(|v| v.parse::<usize>().ok()) {
            let ids: Vec<i64> = open.list.iter().take(n).map(|f| f.id).collect();
            if let Some(first) = open.list.first().cloned() {
                open.select(Some(first));
            }
            open.multi.extend(ids);
        }
        match std::env::var("HFS_GUI_DETAIL").as_deref() {
            Ok("hex") => {
                open.view.detail = Detail::Hex;
                open.c_detail = Detail::Hex;
            }
            Ok("text") => open.view.detail = Detail::Text,
            Ok("metadata") => open.view.detail = Detail::Metadata,
            Ok("native") => open.view.detail = Detail::Native,
            Ok("thumbs") => open.view.detail = Detail::Thumbs,
            Ok("picture") => {
                open.view.detail = Detail::Picture;
                open.c_detail = Detail::Picture;
            }
            _ => {}
        }
        // HFS_GUI_COLUMNS = "table|column|sort|filter|open" (table: files, journal, timeline, carved, bookmarks, sql;
        // sort: asc, desc or -; filter: text; open: 1 opens that column's filter box): preset a column view for screenshots.
        if let Ok(c) = std::env::var("HFS_GUI_COLUMNS") {
            let p: Vec<&str> = c.split('|').collect();
            let col: usize = p.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
            let table = match p.first().copied().unwrap_or("") {
                "files" => Some(&mut open.files_table),
                "journal" => Some(&mut open.journal_table),
                "timeline" => Some(open.tl.table_mut()),
                "carved" => Some(&mut open.carved_table),
                "bookmarks" => Some(&mut open.bookmarks_table),
                "sql" => Some(&mut open.sql_table),
                _ => None,
            };
            if let Some(t) = table {
                match p.get(2).copied() {
                    Some("asc") => t.view.sort = Some((col, true)),
                    Some("desc") => t.view.sort = Some((col, false)),
                    Some("-") => t.view.sort = None,
                    _ => {}
                }
                if let Some(f) = p.get(3).filter(|f| !f.is_empty()) {
                    if let Some(slot) = t.view.filters.get_mut(col) {
                        *slot = (*f).to_string();
                    }
                }
                if p.get(4) == Some(&"1") {
                    t.view.open_request = Some(col);
                }
                t.view.rev += 1;
            }
        }
        if self.tab == Tab::Carved {
            // HFS_GUI_CARVED = "volume|row": show a volume's carved files with one row selected.
            if let Ok(c) = std::env::var("HFS_GUI_CARVED") {
                let (v, r) = c.split_once('|').unwrap_or((c.as_str(), ""));
                if let Ok(v) = v.parse() {
                    open.select_volume(v);
                }
                open.load_carved();
                open.c_sel = r.parse().ok();
            }
        }
        if self.tab == Tab::Entropy {
            // HFS_GUI_ENTROPY = "volume|row": show a volume's entropy results with one row selected.
            if let Ok(c) = std::env::var("HFS_GUI_ENTROPY") {
                let (v, r) = c.split_once('|').unwrap_or((c.as_str(), ""));
                if let Ok(v) = v.parse() {
                    open.select_volume(v);
                }
                open.load_entropy();
                open.e_sel = r.parse().ok();
            }
        }
        if self.tab == Tab::Journal {
            open.load_journal();
        }
        if self.tab == Tab::Timeline {
            // HFS_GUI_TIMELINE = "volume|from|to|text|groups|sources": groups as the digits 0-8 of the categories to show; sources as
            // the letters C M A F (file times), J (journal), E (events), + (open the "Build the timeline from" section).
            if let Ok(h) = std::env::var("HFS_GUI_TIMELINE") {
                let p: Vec<&str> = h.split('|').collect();
                let field = |i: usize| p.get(i).copied().unwrap_or("");
                open.tl.hook(field(0).parse().ok(), field(1), field(2), field(3), field(4), field(5));
            }
            // HFS_GUI_TLPICKER = 1 opens the calendar; HFS_GUI_TLROW = n selects the n-th listed row (for screenshots).
            if std::env::var("HFS_GUI_TLPICKER").is_ok() {
                open.tl.shot_picker();
            }
            if let Some(n) = std::env::var("HFS_GUI_TLROW").ok().and_then(|v| v.parse::<usize>().ok()) {
                open.tl.shot_select(n);
            }
            // HFS_GUI_TLAROUND = "row|seconds": select that row of the list and show that long either side of it.
            if let Ok(h) = std::env::var("HFS_GUI_TLAROUND") {
                let (r, s) = h.split_once('|').unwrap_or((&h, "900"));
                if let (Ok(r), Ok(s)) = (r.trim().parse(), s.trim().parse()) {
                    open.tl.shot_around(r, s);
                }
            }
            // HFS_GUI_TLBOOKMARK = "0,1,2|folder|comment": tick those rows of the list and bookmark them (for screenshots and tests).
            if let Ok(h) = std::env::var("HFS_GUI_TLBOOKMARK") {
                let p: Vec<&str> = h.split('|').collect();
                let rows: Vec<usize> = p.first().unwrap_or(&"").split(',').filter_map(|x| x.trim().parse().ok()).collect();
                open.tl.shot_bookmark(rows, p.get(1).copied().unwrap_or("Timeline"), p.get(2).copied().unwrap_or(""));
            }
        }
        // HFS_GUI_BMFOLDER = a folder name: the Bookmarks tab shows only it; HFS_GUI_BMROWS = "0,1": select those rows (for screenshots).
        if let Ok(f) = std::env::var("HFS_GUI_BMFOLDER") {
            open.bm.show_folder((!f.is_empty()).then_some(f));
        }
        if let Ok(r) = std::env::var("HFS_GUI_BMROWS") {
            let vis: Vec<usize> = (0..open.bookmarks.len()).collect();
            for n in r.split(',').filter_map(|x| x.trim().parse::<usize>().ok()) {
                open.bm.multi.click(n, &vis, false, true);
            }
        }
        if let Ok(j) = std::env::var("HFS_GUI_JOB") {
            let parts: Vec<&str> = j.split('|').collect();
            let num = |i: usize| parts.get(i).and_then(|p| p.parse().ok()).unwrap_or(0);
            let job = match parts[0] {
                "add" => Some(Job::AddImage(parts[1].into())),
                "scan" => Some(Job::Scan(num(1), num(2) as usize)),
                "sigscan" => Some(Job::SignatureScan(num(1), num(2) as usize)),
                // "hashmatch|set file|set file": match hash set files against the case.
                "hashmatch" => Some(Job::HashMatch(parts[1..].iter().map(PathBuf::from).collect())),
                "journal" => Some(Job::Journal(num(1), num(2) as usize)),
                // "carve|evidence|partition|raw or unalloc|jpg,png or none|saved signature names": carve straight away,
                // without the dialog ("none" = no built-in kinds).
                "carve" => Some(Job::Carve(
                    vec![CarveTarget { evidence: num(1), part: num(2) as usize, raw: parts.get(3) == Some(&"raw") }],
                    CarveChoice {
                        types: match parts.get(4).copied() {
                            Some("none") => Some(Vec::new()),
                            Some(t) if !t.is_empty() => Some(t.split(',').map(str::to_string).collect()),
                            _ => None,
                        },
                        custom: parts.get(5).filter(|n| !n.is_empty()).map(|n| hfs_carve::pick_signatures(&n.split(',').map(str::to_string).collect::<Vec<_>>()).unwrap_or_default()).unwrap_or_default(),
                        ..Default::default()
                    },
                )),
                // "export|evidence|partition|volume path|destination folder": export straight away.
                "export" => Some(Job::Export(ExportRequest { evidence: num(1), part: num(2) as usize, paths: vec![parts.get(3).copied().unwrap_or("").to_string()], dest: parts.get(4).copied().unwrap_or("export").into(), deleted: true, streams: true, full_paths: false, leave_out_malware: false })),
                // "eztool|evidence|partition|tool|volume path": "Send to" a Zimmerman tool (needs the tools folder set).
                "eztool" => Some(Job::EzTool(worker::EzRequest { evidence: num(1), part: num(2) as usize, tool: parts.get(3).copied().unwrap_or("").to_string(), paths: vec![parts.get(4).copied().unwrap_or("").to_string()], window: parts.get(5) == Some(&"window") })),
                // "entropy|evidence|partition|volume path or \"volume\"": entropy-test files, or the whole volume.
                "entropy" => Some(Job::Entropy(EntropyRequest { evidence: num(1), part: num(2) as usize, paths: parts.get(3).filter(|p| !p.is_empty() && **p != "volume").map(|p| vec![p.to_string()]).unwrap_or_default(), whole_volume: parts.get(3) == Some(&"volume") })),
                // "hsmake|volume id|path|name": a known bad set from the files under a path, hashing any not yet hashed.
                "hsmake" => Some(Job::HashSetCreate(worker::HsCreate { source: HsSource::Paths { volume_id: num(1), paths: vec![parts.get(2).copied().unwrap_or("").to_string()] }, name: parts.get(3).copied().unwrap_or("Custom set").to_string(), kind: hfs_analyze::hashlib::Kind::KnownBad, add: false, hash_missing: true, deleted: false })),
                // "keyword|terms (comma separated)|evidence|partition|folder|regex(0/1)": a search of one volume.
                "keyword" => Some(Job::KeywordSearch(crate::keyword_ui::KeywordRequest {
                    name: String::new(),
                    terms: parts.get(1).copied().unwrap_or("").split(',').map(str::to_string).collect(),
                    options: hfs_analyze::keyword::Options { regex: parts.get(5) == Some(&"1"), ..Default::default() },
                    targets: vec![(num(2), num(3) as usize)],
                    folder: parts.get(4).filter(|f| !f.is_empty()).map(|f| f.to_string()),
                    deleted: false,
                    streams: true,
                })),
                // "indexbuild|evidence|partition|substring(0/1)": build the full-text index of one volume.
                "indexbuild" => Some(Job::IndexBuild(crate::index_ui::IndexRequest { targets: vec![(num(1), num(2) as usize)], tokenizer: if parts.get(3) == Some(&"1") { hfs_case::index::Tokenizer::Substring } else { hfs_case::index::Tokenizer::Words }, deleted: true, max_file_mb: 64, strings: parts.get(4).filter(|v| **v == "1").map(|_| hfs_case::index::StringsPlan::default()), unallocated: parts.get(5) == Some(&"1"), exclude: Vec::new() })),
                // "metadata|evidence|partition": read the metadata inside the files of one volume.
                "metadata" => Some(Job::Metadata(vec![(num(1), num(2) as usize)])),
                // "artifacts|evidence|partition": read the Windows registry artifacts of one volume.
                "artifacts" => Some(Job::Artifacts(vec![(num(1), num(2) as usize)])),
                "history" => Some(Job::History(vec![(num(1), num(2) as usize)])),
                // "events|evidence|partition": read the Windows event logs of one volume.
                "events" => Some(Job::Events(vec![(num(1), num(2) as usize)])),
                // "triage|evidence|partition": one-click triage of one volume.
                "triage" => Some(Job::Triage(num(1), num(2) as usize, false, None)),
                // "triagewz|evidence|partition|types": what the Triage Wizard's Run button starts (types: software-piracy,email-harassment or general).
                "triagewz" => Some(Job::Triage(num(1), num(2) as usize, false, Some((hfs_case::casetype::parse_list(parts.get(3).copied().unwrap_or("")).unwrap_or_default(), "Triage Wizard: hook".to_string())))),
                // "mail|evidence|partition": read the email of one volume.
                "mail" => Some(Job::Mail(vec![(num(1), num(2) as usize)], true)),
                // "remove|evidence|reason" and "restore|evidence": soft-remove an evidence item.
                "remove" => Some(Job::RemoveEvidence(num(1), parts.get(2).copied().unwrap_or("test").to_string(), "hook".into())),
                "restore" => Some(Job::RestoreEvidence(num(1), "hook".into())),
                "verify" => Some(Job::Verify(num(1))),
                "tz" => Some(Job::SetTimeZone(num(1), parts.get(2).copied().unwrap_or("UTC").to_string())),
                _ => None,
            };
            if let Some(job) = job {
                self.start_job(job);
            }
        }
        // HFS_GUI_WIZARD = "evidence|partition|step": open the Triage Wizard on a volume, at step 1 or 2 (for screenshots).
        if let Ok(spec) = std::env::var("HFS_GUI_WIZARD") {
            let parts: Vec<&str> = spec.split('|').collect();
            let num = |i: usize| parts.get(i).and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(0);
            if let Some(path) = self.open.as_ref().map(|o| o.path.clone()) {
                self.wizard.start(&self.ctx, &path, num(0), num(1) as usize, format!("Evidence {} partition {}", num(0), num(1)), false);
                if num(2) == 2 {
                    self.wizard.go_to_step(2);
                }
            }
        }
        let Some(open) = self.open.as_mut() else { return };
        if let Ok(q) = std::env::var("HFS_GUI_SQL") {
            open.sql_text = q;
            open.run_sql();
        }
    }

    fn open_case(&mut self, path: &Path) {
        // Opening through the engine also recovers a case left mid-write by an interrupted run.
        match hfs_case::Case::open(path) {
            Ok(_) => {}
            Err(e) => {
                self.status = format!("{}: {e}", path.display());
                return;
            }
        }
        match Open::load(path) {
            Ok(open) => {
                crate::prefs::remember_case(path);
                self.status = format!("Opened {}", path.display());
                self.open = Some(open);
                self.tab = Tab::Evidence;
                self.queue_zone_scan();
            }
            Err(e) => self.status = format!("{}: {e}", path.display()),
        }
    }

    /// Volumes with Zone.Identifier streams that have not been read yet are read once, in the background, when a
    /// case is opened (cases made before this existed get their "downloaded from" results this way).
    fn queue_zone_scan(&mut self) {
        let Some(open) = &self.open else { return };
        let ints = |sql: &str| -> std::collections::HashSet<i64> {
            hfs_case::query_values(&open.path, sql, &[]).map(|t| t.rows.iter().filter_map(|r| if let hfs_case::SqlValue::Integer(i) = r[0] { Some(i) } else { None }).collect()).unwrap_or_default()
        };
        let with = ints("SELECT DISTINCT f.volume_id FROM streams s JOIN files f ON f.id = s.file_id WHERE s.name = 'Zone.Identifier' UNION SELECT DISTINCT volume_id FROM files WHERE path >= '$Recycle.Bin/' AND path < '$Recycle.Bin0'");
        let done = ints("SELECT CAST(substr(key, 10) AS INTEGER) FROM meta WHERE key LIKE 'zone_run_%'");
        let targets: Vec<(i64, usize)> = open.volumes.iter().filter(|v| v.ingested.is_some() && with.contains(&v.id) && !done.contains(&v.id)).map(|v| (v.evidence_id, v.idx)).collect();
        if !targets.is_empty() && !self.is_busy() {
            self.start_job(Job::Zone(targets));
        }
    }

    /// A background job or a script is running (they would compete for the case file).
    fn is_busy(&self) -> bool {
        self.job.is_some() || self.scripts.running()
    }

    fn start_job(&mut self, job: Job) {
        let Some(open) = &self.open else { return };
        let title = job.title();
        let cancellable = job.cancellable();
        let cancel = Arc::new(AtomicBool::new(false));
        let rx = worker::run_job(job, open.path.clone(), self.ctx.clone(), cancel.clone());
        self.status = title.clone();
        self.job = Some(RunningJob { title, rx, text: String::new(), fraction: None, started: Instant::now(), cancel, cancellable });
    }

    fn poll(&mut self) {
        if let Some(open) = self.open.as_mut() {
            while let Ok(resp) = self.reader.rx.try_recv() {
                if resp.seq == open.view.seq {
                    open.view.loaded = Some(resp.result);
                }
            }
        }
        let mut finished = None;
        let mut stopped = None;
        if let Some(job) = self.job.as_mut() {
            while let Ok(msg) = job.rx.try_recv() {
                match msg {
                    JobMsg::Progress { text, fraction } => {
                        job.text = text;
                        job.fraction = fraction;
                    }
                    JobMsg::Done(r) => finished = Some(r),
                    JobMsg::Stopped(kept) => stopped = Some(kept),
                }
            }
        }
        if let Some(kept) = stopped {
            let job = self.job.take().expect("job was running");
            self.status = format!("{} stopped by you after {:.0}s: {kept}", job.title, job.started.elapsed().as_secs_f64());
            if let Some(open) = self.open.as_mut() {
                open.refresh();
            }
        }
        if let Some(result) = finished {
            let job = self.job.take().expect("job was running");
            let secs = job.started.elapsed().as_secs_f64();
            self.status = match &result {
                Ok(report) => format!("{} finished in {secs:.0}s: {report}", job.title),
                Err(e) => format!("{} failed: {e}", job.title),
            };
            let triage_done = result.is_ok() && job.title.starts_with("Triage of");
            // A new or reloaded listing: read its Zone.Identifier streams and Recycle Bin origins next.
            let relisted = result.is_ok() && (job.title.starts_with("Adding ") || job.title.starts_with("Reloading evidence"));
            if let Some(open) = self.open.as_mut() {
                open.refresh();
                if triage_done {
                    open.results.show_findings_next();
                } else {
                    open.results.rescan();
                }
            }
            // A finished triage is looked at in Tool Results, findings first.
            if triage_done {
                self.tab = Tab::Results;
            }
            if relisted {
                self.queue_zone_scan();
            }
        }
    }

    fn menu(&mut self, ui: &mut egui::Ui) {
        let busy = self.is_busy();
        let mut action: Option<Job> = None;
        let mut open_dialog = false;
        let mut recent_pick: Option<PathBuf> = None;
        let mut new_dialog = false;
        let mut add_dialog = false;
        let mut open_carve = false;
        let mut open_wizard = false;
        let mut open_export = false;
        let mut open_scripts = false;
        let mut open_notes = false;
        let mut stop_script = false;
        let mut new_signature_window = false;
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("File", |ui| {
                if ui.button("New case...").clicked() {
                    new_dialog = true;
                    ui.close();
                }
                if ui.button("Open case...").clicked() {
                    open_dialog = true;
                    ui.close();
                }
                ui.menu_button("Recent cases", |ui| {
                    let recent = crate::prefs::recent_cases();
                    if recent.is_empty() {
                        ui.label(RichText::new("No cases opened yet").weak());
                    }
                    for p in &recent {
                        let name = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                        let folder = p.parent().and_then(|d| d.file_name()).map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                        let exists = p.is_file();
                        let label = if folder.is_empty() || folder.eq_ignore_ascii_case(&name) { name } else { format!("{name}   ({folder})") };
                        let r = ui.add_enabled(exists, egui::Button::new(label)).on_hover_text(if exists { p.display().to_string() } else { format!("{} (not found: moved or deleted)", p.display()) });
                        if r.clicked() {
                            recent_pick = Some(p.clone());
                            ui.close();
                        }
                        if !exists {
                            r.context_menu(|ui| {
                                if ui.button("Remove from the list").clicked() {
                                    crate::prefs::forget_case(p);
                                    ui.close();
                                }
                            });
                        }
                    }
                    if !recent.is_empty() {
                        ui.separator();
                        if ui.button("Clear the list").clicked() {
                            crate::prefs::clear_recent_cases();
                            ui.close();
                        }
                    }
                });
                ui.separator();
                if ui.button("KAPE targets and modules...").on_hover_text("Collect files with a KAPE target from the volume being looked at, and run KAPE modules on them").clicked() {
                    self.kape.open = true;
                    ui.close();
                }
                if ui.button("Zimmerman tools...").on_hover_text("Where your copies of the tools are, which are ready, and unpacking their zip files").clicked() {
                    self.tools.open = true;
                    ui.close();
                }
                ui.separator();
                if ui.button("Exit").clicked() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
            ui.menu_button("Evidence", |ui| {
                if ui.add_enabled(self.open.is_some() && !busy, egui::Button::new("Add image...")).clicked() {
                    add_dialog = true;
                    ui.close();
                }
            });
            ui.menu_button("View", |ui| {
                let mut look = crate::prefs::look();
                let before = look;
                ui.label(RichText::new("Colours").weak());
                if ui.radio(look.dark, "Dark").clicked() {
                    look.dark = true;
                }
                if ui.radio(!look.dark, "Light").clicked() {
                    look.dark = false;
                }
                ui.separator();
                ui.label(RichText::new("Text size").weak());
                for (name, z) in crate::prefs::ZOOMS {
                    if ui.radio((look.zoom - z).abs() < 0.01, name).clicked() {
                        look.zoom = z;
                    }
                }
                if look != before {
                    crate::prefs::save_look(look);
                    crate::prefs::apply_look(ui.ctx(), look);
                }
            });
            ui.menu_button("Scripts", |ui| {
                if ui.button("Scripts window...").on_hover_text("Run your own Python scripts against the open case").clicked() {
                    open_scripts = true;
                    ui.close();
                }
                if ui.add_enabled(self.scripts.running(), egui::Button::new("Stop the running script")).clicked() {
                    stop_script = true;
                    ui.close();
                }
            });
            if ui.add_enabled(self.open.is_some(), egui::Button::new("Case Notes")).on_hover_text("Keep notes with the case in a small window that stays on top. They are saved automatically as a text file next to the case, hashed, and checked against the hash of record when opened and closed.").clicked() {
                open_notes = true;
            }
            ui.menu_button("Process", |ui| {
                let target = self.open.as_ref().and_then(|o| o.current_volume().map(|v| (v.evidence_id, v.idx, v.title())));
                let ev_only = self.open.as_ref().and_then(|o| o.selected_evidence());
                match (&target, busy) {
                    (Some((ev, idx, title)), false) => {
                        ui.label(RichText::new(title).weak());
                        ui.menu_button("Scan the volume", |ui| {
                        if ui.button("Hash and signature scan").clicked() {
                            action = Some(Job::Scan(*ev, *idx));
                            ui.close();
                        }
                        if ui.button("Load change journal (NTFS)").clicked() {
                            action = Some(Job::Journal(*ev, *idx));
                            ui.close();
                        }
                        if ui.button("Reload file listing").clicked() {
                            action = Some(Job::Reload(*ev, *idx));
                            ui.close();
                        }
                        });
                        ui.menu_button("Windows triage", |ui| {
                        if ui.button("Triage Wizard...").on_hover_text("Say what kind of case this is (HFS can suggest a type from what it finds), then run triage. A case type adds findings and lists them first; it never hides one").clicked() {
                            open_wizard = true;
                            ui.close();
                        }
                        ui.separator();
                        if ui.button("Internet history (browsers)").on_hover_text("Find the browsers on this volume (Chrome, Edge, Brave, Opera, Vivaldi, Firefox, Internet Explorer) and read visits, downloads and searches for every user; shown in Analysis > Internet History").clicked() {
                            action = Some(Job::History(vec![(*ev, *idx)]));
                            ui.close();
                        }
                        ui.separator();
                        if ui.button("Triage (one click)").on_hover_text("Read this Windows volume's registry artifacts and event logs (if not read yet) and write execution, logon, persistence and file views plus a findings list to the Tool Results tab").clicked() {
                            action = Some(Job::Triage(*ev, *idx, false, None));
                            ui.close();
                        }
                        if ui.button("Triage, reading artifacts and events again").on_hover_text("Same, but replaces the stored registry artifacts and events of this volume first").clicked() {
                            action = Some(Job::Triage(*ev, *idx, true, None));
                            ui.close();
                        }
                        });
                        ui.menu_button("Antivirus", |ui| {
                        if ui.button("Antivirus scan (ClamAV)").on_hover_text("Scan this volume's files with ClamAV; files it flags are shown in red in the file tables. Needs ClamAV and its virus definitions (see Help)").clicked() {
                            action = Some(Job::AvScan(vec![(*ev, *idx)]));
                            ui.close();
                        }
                        if ui.add_enabled(!busy, egui::Button::new("Update antivirus definitions")).on_hover_text("Download the newest ClamAV virus definitions with freshclam (needs internet; the first download is about 200 MB)").clicked() {
                            action = Some(Job::AvUpdate);
                            ui.close();
                        }
                        });
                        if ui.button("Test for encryption (entropy)").on_hover_text("Test the files the hash scan found to have high entropy for signs of encryption").clicked() {
                            action = Some(Job::Entropy(EntropyRequest { evidence: *ev, part: *idx, paths: Vec::new(), whole_volume: false }));
                            ui.close();
                        }
                        ui.menu_button("Export and carving", |ui| {
                        if ui.button("Export files...").on_hover_text("Copy the selected file or folder (or the whole volume) to a folder on disk, with a hash manifest").clicked() {
                            open_export = true;
                            ui.close();
                        }
                        if ui.button("Carve for files...").on_hover_text("Choose what to look for, where, and in which volumes").clicked() {
                            open_carve = true;
                            ui.close();
                        }
                        if ui.button("New carving signature from a sample file...").on_hover_text("Teach the tool a kind of file it does not know from example files").clicked() {
                            new_signature_window = true;
                            ui.close();
                        }
                        });
                    }
                    _ => {
                        ui.label(RichText::new("Pick a volume on the Evidence or File System tab").weak());
                    }
                }
                if let (Some(ev), false) = (ev_only, busy) {
                    if ui.button("Verify image hash").clicked() {
                        action = Some(Job::Verify(ev));
                        ui.close();
                    }
                }
            });
        });
        if new_dialog {
            self.begin_new_case();
        }
        if open_dialog {
            self.pick_and_open_case();
        }
        if let Some(p) = recent_pick {
            self.open_case(&p);
        }
        if open_carve {
            self.open_carve_dialog();
        }
        if open_wizard {
            self.begin_wizard();
        }
        if open_export {
            self.open_export_dialog();
        }
        if open_scripts {
            self.scripts.show();
        }
        if open_notes {
            if let Some(o) = &self.open {
                let p = o.path.clone();
                self.notes.show(&p);
            }
        }
        if stop_script {
            self.scripts.stop_running();
        }
        if new_signature_window {
            self.sig_dialog = Some(crate::signature_ui::SigDialog::new());
        }
        if add_dialog {
            if let Some(job) = self.pick_image_job() {
                action = Some(job);
            }
        }
        if let Some(job) = action {
            self.start_job(job);
        }
    }

    fn begin_new_case(&mut self) {
        self.new_case = Some(NewCase { number: String::new(), name: String::new(), examiner: crate::prefs::recent_examiners().first().cloned().unwrap_or_default(), cases_dir: crate::prefs::cases_dir(), image: None, error: String::new() });
    }

    fn pick_and_open_case(&mut self) {
        let mut dlg = rfd::FileDialog::new().add_filter("hfs case", &["hfscase"]).add_filter("all files", &["*"]);
        if let Some(d) = crate::prefs::cases_dir().filter(|d| d.is_dir()) {
            dlg = dlg.set_directory(d);
        }
        if let Some(p) = dlg.pick_file() {
            self.open_case(&p);
        }
    }

    fn pick_image_job(&self) -> Option<Job> {
        rfd::FileDialog::new().add_filter("disk image", &["e01", "E01", "Ex01", "dd", "raw", "img", "001", "vhd", "vhdx", "vmdk"]).add_filter("all files", &["*"]).pick_file().map(Job::AddImage)
    }

    fn begin_wizard(&mut self) {
        let busy = self.is_busy();
        if let Some((path, ev, idx, title)) = self.open.as_ref().and_then(|o| o.current_volume().map(|v| (o.path.clone(), v.evidence_id, v.idx, v.title()))) {
            self.wizard.start(&self.ctx, &path, ev, idx, title, busy);
        }
    }

    /// A ribbon button: the same effect as the menu item of the same name.
    fn ribbon_act(&mut self, act: crate::ribbon::Act) {
        use crate::ribbon::Act;
        let target = self.open.as_ref().and_then(|o| o.current_volume().map(|v| (v.evidence_id, v.idx)));
        let ev_only = self.open.as_ref().and_then(|o| o.selected_evidence());
        let job = match act {
            Act::NewCase => {
                self.begin_new_case();
                None
            }
            Act::OpenCase => {
                self.pick_and_open_case();
                None
            }
            Act::AddImage => self.pick_image_job(),
            Act::Notes => {
                if let Some(o) = &self.open {
                    let p = o.path.clone();
                    self.notes.show(&p);
                }
                None
            }
            Act::Scan => target.map(|(e, i)| Job::Scan(e, i)),
            Act::Journal => target.map(|(e, i)| Job::Journal(e, i)),
            Act::Reload => target.map(|(e, i)| Job::Reload(e, i)),
            Act::Verify => ev_only.map(Job::Verify),
            Act::Triage => target.map(|(e, i)| Job::Triage(e, i, false, None)),
            Act::TriageAgain => target.map(|(e, i)| Job::Triage(e, i, true, None)),
            Act::History => {
                // Always open the Internet History tab (visits, downloads and searches of every browser read so far);
                // read the browsers of this volume first only when no web rows are in the case yet.
                self.tab = Tab::History;
                let have_rows = self.open.as_ref().is_some_and(|o| {
                    hfs_case::query_values(&o.path, "SELECT 1 FROM artifacts WHERE category LIKE 'Web %' LIMIT 1", &[]).map(|r| !r.rows.is_empty()).unwrap_or(false)
                });
                if have_rows {
                    None
                } else {
                    target.map(|(e, i)| Job::History(vec![(e, i)]))
                }
            }
            Act::Wizard => {
                self.begin_wizard();
                None
            }
            Act::AvScan => target.map(|(e, i)| Job::AvScan(vec![(e, i)])),
            Act::AvUpdate => Some(Job::AvUpdate),
            Act::Entropy => target.map(|(e, i)| Job::Entropy(EntropyRequest { evidence: e, part: i, paths: Vec::new(), whole_volume: false })),
            Act::Export => {
                self.open_export_dialog();
                None
            }
            Act::Carve => {
                self.open_carve_dialog();
                None
            }
            Act::NewSignature => {
                self.sig_dialog = Some(crate::signature_ui::SigDialog::new());
                None
            }
            Act::Kape => {
                self.kape.open = true;
                None
            }
            Act::ZimmermanTools => {
                self.tools.open = true;
                None
            }
            Act::Scripts => {
                self.scripts.show();
                None
            }
        };
        if let Some(job) = job.filter(|_| !self.is_busy()) {
            self.start_job(job);
        }
    }

    fn new_case_window(&mut self, ctx: &egui::Context) {
        let Some(nc) = self.new_case.as_mut() else { return };
        let mut create = false;
        let mut cancel = false;
        egui::Window::new("New case").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
            egui::Grid::new("newcase").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label("Cases folder");
                ui.horizontal(|ui| {
                    ui.label(RichText::new(nc.cases_dir.as_ref().map_or("choose a folder for all your cases".to_string(), |d| d.display().to_string())).strong());
                    if ui.button("Choose...").on_hover_text("Every case gets its own sub-folder here, holding the case file, index, thumbnails and tool results").clicked() {
                        let mut dlg = rfd::FileDialog::new().set_title("Folder that holds all your cases");
                        if let Some(d) = &nc.cases_dir {
                            dlg = dlg.set_directory(d);
                        }
                        if let Some(d) = dlg.pick_folder() {
                            nc.cases_dir = Some(d);
                        }
                    }
                });
                ui.end_row();
                ui.label("Case number");
                ui.add(egui::TextEdit::singleline(&mut nc.number).hint_text("your own reference (optional)").desired_width(260.0));
                ui.end_row();
                ui.label("Case name");
                ui.add(egui::TextEdit::singleline(&mut nc.name).desired_width(260.0));
                ui.end_row();
                ui.label("Examiner");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut nc.examiner).desired_width(200.0));
                    let recent = crate::prefs::recent_examiners();
                    if !recent.is_empty() {
                        egui::ComboBox::from_id_salt("recent_examiners").selected_text("recent").show_ui(ui, |ui| {
                            for n in &recent {
                                if ui.selectable_label(nc.examiner == *n, n).clicked() {
                                    nc.examiner = n.clone();
                                }
                            }
                        });
                    }
                });
                ui.end_row();
                ui.label("Evidence");
                ui.horizontal(|ui| {
                    if ui.button("Add an image now...").clicked() {
                        if let Some(p) = rfd::FileDialog::new().add_filter("disk image", &["e01", "E01", "Ex01", "dd", "raw", "img", "001", "vhd", "vhdx", "vmdk"]).add_filter("all files", &["*"]).pick_file() {
                            nc.image = Some(p);
                        }
                    }
                    ui.label(RichText::new(nc.image.as_ref().map_or("(optional; you can add evidence later)".to_string(), |p| p.display().to_string())).weak());
                    if nc.image.is_some() && ui.small_button("clear").clicked() {
                        nc.image = None;
                    }
                });
                ui.end_row();
            });
            if let Some(d) = &nc.cases_dir {
                if !nc.name.trim().is_empty() {
                    ui.label(RichText::new(format!("Will be created in {}", d.join(crate::prefs::case_folder_name(&nc.number, &nc.name)).display())).weak());
                }
            }
            if !nc.error.is_empty() {
                ui.colored_label(WARN, &nc.error);
            }
            ui.horizontal(|ui| {
                create = ui.add_enabled(!nc.name.trim().is_empty() && nc.cases_dir.is_some(), egui::Button::new("Create case")).clicked();
                cancel = ui.button("Cancel").clicked();
            });
        });
        if create {
            let (number, name, examiner) = (nc.number.trim().to_string(), nc.name.trim().to_string(), nc.examiner.trim().to_string());
            let root = nc.cases_dir.clone().unwrap_or_default();
            let folder = root.join(crate::prefs::case_folder_name(&number, &name));
            let file = folder.join(format!("{}.hfscase", crate::prefs::safe_name(&name)));
            let image = nc.image.clone();
            let made = if file.exists() {
                Err(format!("{} already exists; choose another name or number", file.display()))
            } else {
                std::fs::create_dir_all(&folder).map_err(|e| format!("{}: {e}", folder.display())).and_then(|_| hfs_case::Case::create(&file, &name, &examiner).and_then(|c| if number.is_empty() { Ok(()) } else { c.set_number(&number) }).map_err(|e| format!("{}: {e}", file.display())))
            };
            match made {
                Ok(()) => {
                    crate::prefs::remember_examiner(&examiner);
                    crate::prefs::set_cases_dir(&root);
                    self.new_case = None;
                    self.open_case(&file);
                    if let Some(img) = image {
                        self.start_job(Job::AddImage(img));
                    }
                }
                Err(e) => {
                    if let Some(nc) = self.new_case.as_mut() {
                        nc.error = e;
                    }
                }
            }
        } else if cancel {
            self.new_case = None;
        }
    }

    /// Right-click Export: copy the items into `<case>.hfsout\Exports\<UTC date and time>` (deleted files and streams
    /// included, folder structure kept) with the usual hash manifest.
    fn quick_export(&mut self, paths: Vec<String>) {
        if self.is_busy() {
            self.status = "Another job is running; try the export again when it has finished".to_string();
            return;
        }
        let Some(open) = &self.open else { return };
        let Some(v) = open.current_volume() else { return };
        let mut dir_name = open.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "case".into());
        dir_name.push_str(".hfsout");
        let stamp: String = hfs_case::now_utc().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        let base = std::path::absolute(&open.path).unwrap_or_else(|_| open.path.clone()).with_file_name(dir_name).join("Exports");
        let dest = base.join(stamp.trim_end_matches('-'));
        if let Err(e) = std::fs::create_dir_all(&dest) {
            self.status = format!("Could not create the Exports folder {}: {e}", dest.display());
            return;
        }
        let req = ExportRequest { evidence: v.evidence_id, part: v.idx, paths, dest, deleted: true, streams: true, full_paths: false, leave_out_malware: false };
        self.start_job(Job::Export(req));
    }

    /// Open the Export dialog for the volume being looked at: the selected item, the open folder, or everything.
    fn open_export_dialog(&mut self) {
        let Some(open) = &self.open else { return };
        let Some(v) = open.current_volume() else { return };
        let mut choices = Vec::new();
        let chosen = open.chosen_paths();
        if chosen.len() > 1 {
            choices.push((format!("The {} selected items (folders with everything in them)", chosen.len()), chosen));
        } else if let Some(s) = open.selected.as_ref().filter(|s| s.volume_id == v.id) {
            choices.push((format!("{} \"{}\"", if s.is_dir { "The selected folder" } else { "The selected file" }, s.path), vec![s.path.clone()]));
        }
        if !open.folder.is_empty() && !choices.iter().any(|(_, p)| p.len() == 1 && p[0].eq_ignore_ascii_case(&open.folder)) {
            choices.push((format!("The open folder \"{}\" and everything in it", open.folder), vec![open.folder.clone()]));
        }
        choices.push(("The whole volume".to_string(), vec![String::new()]));
        self.export_dialog = Some(ExportDialog { evidence: v.evidence_id, part: v.idx, choices, choice: 0, deleted: false, streams: true, full_paths: false, dest: None, volume_id: v.id, warn: None, leave_out: false });
    }

    /// The Export dialog: what to copy, the options, and the folder to copy into; nothing starts until Start.
    fn export_window(&mut self, ctx: &egui::Context) {
        let busy = self.is_busy();
        let case_path = self.open.as_ref().map(|o| o.path.clone());
        let Some(d) = self.export_dialog.as_mut() else { return };
        let (mut start, mut cancel) = (false, false);
        if d.warn.is_some() {
            // Confirmation step: flagged (or never-scanned) files are in the selection.
            let mut back = false;
            egui::Window::new("Malware warning").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
                let w = d.warn.as_ref().expect("warning is set");
                if !w.infected.is_empty() {
                    ui.label(RichText::new(format!("{} of the {} files to export were flagged by the antivirus scan.", w.infected.len(), w.files)).color(MALWARE).strong());
                    egui::ScrollArea::vertical().max_height(140.0).show(ui, |ui| {
                        for (p, s) in w.infected.iter().take(200) {
                            ui.label(RichText::new(format!("{p}  ({s})")).color(MALWARE));
                        }
                        if w.infected.len() > 200 {
                            ui.label(format!("... and {} more", w.infected.len() - 200));
                        }
                    });
                    ui.label("Opening or running these files on a working machine may harm it. Evidence stays exportable: you decide.");
                    ui.radio_value(&mut d.leave_out, false, "Export them anyway (the manifest records the verdict)");
                    ui.radio_value(&mut d.leave_out, true, "Leave the flagged files out");
                }
                if w.not_scanned > 0 {
                    ui.add_space(4.0);
                    ui.label(RichText::new(format!("{} file(s) were not scanned (never scanned, too large, or a scan error). \"Not scanned\" does not mean clean.", w.not_scanned)).weak());
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    start = ui.add_enabled(!busy, egui::Button::new("Continue with export")).clicked();
                    back = ui.button("Back").clicked();
                });
            });
            if back {
                d.warn = None;
            }
            if start {
                let d = self.export_dialog.take().expect("dialog is open");
                let paths = d.choices[d.choice.min(d.choices.len() - 1)].1.clone();
                self.start_job(Job::Export(ExportRequest { evidence: d.evidence, part: d.part, paths, dest: d.dest.expect("folder chosen"), deleted: d.deleted, streams: d.streams, full_paths: d.full_paths, leave_out_malware: d.leave_out }));
            }
            return;
        }
        egui::Window::new("Export files").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
            ui.label(RichText::new("What to export").strong());
            for (i, (label, _)) in d.choices.iter().enumerate() {
                ui.radio_value(&mut d.choice, i, label);
            }
            ui.add_space(6.0);
            ui.checkbox(&mut d.deleted, "Include deleted files found inside the folder");
            ui.checkbox(&mut d.streams, "Include alternate data streams (saved as name@stream)");
            ui.checkbox(&mut d.full_paths, "Keep the whole path from the volume root");
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Choose folder...").clicked() {
                    if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                        d.dest = Some(dir);
                    }
                }
                ui.label(RichText::new(d.dest.as_ref().map_or("(no folder chosen)".to_string(), |p| p.display().to_string())).weak());
            });
            ui.label(RichText::new("Files are hashed as they are copied; a manifest with MD5, SHA-1 and SHA-256 is written beside them. Nothing already there is overwritten.").weak());
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                start = ui.add_enabled(d.dest.is_some() && !busy, egui::Button::new("Start export")).clicked();
                cancel = ui.button("Cancel").clicked();
            });
        });
        if start {
            let paths = d.choices[d.choice.min(d.choices.len() - 1)].1.clone();
            // Look for flagged / unscanned files first; only a clean selection starts straight away.
            let preview = case_path.and_then(|cp| hfs_case::export::av_preview(&cp, d.volume_id, &paths, d.deleted).ok());
            match preview {
                Some(p) if !p.infected.is_empty() || p.not_scanned > 0 && p.files > 0 && p.not_scanned < p.files => d.warn = Some(p),
                _ => {
                    let d = self.export_dialog.take().expect("dialog is open");
                    self.start_job(Job::Export(ExportRequest { evidence: d.evidence, part: d.part, paths, dest: d.dest.expect("folder chosen"), deleted: d.deleted, streams: d.streams, full_paths: d.full_paths, leave_out_malware: false }));
                }
            }
        } else if cancel {
            self.export_dialog = None;
        }
    }

    /// Open the Carve dialog, with the volume being looked at ticked and the kinds of file last chosen (or all).
    fn open_carve_dialog(&mut self) {
        let Some(open) = &self.open else { return };
        let current = open.vol;
        let mut volumes: Vec<CarveVolume> = open
            .volumes
            .iter()
            .map(|v| {
                let ev = open.evidence.iter().find(|e| e.id == v.evidence_id).map_or("?", |e| e.label.as_str());
                CarveVolume { evidence: v.evidence_id, part: v.idx, label: format!("{ev}: {} ({})", v.title(), fmt::human(v.sectors * 512)), readable: readable_fs(&v.fs), checked: current == Some(v.id) }
            })
            .collect();
        if !volumes.iter().any(|v| v.checked) {
            if let Some(first) = volumes.iter_mut().find(|v| v.readable) {
                first.checked = true;
            }
        }
        let types = self.carve_memory.clone().unwrap_or_else(|| hfs_carve::catalog().iter().map(|t| t.key).collect());
        let (custom, problem) = load_custom(&[]);
        if let Some(e) = problem {
            self.status = format!("Could not read your saved signatures: {e}");
        }
        self.carve_dialog = Some(CarveDialog { types, custom, volumes, whole_partition: false, append: false, export_dir: None });
    }

    /// The Carve dialog: choose what to carve for, where, and in which volumes; nothing starts until Start is pressed.
    fn carve_window(&mut self, ctx: &egui::Context) {
        let busy = self.is_busy();
        let Some(d) = self.carve_dialog.as_mut() else { return };
        let catalog = hfs_carve::catalog();
        let (mut start, mut cancel, mut new_signature) = (false, false, false);
        egui::Window::new("Carve for files").collapsible(false).resizable(true).default_width(640.0).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
            egui::ScrollArea::vertical().max_height(ctx.content_rect().height() - 190.0).auto_shrink([false, true]).show(ui, |ui| {
                ui.label(RichText::new("Carving finds files from what they look like, in space that no file system entry describes. Each file is sized from its own structure, so it is whole or not reported.").weak());
                ui.add_space(6.0);
                ui.heading("1. What to look for");
                ui.horizontal_wrapped(|ui| {
                    if ui.button("All").clicked() {
                        d.types = catalog.iter().map(|t| t.key).collect();
                    }
                    if ui.button("None").clicked() {
                        d.types.clear();
                    }
                    ui.label(RichText::new("Only:").weak());
                    let mut groups: Vec<&str> = catalog.iter().map(|t| t.group).collect();
                    groups.dedup();
                    for g in groups {
                        if ui.button(g).clicked() {
                            d.types = catalog.iter().filter(|t| t.group == g).map(|t| t.key).collect();
                        }
                    }
                });
                let mut last = "";
                for t in catalog {
                    if t.group != last {
                        ui.add_space(3.0);
                        ui.label(RichText::new(t.group).strong());
                        last = t.group;
                    }
                    let mut on = d.types.contains(t.key);
                    if ui.checkbox(&mut on, t.label).changed() {
                        if on {
                            d.types.insert(t.key);
                        } else {
                            d.types.remove(t.key);
                        }
                    }
                }
                ui.add_space(6.0);
                ui.label(RichText::new("Your own signatures").strong());
                if d.custom.is_empty() {
                    ui.label(RichText::new("None yet. For a kind of file the tool does not know, browse for a sample file and it works out a signature for you.").weak());
                }
                let mut delete = None;
                for (i, c) in d.custom.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut c.checked, format!("{} (.{})", c.sig.name, c.sig.ext)).on_hover_text(hfs_carve::describe(&c.sig));
                        if ui.small_button(if c.confirm_delete { "Really delete?" } else { "Delete" }).clicked() {
                            if c.confirm_delete {
                                delete = Some(i);
                            } else {
                                c.confirm_delete = true;
                            }
                        }
                    });
                }
                if let Some(i) = delete {
                    let name = d.custom[i].sig.name.clone();
                    match hfs_carve::remove_signature(&name) {
                        Ok(_) => {
                            d.custom.remove(i);
                        }
                        Err(_) => d.custom[i].confirm_delete = false,
                    }
                }
                if ui.button("New signature from a sample file...").on_hover_text("Browse for example files of a new kind; the tool proposes a header and a way to find where files end").clicked() {
                    new_signature = true;
                }
                ui.add_space(8.0);
                ui.heading("2. Where to look");
                ui.radio_value(&mut d.whole_partition, false, "Unallocated space only (recommended): space no file owns, including the space of deleted files");
                ui.radio_value(&mut d.whole_partition, true, "The whole partition: every cluster, also what files still use (slower; also finds copies inside live data)");
                ui.add_space(8.0);
                ui.heading("3. Which volumes");
                ui.horizontal(|ui| {
                    if ui.small_button("All readable").clicked() {
                        for v in &mut d.volumes {
                            v.checked = v.readable;
                        }
                    }
                    if ui.small_button("None").clicked() {
                        for v in &mut d.volumes {
                            v.checked = false;
                        }
                    }
                });
                for v in &mut d.volumes {
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut v.checked, &v.label);
                        if !v.readable {
                            ui.label(RichText::new("no readable file system: the whole partition is searched").weak());
                        }
                    });
                }
                ui.add_space(8.0);
                ui.heading("4. Results");
                ui.checkbox(&mut d.append, "Add to the results of earlier carves (otherwise each carved volume's earlier results are replaced)");
                ui.horizontal(|ui| {
                    ui.label("Also save the carved files to a folder:");
                    if ui.button("Choose...").clicked() {
                        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                            d.export_dir = Some(dir);
                        }
                    }
                    if d.export_dir.is_some() && ui.small_button("Don't save").clicked() {
                        d.export_dir = None;
                    }
                });
                ui.label(RichText::new(match &d.export_dir {
                    Some(p) => format!("Files will be saved in {} as <offset>.<type>. Carved files can be malware; antivirus software may react.", p.display()),
                    None => "Nothing is written to disk: carved files stay in the image and are read from it when you look at them.".to_string(),
                }).weak());
            });
            ui.separator();
            let volumes = d.volumes.iter().filter(|v| v.checked).count();
            ui.horizontal(|ui| {
                let ready = (!d.types.is_empty() || d.custom.iter().any(|c| c.checked)) && volumes > 0 && !busy;
                start = ui.add_enabled(ready, egui::Button::new("Start carving")).clicked();
                cancel = ui.button("Cancel").clicked();
                let own = d.custom.iter().filter(|c| c.checked).count();
                ui.label(RichText::new(format!(
                    "{} of {} kind(s) of file{}, {} volume(s){}",
                    d.types.len(),
                    catalog.len(),
                    if own > 0 { format!(" and {own} of your own signature(s)") } else { String::new() },
                    volumes,
                    if busy { " - wait for the running job to finish" } else { "" }
                )).weak());
            });
        });
        if new_signature {
            self.sig_dialog = Some(crate::signature_ui::SigDialog::new());
        }
        if start {
            let d = self.carve_dialog.take().expect("dialog is open");
            let targets: Vec<CarveTarget> = d.volumes.iter().filter(|v| v.checked).map(|v| CarveTarget { evidence: v.evidence, part: v.part, raw: d.whole_partition || !v.readable }).collect();
            let all = d.types.len() == catalog.len();
            let choice = CarveChoice {
                types: (!all).then(|| d.types.iter().map(|k| k.to_string()).collect()),
                append: d.append,
                export_dir: d.export_dir.clone(),
                custom: d.custom.iter().filter(|c| c.checked).map(|c| c.sig.clone()).collect(),
            };
            self.carve_memory = Some(d.types);
            self.start_job(Job::Carve(targets, choice));
        } else if cancel {
            self.carve_dialog = None;
        }
    }

    /// The window that learns a signature from sample files; a saved signature is offered in the Carve dialog.
    fn sig_window(&mut self, ctx: &egui::Context) {
        let Some(dialog) = self.sig_dialog.as_mut() else { return };
        match dialog.show(ctx) {
            crate::signature_ui::Outcome::Open => {}
            crate::signature_ui::Outcome::Closed => self.sig_dialog = None,
            crate::signature_ui::Outcome::Saved(sig) => {
                self.sig_dialog = None;
                self.status = format!("Saved the signature \"{}\" (.{}); tick it in the Carve dialog to carve with it.", sig.name, sig.ext);
                // An open Carve dialog shows the new signature, ticked, and keeps the other choices.
                if let Some(d) = self.carve_dialog.as_mut() {
                    let mut ticked: Vec<String> = d.custom.iter().filter(|c| c.checked).map(|c| c.sig.name.clone()).collect();
                    ticked.push(sig.name.clone());
                    d.custom = load_custom(&ticked).0;
                }
            }
        }
    }

    fn screenshot(&mut self, ctx: &egui::Context) {
        let Some(shot) = &self.shot else { return };
        // HFS_GUI_CANCEL_MS = N: press Cancel on a running job N ms after it started (to check stopping a job).
        if let (Some(job), Some(ms)) = (&self.job, std::env::var("HFS_GUI_CANCEL_MS").ok().and_then(|v| v.parse::<u64>().ok())) {
            if job.started.elapsed() > Duration::from_millis(ms) {
                job.cancel.store(true, Ordering::Relaxed);
            }
        }
        if self.scripts.running() && std::env::var("HFS_GUI_CANCEL_MS").ok().and_then(|v| v.parse::<u64>().ok()).is_some_and(|ms| shot.started.elapsed() > Duration::from_millis(ms)) {
            self.scripts.stop_running();
        }
        let waiting = self.is_busy() || self.wizard.scanning() || self.open.as_ref().is_some_and(|o| (o.view.requested.is_some() && o.view.loaded.is_none()) || o.gal.pending() > 0);
        if shot.started.elapsed() > Duration::from_secs(4) && !waiting {
            let asked = ctx.data_mut(|d| d.get_temp::<bool>(egui::Id::unique("shot_asked")).unwrap_or(false));
            if !asked {
                ctx.data_mut(|d| d.insert_temp(egui::Id::unique("shot_asked"), true));
                let (path, c) = (shot.path.clone(), ctx.clone());
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |img| {
                    let [w, h] = img.size;
                    match image::RgbaImage::from_raw(w as u32, h as u32, img.as_raw().to_vec()).map(|i| i.save(&path)) {
                        Some(Ok(())) => eprintln!("saved {}", path.display()),
                        _ => eprintln!("could not save {}", path.display()),
                    }
                    c.send_viewport_cmd(egui::ViewportCommand::Close);
                })));
            }
        }
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

impl eframe::App for App {
    fn on_exit(&mut self) {
        // Case Notes are saved, hash-checked and logged even when the program is closed with the window still open.
        self.notes.close();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let ctx = &ctx;
        self.poll();
        crate::artifact_info::show(ctx);

        let bar = crate::prefs::toolbar_frame(ui);
        egui::Panel::top("menu").frame(bar).show(ui, |ui| self.menu(ui));
        if let Some(act) = self.pending_ribbon.take() {
            self.ribbon_act(act);
        }
        egui::Panel::bottom("status").show(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(job) = &self.job {
                    ui.spinner();
                    match job.fraction {
                        Some(f) => ui.add(egui::ProgressBar::new(f).desired_width(240.0).text(&job.text)),
                        None => ui.label(&job.text),
                    };
                    if job.cancellable {
                        let asked = job.cancel.load(Ordering::Relaxed);
                        if ui.add_enabled(!asked, egui::Button::new(if asked { "Stopping..." } else { "Cancel" })).clicked() {
                            job.cancel.store(true, Ordering::Relaxed);
                        }
                    }
                }
                ui.label(&self.status);
            });
        });
        self.new_case_window(ctx);
        self.tools.show(ctx);
        {
            let volume = self.open.as_ref().and_then(|o| o.current_volume().map(|v| (v.evidence_id, v.idx, v.title())));
            let busy = self.is_busy();
            if let Some(req) = self.kape.show(ctx, volume, busy) {
                self.start_job(Job::Kape(req));
            }
        }
        {
            let busy = self.is_busy();
            if let Some(req) = self.wizard.show(ctx, busy) {
                self.start_job(Job::Triage(req.evidence, req.part, req.refresh, Some((req.types, req.note))));
            }
        }
        self.carve_window(ctx);
        self.export_window(ctx);
        self.sig_window(ctx);
        // HFS_GUI_ICONS=1 shows the icon sheet (for screenshots).
        if std::env::var_os("HFS_GUI_ICONS").is_some() {
            egui::Window::new("Icons").show(ctx, |ui| crate::icons::sheet(ui));
        }
        {
            let case = self.open.as_ref().map(|o| o.path.clone());
            self.notes.window(ctx, case.as_deref());
            if self.notes.take_log_dirty() {
                if let Some(open) = self.open.as_mut() {
                    if let Ok(rows) = data::log(&open.path, 25) {
                        open.log = rows;
                    }
                }
            }
        }
        let env = self.open.as_ref().map(|o| o.script_env());
        let busy_job = self.job.is_some();
        if self.scripts.window(ctx, env.as_ref(), busy_job) == crate::script_ui::Event::Finished {
            if let Some(open) = self.open.as_mut() {
                open.refresh();
            }
        }

        let Some(open) = self.open.as_mut() else {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(ui.available_height() / 3.0);
                    ui.heading("hfs");
                    ui.label("File > Open case, or File > New case, to begin.");
                });
            });
            self.screenshot(ctx);
            return;
        };

        egui::Panel::top("tabs").frame(crate::prefs::toolbar_frame(ui)).show(ui, |ui| {
            self.last_tab[tab_group(self.tab)] = self.tab;
            let group = tab_group(self.tab);
            ui.horizontal(|ui| {
                for (g, (name, tabs)) in TAB_GROUPS.iter().enumerate() {
                    if ui.selectable_label(group == g, RichText::new(*name).strong()).clicked() && group != g {
                        self.tab = self.last_tab[g];
                        if self.tab == Tab::Journal {
                            open.load_journal();
                        }
                    }
                    let _ = tabs;
                }
                ui.separator();
                ui.label(RichText::new(format!("{}  ({})", open.name, open.path.display())).weak());
                ui.separator();
                let on = open.view.layout.ribbon;
                if ui.selectable_label(on, "Ribbon").on_hover_text("Show or hide the row of icon buttons under the tabs").clicked() {
                    open.view.layout.ribbon = !on;
                }
            });
            let subs = TAB_GROUPS[group].1;
            if subs.len() > 1 {
                ui.horizontal(|ui| {
                    ui.add_space(12.0);
                    for (tab, label) in subs {
                        if ui.selectable_label(self.tab == *tab, *label).clicked() {
                            self.tab = *tab;
                            if *tab == Tab::Journal {
                                open.load_journal();
                            }
                        }
                    }
                });
            }
            // The ribbon of this major tab (hidden with the Ribbon button).
            if !open.view.layout.ribbon {
                return;
            }
            ui.separator();
            let state = crate::ribbon::State { case: true, volume: open.current_volume().is_some(), evidence: open.selected_evidence().is_some(), busy: self.job.is_some() || self.scripts.running() };
            if let Some(act) = crate::ribbon::show(ui, group, state) {
                self.pending_ribbon = Some(act);
            }
        });

        // Panel sizes and the ribbon switch are remembered once a drag is over (the File System tab also does this).
        if open.view.layout != open.view.saved_layout && !ui.input(|i| i.pointer.any_down()) {
            crate::prefs::save_layout(&open.view.layout);
            open.view.saved_layout = open.view.layout.clone();
        }

        let busy = self.job.is_some() || self.scripts.running();
        let mut switch_to = None;
        let mut new_job = None;
        let mut want_carve_dialog = false;
        if let Some(req) = open.hs.make_window(ui.ctx(), busy) {
            new_job = Some(Job::HashSetCreate(req));
        }
        match self.tab {
            Tab::Evidence => open.evidence_tab(ui, &mut switch_to, &mut new_job, busy),
            Tab::Files => open.files_tab(ui, &self.reader, busy),
            Tab::Journal => open.journal_tab(ui),
            Tab::Timeline => open.timeline_tab(ui, &mut switch_to),
            Tab::Carved => open.carved_tab(ui, &self.reader, &mut want_carve_dialog, busy),
            Tab::Entropy => open.entropy_tab(ui, &mut new_job, busy, &mut switch_to),
            Tab::Gallery => {
                let vinfo: Vec<crate::gallery_ui::VolumeInfo> = open.volumes.iter().filter_map(|v| open.evidence.iter().find(|e| e.id == v.evidence_id).map(|e| (v.id, e.path.clone(), v.idx, open.volume_label(v)))).collect();
                let actions = open.gal.show(ui, &open.path, &vinfo, busy, &open.marked_files);
                if let Some((vol, path)) = actions.goto {
                    switch_to = Some(Tab::Files);
                    let ctx = ui.ctx().clone();
                    open.goto(&ctx, vol, &path);
                }
                if let Some((vol, path)) = actions.timeline {
                    open.timeline_for_file(vol, &path);
                }
                if let Some(m) = actions.mark {
                    let r = hfs_case::Case::open(&open.path).and_then(|mut c| {
                        let mut n = 0;
                        if !m.files.is_empty() {
                            n += if m.flag.is_empty() { c.bookmark_files(&m.files, "Gallery selection", "selected in the gallery")? as usize } else { c.flag_files(&m.files, &m.flag)? };
                        }
                        if !m.carved.is_empty() {
                            n += c.bookmark_snapshots(&m.carved, "Gallery selection", "", &m.flag)?;
                        }
                        Ok(n)
                    });
                    self.status = match r {
                        Ok(n) if m.flag.is_empty() => format!("{n} picture(s) bookmarked in \"Gallery selection\""),
                        Ok(n) => format!("{n} picture(s) flagged \"{}\"", m.flag),
                        Err(e) => e.to_string(),
                    };
                    // Not refresh(): that reloads the whole gallery and would drop the selection the space bar just moved.
                    open.bookmarks_changed();
                }
                if let Some(ids) = actions.hash_set {
                    let n = ids.len();
                    open.hs.open_make(HsSource::FileIds(ids), format!("the {n} picture(s) selected in the gallery"), false);
                }
                if actions.auto_metadata {
                    // Only volumes that have no metadata yet; "Update metadata" still redoes everything.
                    let done: std::collections::HashSet<i64> = hfs_case::query_values(&open.path, "SELECT volume_id FROM metadata_runs", &[]).map(|t| t.rows.iter().filter_map(|r| if let hfs_case::SqlValue::Integer(i) = r[0] { Some(i) } else { None }).collect()).unwrap_or_default();
                    let targets: Vec<(i64, usize)> = open.volumes.iter().filter(|v| v.ingested.is_some() && !done.contains(&v.id)).map(|v| (v.evidence_id, v.idx)).collect();
                    if !targets.is_empty() {
                        new_job = Some(Job::Metadata(targets));
                    }
                }
                if actions.extract_metadata {
                    new_job = Some(Job::Metadata(open.volumes.iter().filter(|v| v.ingested.is_some()).map(|v| (v.evidence_id, v.idx)).collect()));
                }
            }
            Tab::Artifacts => {
                let choices: Vec<crate::artifacts_ui::VolumeChoice> = open.volumes.iter().filter(|v| v.ingested.is_some()).map(|v| (v.evidence_id, v.idx, open.volume_label(v))).collect();
                if let Some(targets) = open.art.show(ui, &open.path, &choices, busy) {
                    new_job = Some(Job::Artifacts(targets));
                }
                if std::mem::take(&mut open.art.changed) {
                    open.bookmarks_changed();
                }
                if let Some((t, kind, category, source, name)) = open.art.timeline_request.take() {
                    open.tl.focus_time(t, &kind, &category, &source, &name);
                    switch_to = Some(Tab::Timeline);
                }
                if let Some((vol, path)) = open.art.goto_request.take() {
                    switch_to = Some(Tab::Files);
                    let ctx = ui.ctx().clone();
                    open.goto(&ctx, vol, &path);
                }
            }
            Tab::History => {
                let choices: Vec<crate::artifacts_ui::VolumeChoice> = open.volumes.iter().filter(|v| v.ingested.is_some()).map(|v| (v.evidence_id, v.idx, open.volume_label(v))).collect();
                if let Some(targets) = open.hist.show(ui, &open.path, &choices, busy) {
                    new_job = Some(Job::History(targets));
                }
                if std::mem::take(&mut open.hist.changed) {
                    open.bookmarks_changed();
                }
                if let Some((t, kind, category, source, name)) = open.hist.timeline_request.take() {
                    open.tl.focus_time(t, &kind, &category, &source, &name);
                    switch_to = Some(Tab::Timeline);
                }
                if let Some((vol, path)) = open.hist.goto_request.take() {
                    switch_to = Some(Tab::Files);
                    let ctx = ui.ctx().clone();
                    open.goto(&ctx, vol, &path);
                }
            }
            Tab::Events => {
                let choices: Vec<crate::events_ui::VolumeChoice> = open.volumes.iter().filter(|v| v.ingested.is_some()).map(|v| (v.evidence_id, v.idx, open.volume_label(v))).collect();
                if let Some(targets) = open.ev.show(ui, &open.path, &choices, busy) {
                    new_job = Some(Job::Events(targets));
                }
                if std::mem::take(&mut open.ev.changed) {
                    open.bookmarks_changed();
                }
                if let Some((t, kind, category, source, name)) = open.ev.timeline_request.take() {
                    open.tl.focus_time(t, &kind, &category, &source, &name);
                    switch_to = Some(Tab::Timeline);
                }
            }
            Tab::Mail => {
                let choices: Vec<crate::mail_ui::VolumeChoice> = open.volumes.iter().filter(|v| v.ingested.is_some()).map(|v| (v.evidence_id, v.idx, open.volume_label(v))).collect();
                if let Some((targets, deleted)) = open.mail.show(ui, &open.path, &choices, busy) {
                    new_job = Some(Job::Mail(targets, deleted));
                }
                if let Some((mark, flag)) = open.mail.take_bookmark() {
                    open.bookmark_snapshot(mark, "Email", &flag);
                    self.status = open.view.bookmark_note.clone();
                }
            }
            Tab::Results => {
                open.results.evidence_zones = open.evidence.iter().map(|e| (e.id, e.tz.clone())).collect();
                if open.results.show(ui, &open.path) {
                    open.refresh();
                }
                // "Show in Timeline" on a time cell of a tool-result row.
                if let Some((t, kind, category, source, name)) = open.results.timeline_request.take() {
                    open.tl.focus_time(t, &kind, &category, &source, &name);
                    switch_to = Some(Tab::Timeline);
                }
                // "Show file in evidence" on any tool-result row that names a file.
                if let Some(p) = open.results.file_goto.take() {
                    let ctx = ui.ctx().clone();
                    let (found, msg) = open.goto_named_file(&ctx, &p);
                    if found {
                        switch_to = Some(Tab::Files);
                    }
                    self.status = msg;
                }
                // "Go to evidence" on a triage finding: open the row it is about, or the nearest list.
                if let Some(g) = open.results.goto.take() {
                    let src = g.source.as_str();
                    if g.kind == "event" && g.id > 0 {
                        open.ev.focus(g.id);
                        switch_to = Some(Tab::Events);
                    } else if g.kind == "artifact" && g.id > 0 {
                        open.art.focus(g.id);
                        switch_to = Some(Tab::Artifacts);
                    } else if g.kind == "file" && g.volume > 0 && !g.path.is_empty() {
                        switch_to = Some(Tab::Files);
                        let ctx = ui.ctx().clone();
                        open.goto(&ctx, g.volume, &g.path);
                    } else if src.starts_with("Events") {
                        switch_to = Some(Tab::Events);
                    } else if let Some(cat) = src.strip_prefix("Artifacts: ") {
                        open.art.set_category(cat.to_string());
                        switch_to = Some(Tab::Artifacts);
                    } else if src.starts_with("File system: change journal") {
                        switch_to = Some(Tab::Journal);
                    } else if src.starts_with("File system") {
                        switch_to = Some(Tab::Files);
                    } else {
                        self.status = "This finding does not point at a stored row (see its Where to look text).".to_string();
                    }
                }
            }
            Tab::Index => {
                let choices: Vec<crate::keyword_ui::VolumeChoice> = open.volumes.iter().filter(|v| v.ingested.is_some()).map(|v| (v.evidence_id, v.idx, open.volume_label(v))).collect();
                let (mut request, mut go) = (None, None);
                open.ix.show(ui, &open.path, &choices, busy, &mut request, &mut go);
                if let Some(req) = request {
                    new_job = Some(Job::IndexBuild(req));
                }
                if let Some((vol, path)) = go {
                    switch_to = Some(Tab::Files);
                    let ctx = ui.ctx().clone();
                    open.goto(&ctx, vol, &path);
                }
                if std::mem::take(&mut open.ix.changed) {
                    open.refresh();
                }
            }
            Tab::Keywords => {
                let choices: Vec<crate::keyword_ui::VolumeChoice> = open.volumes.iter().filter(|v| v.ingested.is_some()).map(|v| (v.evidence_id, v.idx, open.volume_label(v))).collect();
                let (mut go, mut bookmark, mut delete) = (None, None, None);
                if let Some(req) = open.kw.show(ui, &open.path, &choices, busy, &mut go, &mut bookmark, &mut delete) {
                    new_job = Some(Job::KeywordSearch(req));
                }
                if let Some((vol, path)) = open.kw.timeline_file.take() {
                    open.timeline_for_file(vol, &path);
                }
                if let Some((vol, path)) = go {
                    switch_to = Some(Tab::Files);
                    let ctx = ui.ctx().clone();
                    open.goto(&ctx, vol, &path);
                }
                if open.kw.take_changed() {
                    open.refresh();
                }
                if let Some(id) = bookmark {
                    let r = hfs_case::Case::open(&open.path).and_then(|mut c| c.bookmark_keyword_hits(id, None));
                    open.kw.bookmarked(match r {
                        Ok(n) => format!("{n} bookmark(s) added for search #{id}"),
                        Err(e) => e.to_string(),
                    });
                    open.refresh();
                }
                if let Some(id) = delete {
                    let r = hfs_case::Case::open(&open.path).and_then(|mut c| c.delete_keyword_search(id));
                    open.kw.bookmarked(match r {
                        Ok(_) => format!("search #{id} deleted"),
                        Err(e) => e.to_string(),
                    });
                    open.refresh();
                }
            }
            Tab::HashSets => {
                let (mut match_sets, mut go) = (None, None);
                open.hs.show(ui, &open.path, busy, &mut match_sets, &mut go);
                if let Some((vol, path)) = open.hs.timeline_file.take() {
                    open.timeline_for_file(vol, &path);
                }
                if let Some(sets) = match_sets {
                    new_job = Some(Job::HashMatch(sets));
                }
                if let Some((vol, path)) = go {
                    switch_to = Some(Tab::Files);
                    let ctx = ui.ctx().clone();
                    open.goto(&ctx, vol, &path);
                }
            }
            Tab::Bookmarks => open.bookmarks_tab(ui, &mut switch_to),
            Tab::Sql => open.sql_tab(ui),
        }
        if let Some(t) = switch_to {
            self.tab = t;
        }
        if let Some(err) = open.take_error() {
            self.status = err;
        }
        if let Some(job) = new_job {
            self.start_job(job);
        }
        if want_carve_dialog {
            self.open_carve_dialog();
        }
        if let Some(open) = self.open.as_mut() {
            if let (Some(path), Some(v)) = (open.entropy_request.take(), open.current_volume().map(|v| (v.evidence_id, v.idx))) {
                self.tab = Tab::Entropy;
                self.start_job(Job::Entropy(EntropyRequest { evidence: v.0, part: v.1, paths: path, whole_volume: false }));
            }
        }
        if let Some(open) = self.open.as_mut() {
            if let Some(n) = open.tl_note.take() {
                self.status = n;
            }
            if let Some((t, kind, category, source, name)) = open.tl_request.take() {
                open.tl.focus_time(t, &kind, &category, &source, &name);
                self.tab = Tab::Timeline;
            }
        }
        if let Some(open) = self.open.as_mut() {
            if let (Some((tool, paths, window)), Some(v)) = (open.ez_request.take(), open.current_volume().map(|v| (v.evidence_id, v.idx))) {
                self.start_job(Job::EzTool(worker::EzRequest { evidence: v.0, part: v.1, tool, paths, window }));
            }
        }
        if let Some(open) = self.open.as_mut() {
            if let (true, Some(v)) = (std::mem::take(&mut open.sig_request), open.current_volume().map(|v| (v.evidence_id, v.idx))) {
                self.start_job(Job::SignatureScan(v.0, v.1));
            }
        }
        if self.open.as_mut().is_some_and(|o| std::mem::take(&mut o.export_request)) {
            self.open_export_dialog();
        }
        if let Some(paths) = self.open.as_mut().and_then(|o| o.export_quick.take()) {
            self.quick_export(paths);
        }
        self.screenshot(ctx);
    }
}

// ---- the open case ----

impl Open {
    fn load(path: &Path) -> Result<Self, String> {
        let mut open = Self {
            path: path.to_path_buf(),
            name: data::meta(path, "name").unwrap_or_default(),
            examiner: data::meta(path, "examiner").unwrap_or_default(),
            number: data::meta(path, "number").unwrap_or_default(),
            evidence: Vec::new(),
            volumes: Vec::new(),
            counts: Counts::default(),
            log: Vec::new(),
            zones: HashMap::new(),
            tz_edit: HashMap::new(),
            tz_note: None,
            show_removed: false,
            remove_form: None,
            vss_compare: None,
            vol: None,
            folder: String::new(),
            children: HashMap::new(),
            list: Vec::new(),
            mode: ListMode::Folder,
            recursive: false,
            recursive_files_only: true,
            page: 0,
            page_total: 0,
            page_key: String::new(),
            export_busy: Arc::new(AtomicBool::new(false)),
            export_note: Arc::new(std::sync::Mutex::new(String::new())),
            filter_whole: false,
            pane_max: false,
            pane_detached: false,
            filter_counts: Default::default(),
            type_counts: Default::default(),
            type_kind: crate::file_types::Kind::Extension,
            type_search: String::new(),
            show_deleted: true,
            uf_groups: [true, true, true, true, true, false],
            uf_system: false,
            files_table: file_table_state(),
            selected: None,
            multi: BTreeSet::new(),
            anchor: None,
            report: None,
            export_request: false,
            export_quick: None,
            search: String::new(),
            all_volumes: false,
            view: View { detail: Detail::Info, seq: 0, requested: None, stream: String::new(), loaded: None, streams: Vec::new(), hashes: Vec::new(), bookmark_note: String::new(), locked: None, layout: start_layout(), saved_layout: crate::prefs::layout(), pane_folder: "My Bookmarks".to_string(), pane_comment: String::new() },
            j_name: String::new(),
            j_reason: String::new(),
            j_rows: Vec::new(),
            j_for: None,
            j_volumes: Vec::new(),
            e_rows: Vec::new(),
            e_for: None,
            e_sel: None,
            e_note: String::new(),
            entropy_request: None,
            ez_request: None,
            sig_request: false,
            tl_request: None,
            tl_note: None,
            marked_files: Default::default(),
            marked_carved: data::bookmarked_carved(path),
            c_rows: Vec::new(),
            c_for: None,
            c_ev: None,
            c_sel: None,
            c_detail: Detail::Info,
            c_requested: None,
            c_note: String::new(),
            text_sel: None,
            e_flags: Default::default(),
            tl: crate::timeline_ui::TimelineUi::new(),
            bookmarks: Vec::new(),
            bookmarks_table: { let mut t = TableState::new(7, None).named("bookmarks"); t.view.wrappable = true; t },
            bookmarks_wrap_w: std::cell::Cell::new(300.0),
            bookmarks_wrap_init: false,
            bm: crate::bookmarks_ui::BmState::new(),
            journal_table: TableState::new(4, None).named("journal"),
            carved_table: TableState::new(10, None).named("carved"),
            entropy_table: TableState::new(9, None).named("encryption"),
            hs: crate::hashset_ui::HashSetsUi::new(),
            kw: crate::keyword_ui::KeywordUi::new(),
            art: crate::artifacts_ui::ArtifactsUi::new(),
            hist: crate::artifacts_ui::ArtifactsUi::new_web(),
            ev: crate::events_ui::EventsUi::new(),
            mail: crate::mail_ui::MailUi::new(),
            results: crate::results_ui::ResultsUi::new(),
            ix: crate::index_ui::IndexUi::new(),
            gal: crate::gallery_ui::GalleryUi::new(),
            hex_files: Default::default(),
            native: Default::default(),
            thumbs: Default::default(),
            hex_carved: Default::default(),
            sql_table: TableState::new(0, None),
            sql_text: "SELECT status, count(*) AS files FROM hashes GROUP BY status ORDER BY 2 DESC".into(),
            sql_result: None,
        };
        open.evidence = data::evidence(path)?;
        open.volumes = data::volumes(path)?;
        open.counts = data::counts(path)?;
        open.log = data::log(path, 25)?;
        open.bookmarks = data::bookmarks(path)?;
        open.rebuild_zones();
        open.vol = open.volumes.iter().find(|v| v.ingested.is_some()).map(|v| v.id);
        open.reload_list();
        Ok(open)
    }

    /// Each volume's display zone is its evidence item's zone.
    fn rebuild_zones(&mut self) {
        self.zones = self
            .volumes
            .iter()
            .map(|v| {
                let name = self.evidence.iter().find(|e| e.id == v.evidence_id).map_or("UTC", |e| e.tz.as_str());
                (v.id, Zone::parse(name).unwrap_or_else(|_| Zone::utc()))
            })
            .collect();
        self.tz_edit.clear();
    }

    /// The zone times of this volume are shown in.
    fn zone_of(&self, volume: Option<i64>) -> Zone {
        volume.and_then(|v| self.zones.get(&v)).cloned().unwrap_or_else(Zone::utc)
    }

    /// Re-read everything after the case has changed.
    fn refresh(&mut self) {
        let path = self.path.clone();
        let mut errors = Vec::new();
        macro_rules! reload {
            ($field:expr, $call:expr) => {
                match $call {
                    Ok(v) => $field = v,
                    Err(e) => errors.push(e),
                }
            };
        }
        reload!(self.evidence, data::evidence(&path));
        reload!(self.volumes, data::volumes(&path));
        reload!(self.marked_files, data::bookmarked_files(&path));
        reload!(self.counts, data::counts(&path));
        reload!(self.log, data::log(&path, 25));
        reload!(self.bookmarks, data::bookmarks(&path));
        self.bookmarks_table.invalidate();
        self.rebuild_zones();
        self.children.clear();
        self.j_for = None;
        self.c_for = None; // the carved tab reloads itself when it sees this
        self.e_for = None;
        self.filter_counts.invalidate();
        self.type_counts.invalidate();
        self.hs.invalidate();
        self.kw.invalidate();
        self.art.invalidate();
        self.hist.invalidate();
        self.tl.invalidate();
        self.ev.invalidate();
        self.mail.invalidate();
        self.ix.invalidate();
        self.gal.invalidate();
        if self.vol.is_none() {
            self.vol = self.volumes.iter().find(|v| v.ingested.is_some()).map(|v| v.id);
        }
        self.reload_list();
        self.view.requested = None;
        self.view.loaded = None;
        if let Some(e) = errors.into_iter().next() {
            self.view.bookmark_note = e;
        }
    }

    fn take_error(&mut self) -> Option<String> {
        None
    }

    /// What a script is told about the program's state.
    fn script_env(&self) -> crate::script_ui::ScriptEnv {
        let mut vars = Vec::new();
        if let Some(v) = self.current_volume() {
            vars.push(("HFS_EVIDENCE".to_string(), v.evidence_id.to_string()));
            vars.push(("HFS_PART".to_string(), v.idx.to_string()));
            vars.push(("HFS_VOLUME".to_string(), v.id.to_string()));
        }
        vars.push(("HFS_FOLDER".to_string(), self.folder.clone()));
        if let Some(s) = &self.selected {
            vars.push(("HFS_SELECTED".to_string(), s.path.clone()));
        }
        crate::script_ui::ScriptEnv { case_path: self.path.clone(), vars }
    }

    fn current_volume(&self) -> Option<&VolumeItem> {
        self.vol.and_then(|id| self.volumes.iter().find(|v| v.id == id))
    }

    fn selected_evidence(&self) -> Option<i64> {
        self.current_volume().map(|v| v.evidence_id)
    }

    fn volume_label(&self, v: &VolumeItem) -> String {
        let ev = self.evidence.iter().find(|e| e.id == v.evidence_id).map_or("?", |e| e.label.as_str());
        format!("{ev}: {}", v.title())
    }

    /// The folder the filters look in (empty: the whole volume).
    fn filter_scope(&self) -> String {
        if self.filter_whole || self.all_volumes { String::new() } else { self.folder.clone() }
    }

    /// The query behind the file list (None: nothing to list, e.g. no user-file group ticked).
    fn list_query(&self, vol: i64) -> Result<Option<data::ListQuery>, String> {
        let all = if self.all_volumes { None } else { Some(vol) };
        Ok(match &self.mode {
            ListMode::Folder => Some(data::folder_query(vol, &self.folder, self.show_deleted, false, self.recursive, self.recursive_files_only)),
            ListMode::Search(term) => Some(data::search_query(all, term, self.show_deleted)),
            ListMode::Signature(status) => Some(data::signature_query(all, status, self.show_deleted)),
            ListMode::UserFiles => data::user_files_query(all, &self.uf_groups, self.uf_system, self.show_deleted),
            ListMode::Filter(id) => Some(crate::file_filters::files_query(&self.path, all, &self.filter_scope(), id, self.show_deleted)?),
            ListMode::FileType(kind, key) => Some(crate::file_types::files_query(all, &self.filter_scope(), self.show_deleted, *kind, key)),
        })
    }

    /// Whether the list is cut into pages of `SEARCH_LIMIT` rows (every list but one folder's own contents).
    fn list_paged(&self) -> bool {
        self.mode.is_flat() || self.recursive
    }

    fn reload_list(&mut self) {
        let Some(vol) = self.vol else {
            self.list.clear();
            self.page_total = 0;
            return;
        };
        // A different query starts again at page 1; the same query (reloaded after a tag, a scan...) keeps its page.
        let key = format!("{vol}|{:?}|{}|{}|{}|{}|{}|{}|{}|{:?}", self.mode, self.folder, self.recursive, self.recursive_files_only, self.show_deleted, self.all_volumes, self.filter_scope(), self.uf_system, self.uf_groups);
        if key != self.page_key {
            self.page_key = key;
            self.page = 0;
        }
        let query = match self.list_query(vol) {
            Ok(q) => q,
            Err(e) => {
                self.view.bookmark_note = e;
                return;
            }
        };
        let paged = self.list_paged();
        let result = match &query {
            None => Ok(Vec::new()),
            Some(q) if paged => q.page(&self.path, self.page * SEARCH_LIMIT, SEARCH_LIMIT),
            Some(q) => q.page(&self.path, 0, usize::MAX >> 1),
        };
        match result {
            Ok(rows) if rows.is_empty() && self.page > 0 => {
                // The list got shorter (rows deleted or filtered away): go back to its last page.
                let total = query.as_ref().and_then(|q| q.count(&self.path).ok()).unwrap_or(0) as usize;
                self.page = total.saturating_sub(1) / SEARCH_LIMIT;
                return self.reload_list();
            }
            Ok(rows) => {
                let offset = if paged { self.page * SEARCH_LIMIT } else { 0 };
                self.page_total = match &query {
                    // A full page may have more behind it: count. A short page is the end of the list.
                    Some(q) if paged && rows.len() >= SEARCH_LIMIT => q.count(&self.path).unwrap_or((offset + rows.len()) as u64),
                    _ => (offset + rows.len()) as u64,
                };
                self.list = rows;
            }
            Err(e) => self.view.bookmark_note = e,
        }
        let listed: std::collections::HashSet<i64> = self.list.iter().map(|f| f.id).collect();
        self.multi.retain(|id| listed.contains(id));
        // The shown rows (sorted, filtered) are rebuilt from the new list at the next draw.
        self.files_table.invalidate();
    }

    /// Go to another page of the list.
    fn goto_page(&mut self, page: usize) {
        if page != self.page {
            self.page = page;
            self.selected = None;
            self.reload_list();
        }
    }

    /// Write every row of the current list (not just the shown page) to a CSV file, in the background.
    fn export_list(&mut self, ctx: &egui::Context) {
        let Some(vol) = self.vol else { return };
        let query = match self.list_query(vol) {
            Ok(Some(q)) => q,
            Ok(None) => return,
            Err(e) => {
                *self.export_note.lock().unwrap() = e;
                return;
            }
        };
        let name = match &self.mode {
            ListMode::Folder => "files".to_string(),
            ListMode::Search(_) => "search".to_string(),
            ListMode::Signature(s) => format!("signature-{s}"),
            ListMode::UserFiles => "user-files".to_string(),
            ListMode::Filter(id) => format!("filter-{id}"),
            ListMode::FileType(kind, key) => format!("type-{}-{}", kind.label(), if key.is_empty() { "none" } else { key.as_str() }).replace(['/', '\\', ' '], "_"),
        };
        let Some(dest) = rfd::FileDialog::new().set_title("Save every row of this list as CSV").add_filter("CSV", &["csv"]).set_file_name(format!("{name}.csv")).save_file() else { return };
        let (case, busy, note, ctx) = (self.path.clone(), self.export_busy.clone(), self.export_note.clone(), ctx.clone());
        busy.store(true, Ordering::SeqCst);
        *note.lock().unwrap() = "Exporting...".to_string();
        std::thread::spawn(move || {
            let msg = match write_list_csv(&case, &query, &dest, &note, &ctx) {
                Ok(n) => format!("Saved {} row(s) to {}", fmt::thousands(n), dest.display()),
                Err(e) => format!("Export failed: {e}"),
            };
            *note.lock().unwrap() = msg;
            busy.store(false, Ordering::SeqCst);
            ctx.request_repaint();
        });
    }

    fn select_volume(&mut self, id: i64) {
        if self.vol != Some(id) {
            self.vol = Some(id);
            self.folder.clear();
            self.mode = ListMode::Folder;
            self.selected = None;
            self.view.requested = None;
            self.reload_list();
        }
    }

    fn nav_folder(&mut self, folder: &str) {
        self.folder = folder.to_string();
        self.mode = ListMode::Folder;
        self.reload_list();
    }

    fn select(&mut self, row: Option<FileRow>) {
        self.view.seq += 1;
        self.view.requested = None;
        self.view.loaded = None;
        self.view.stream.clear();
        self.view.bookmark_note.clear();
        self.view.streams.clear();
        self.view.hashes.clear();
        if let Some(r) = &row {
            self.view.streams = data::streams(&self.path, r.id).unwrap_or_default();
            self.view.hashes = data::stream_hashes(&self.path, r.id).unwrap_or_default();
        }
        self.multi.clear();
        if let Some(r) = &row {
            self.multi.insert(r.id);
            self.anchor = Some(r.id);
        }
        self.selected = row;
    }

    /// Paths of the ticked rows that are shown, in the current volume, in display order.
    fn chosen_paths(&self) -> Vec<String> {
        let vol = self.vol;
        self.files_table.visible.iter().filter_map(|&i| self.list.get(i)).filter(|f| self.multi.contains(&f.id) && Some(f.volume_id) == vol).map(|f| f.path.clone()).collect()
    }

    /// "Show in Timeline" for a file chosen in a tab that lists files (Gallery, keyword hits, hash set hits): its modified time.
    fn timeline_for_file(&mut self, volume: i64, path: &str) {
        let rows = data::run(&self.path, "SELECT name, modified FROM files WHERE volume_id=?1 AND path=?2 COLLATE NOCASE LIMIT 1", &[rusqlite::types::Value::Integer(volume), rusqlite::types::Value::Text(path.trim_matches('/').to_string())]);
        match rows.ok().and_then(|r| r.into_iter().next()) {
            Some(r) => match data::opt_int(&r[1]) {
                Some(t) => self.tl_request = Some((t, "file".into(), "File system".into(), "Modified".into(), data::text(&r[0]))),
                None => self.tl_note = Some("That file has no modified time".into()),
            },
            None => self.tl_note = Some("The file was not found in the case".into()),
        }
    }

    /// Show a file in the file system view: its folder open, the file selected.
    fn goto(&mut self, ctx: &egui::Context, volume: i64, path: &str) {
        self.select_volume(volume);
        let path = path.trim_matches('/');
        let parent = path.rsplit_once('/').map_or("", |(p, _)| p).to_string();
        // Open every folder on the way down in the tree.
        let mut acc = String::new();
        for part in parent.split('/').filter(|p| !p.is_empty()) {
            if acc.is_empty() {
                set_open(ctx, volume, "");
            } else {
                acc.push('/');
            }
            acc.push_str(part);
            set_open(ctx, volume, &acc);
        }
        if parent.is_empty() {
            set_open(ctx, volume, "");
        }
        self.nav_folder(&parent);
        match data::find_by_path(&self.path, volume, path) {
            Ok(Some(row)) => self.select(Some(row)),
            Ok(None) => self.view.bookmark_note = format!("{path} is no longer in the case"),
            Err(e) => self.view.bookmark_note = e,
        }
    }

    /// Show a file named by a tool result (a path as read from a CSV cell, already in evidence form) in the File System
    /// tab. Tries the exact path in each read volume (the current one first), then a file of that name whose path ends
    /// the same way. Returns the text for the status line; `None` for the volume means it was not found.
    fn goto_named_file(&mut self, ctx: &egui::Context, path: &str) -> (bool, String) {
        let mut vols: Vec<i64> = self.volumes.iter().filter(|v| v.ingested.is_some()).map(|v| v.id).collect();
        if let Some(cur) = self.vol {
            if let Some(i) = vols.iter().position(|&v| v == cur) {
                vols.swap(0, i);
            }
        }
        for &v in &vols {
            if let Ok(Some(row)) = data::find_by_path(&self.path, v, path) {
                self.goto(ctx, v, &row.path);
                return (true, format!("showing {}", row.path));
            }
        }
        let name = path.rsplit('/').next().unwrap_or(path);
        let want = path.to_lowercase();
        let mut hits: Vec<data::FileRow> = data::search_names(&self.path, None, name, true, 500)
            .unwrap_or_default()
            .into_iter()
            .filter(|f| f.name.eq_ignore_ascii_case(name))
            .collect();
        // Prefer a file whose whole path ends like the one in the CSV (it may be missing a mount point or user folder).
        hits.sort_by_key(|f| !f.path.to_lowercase().ends_with(&want) as u8);
        match hits.first() {
            Some(f) => {
                let (vol, p, n) = (f.volume_id, f.path.clone(), hits.len());
                self.goto(ctx, vol, &p);
                (true, if n == 1 { format!("showing {p}") } else { format!("{n} files are named {name}; showing {p}") })
            }
            None => (false, format!("{path} is not in the case (the file may be deleted, outside the evidence read so far, or named differently)")),
        }
    }

    fn children_of(&mut self, vol: i64, folder: &str) -> Vec<String> {
        let key = (vol, folder.to_lowercase());
        if let Some(c) = self.children.get(&key) {
            return c.clone();
        }
        let mut names: Vec<String> = data::list_folder(&self.path, vol, folder, self.show_deleted, true, false, false, 0).map(|r| r.into_iter().map(|f| f.name).collect()).unwrap_or_default();
        if folder.is_empty() && data::has_orphans(&self.path, vol) {
            names.push("<orphan>".into());
        }
        self.children.insert(key, names.clone());
        names
    }

    // ---- Evidence ----

    fn evidence_tab(&mut self, ui: &mut egui::Ui, switch_to: &mut Option<Tab>, job: &mut Option<Job>, busy: bool) {
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
                ui.heading(if self.number.is_empty() { self.name.clone() } else { format!("{} - {}", self.number, self.name) });
                ui.label(RichText::new(format!("Examiner: {}", if self.examiner.is_empty() { "-" } else { &self.examiner })).weak());
                ui.label(RichText::new(saved_text(&self.path)).weak()).on_hover_text("There is no Save button: the case is one database file and every bookmark, scan result and setting is written to it as it happens");
                let c = &self.counts;
                ui.add_space(4.0);
                ui.label(format!(
                    "{} files, {} folders ({} deleted) | {} hashed | {} journal records | {} bookmarks",
                    fmt::thousands(c.files as u64),
                    fmt::thousands(c.folders as u64),
                    fmt::thousands(c.deleted as u64),
                    fmt::thousands(c.hashed as u64),
                    fmt::thousands(c.usn as u64),
                    c.bookmarks
                ));
                ui.add_space(8.0);
                ui.separator();
                ui.strong("Evidence");
                if self.evidence.is_empty() {
                    ui.label("No evidence yet. Evidence > Add image...");
                }
                let evidence = self.evidence.clone();
                let n_removed = evidence.iter().filter(|e| e.removed.is_some()).count();
                if n_removed > 0 {
                    ui.checkbox(&mut self.show_removed, format!("Show {n_removed} evidence item(s) removed from the case"));
                }
                let show_removed = self.show_removed;
                for ev in evidence.iter().filter(|e| e.removed.is_none() || show_removed) {
                    let title = if ev.removed.is_some() { RichText::new(format!("{}  -  {}  (REMOVED)", ev.label, ev.format)).strikethrough().weak() } else { RichText::new(format!("{}  -  {}", ev.label, ev.format)).strong() };
                    egui::CollapsingHeader::new(title).id_salt(("ev", ev.id)).default_open(true).show(ui, |ui| {
                        if let Some((at, reason, by)) = &ev.removed {
                            ui.label(RichText::new(format!("Removed from the case {at} by {}: {reason}. Everything from it is kept in the case file but left out of the views, searches and new reports.", if by.is_empty() { "(unnamed examiner)" } else { by })).color(WARN));
                            if ui.add_enabled(!busy, egui::Button::new("Restore to the case")).clicked() {
                                *job = Some(Job::RestoreEvidence(ev.id, self.examiner.clone()));
                            }
                            ui.add_space(4.0);
                        } else if let Some((id, reason)) = self.remove_form.as_mut().filter(|(id, _)| *id == ev.id) {
                            let _ = id;
                            ui.label("Why is this evidence being removed? (kept in the audit log)");
                            ui.add(egui::TextEdit::singleline(reason).desired_width(360.0).hint_text("reason"));
                            let reason_text = reason.trim().to_string();
                            ui.horizontal(|ui| {
                                if ui.add_enabled(!busy && !reason_text.is_empty(), egui::Button::new("Remove from the case")).on_hover_text("Nothing is deleted; it can be restored").clicked() {
                                    *job = Some(Job::RemoveEvidence(ev.id, reason_text.clone(), self.examiner.clone()));
                                    self.remove_form = None;
                                }
                                if ui.button("Cancel").clicked() {
                                    self.remove_form = None;
                                }
                            });
                        } else if ui.add_enabled(!busy, egui::Button::new("Remove from case...")).clicked() {
                            self.remove_form = Some((ev.id, String::new()));
                        }
                        egui::Grid::new(("evlayout", ev.id)).num_columns(2).spacing([24.0, 0.0]).show(ui, |ui| {
                        egui::Grid::new(("evgrid", ev.id)).num_columns(2).show(ui, |ui| {
                            ui.label("Image");
                            ui.label(&ev.path);
                            ui.end_row();
                            ui.label("Size");
                            ui.label(format!("{} ({} bytes)", fmt::human(ev.size), fmt::thousands(ev.size)));
                            ui.end_row();
                            ui.label("Acquisition MD5");
                            ui.label(ev.stored_md5.as_deref().unwrap_or("-"));
                            ui.end_row();
                            ui.label("Verification");
                            ui.horizontal(|ui| {
                                match ev.verified {
                                    Some(true) => ui.label(RichText::new(format!("verified, MD5 {}", ev.computed_md5.as_deref().unwrap_or(""))).color(GOOD)),
                                    Some(false) => ui.label(RichText::new("HASH MISMATCH").color(DELETED)),
                                    None => ui.label("not verified"),
                                };
                                if ev.removed.is_none() {
                                    let text = if ev.verified.is_some() { "Verify again" } else { "Verify image hash" };
                                    if ui.add_enabled(!busy, egui::Button::new(text)).on_hover_text("Hash the whole image and compare it with the acquisition hash stored in the container (can take a while; it can be cancelled)").clicked() {
                                        *job = Some(Job::Verify(ev.id));
                                    }
                                }
                            });
                            ui.end_row();
                            ui.label("Added");
                            ui.label(&ev.added);
                            ui.end_row();
                            ui.label("Time zone");
                            ui.horizontal(|ui| {
                                let mut text = self.tz_edit.get(&ev.id).cloned().unwrap_or_else(|| ev.tz.clone());
                                egui::ComboBox::from_id_salt(("tzpick", ev.id)).selected_text("common zones").show_ui(ui, |ui| {
                                    for z in COMMON_ZONES {
                                        if ui.selectable_label(text == z, z).clicked() {
                                            text = z.to_string();
                                        }
                                    }
                                });
                                ui.add(egui::TextEdit::singleline(&mut text).desired_width(170.0).hint_text("e.g. America/New_York"));
                                let changed = text.trim() != ev.tz;
                                if ui.add_enabled(changed && !busy, egui::Button::new("Set")).clicked() {
                                    match Zone::parse(&text) {
                                        Ok(zone) => {
                                            self.tz_note = None;
                                            *job = Some(Job::SetTimeZone(ev.id, zone.name().to_string()));
                                        }
                                        Err(e) => self.tz_note = Some((ev.id, e)),
                                    }
                                }
                                self.tz_edit.insert(ev.id, text);
                            });
                            ui.end_row();
                            if let Some((_, note)) = self.tz_note.clone().filter(|(id, _)| *id == ev.id) {
                                ui.label("");
                                ui.label(RichText::new(note).color(WARN));
                                ui.end_row();
                            }
                            ui.label("");
                            ui.label(RichText::new("NTFS and journal times are UTC and are shown in this zone. FAT times carry no zone: they are read as this zone's wall clock.").weak());
                            ui.end_row();
                        });
                        ui.vertical(|ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.strong("Image details");
                                ui.label(RichText::new(format!("(stored in the {} container)", ev.format)).weak());
                                if ev.removed.is_none() && ui.add_enabled(!busy, egui::Button::new("Re-read from image")).on_hover_text("Read every detail stored in the image file again (case and examiner information, acquisition dates and software, media information, stored hashes, read errors)").clicked() {
                                    *job = Some(Job::RefreshInfo(ev.id));
                                }
                            });
                            if ev.info.is_empty() {
                                ui.label(RichText::new("No details stored for this image. Press \"Re-read from image\".").weak());
                            } else {
                                let value_w = (ui.available_width() - 190.0).clamp(160.0, 560.0);
                                egui::Grid::new(("evinfo", ev.id)).num_columns(2).striped(true).max_col_width(value_w).spacing([12.0, 3.0]).show(ui, |ui| {
                                    for (k, v) in &ev.info {
                                        ui.label(RichText::new(k).weak());
                                        ui.add(egui::Label::new(v).selectable(true));
                                        ui.end_row();
                                    }
                                });
                            }
                        });
                        ui.end_row();
                        });
                        if ev.removed.is_none() {
                            let loaded: Vec<(usize, String)> = self.volumes.iter().filter(|v| v.evidence_id == ev.id && v.files.is_some()).map(|v| (v.idx, v.title())).collect();
                            ui.horizontal(|ui| {
                                if ui.add_enabled(!busy, egui::Button::new("Find shadow copies")).on_hover_text("Look inside the NTFS volumes for Windows Volume Shadow Copies (older versions of the volume). Each one is listed below as a volume of its own; nothing is loaded until you ask").clicked() {
                                    *job = Some(Job::FindShadow(ev.id));
                                }
                                if loaded.len() >= 2 && ui.add_enabled(!busy, egui::Button::new("Compare two volumes...")).on_hover_text("What was created, deleted, modified or moved between two loaded volumes, for example a shadow copy and the live volume").clicked() {
                                    self.vss_compare = if self.vss_compare.is_some_and(|(e, ..)| e == ev.id) { None } else { Some((ev.id, loaded[0].0, loaded[loaded.len() - 1].0)) };
                                }
                            });
                            if let Some((eid, mut pa, mut pb)) = self.vss_compare.filter(|(e, ..)| *e == ev.id) {
                                let name = |p: usize| loaded.iter().find(|(i, _)| *i == p).map(|(_, t)| t.clone()).unwrap_or_default();
                                egui::Grid::new(("vsscmp", ev.id)).num_columns(2).show(ui, |ui| {
                                    ui.label("Earlier");
                                    egui::ComboBox::from_id_salt(("vssa", ev.id)).width(420.0).selected_text(name(pa)).show_ui(ui, |ui| {
                                        for (i, t) in &loaded {
                                            ui.selectable_value(&mut pa, *i, t);
                                        }
                                    });
                                    ui.end_row();
                                    ui.label("Later");
                                    egui::ComboBox::from_id_salt(("vssb", ev.id)).width(420.0).selected_text(name(pb)).show_ui(ui, |ui| {
                                        for (i, t) in &loaded {
                                            ui.selectable_value(&mut pb, *i, t);
                                        }
                                    });
                                    ui.end_row();
                                });
                                ui.horizontal(|ui| {
                                    if ui.add_enabled(!busy && pa != pb, egui::Button::new("Compare")).on_hover_text("Writes the differences to the Tool Results tab (hash both volumes first to tell changed contents from changed times)").clicked() {
                                        *job = Some(Job::ShadowCompare(eid, pa, pb));
                                    }
                                    if ui.button("Close").clicked() {
                                        self.vss_compare = None;
                                    }
                                });
                                if self.vss_compare.is_some() {
                                    self.vss_compare = Some((eid, pa, pb));
                                }
                            }
                        }
                        ui.add_space(4.0);
                        // The whole disk in sector order: partitions with their type, and the unallocated stretches between.
                        let mine: Vec<data::VolumeItem> = self.volumes.iter().filter(|v| v.evidence_id == ev.id).cloned().collect();
                        let physical: Vec<(usize, u64, u64)> = mine.iter().enumerate().filter(|(_, v)| v.idx < 1000 && !v.label.starts_with("Shadow copy") && v.kind != "LVM volume").map(|(i, v)| (i, v.start_lba, v.sectors)).collect();
                        let mut order: Vec<(Option<(u64, u64)>, Option<(usize, bool)>)> = crate::disk_map::layout(&physical, ev.size / 512)
                            .into_iter()
                            .map(|r| match r {
                                crate::disk_map::MapRow::Gap(s, n) => (Some((s, n)), None),
                                crate::disk_map::MapRow::Part(i, nested) => (None, Some((i, nested))),
                            })
                            .collect();
                        // Logical (LVM) volumes and shadow copies come after the disk's own layout.
                        order.extend(mine.iter().enumerate().filter(|(i, _)| !physical.iter().any(|p| p.0 == *i)).map(|(i, _)| (None, Some((i, false)))));
                        ui.label(RichText::new(format!("Disk layout: {} sectors of 512 bytes ({})", fmt::thousands(ev.size / 512), fmt::human(ev.size))).weak());
                        for (gap, part) in order {
                            if let Some((start, n)) = gap {
                                ui.label(RichText::new(format!("Unallocated: {}-{}   ({} sectors, {})", fmt::thousands(start), fmt::thousands(start + n - 1), fmt::thousands(n), fmt::human(n * 512))).weak().italics());
                                continue;
                            }
                            let Some((vi, nested)) = part else { continue };
                            let v = &mine[vi];
                            ui.horizontal(|ui| {
                                if nested {
                                    ui.add_space(18.0);
                                }
                                let selected = self.vol == Some(v.id);
                                if ui.selectable_label(selected, v.title()).clicked() {
                                    self.select_volume(v.id);
                                }
                                let kind = crate::disk_map::type_name(&v.kind);
                                let end = (v.start_lba + v.sectors).saturating_sub(1);
                                ui.label(RichText::new(format!("{}{}-{}, {}", if kind.is_empty() { String::new() } else { format!("{kind}: ") }, fmt::thousands(v.start_lba), fmt::thousands(end), fmt::human(v.sectors * 512))).weak());
                                match v.files {
                                    Some(n) => {
                                        if ui.link(format!("{} files - browse", fmt::thousands(n))).clicked() {
                                            self.select_volume(v.id);
                                            *switch_to = Some(Tab::Files);
                                        }
                                    }
                                    None => {
                                        ui.label(RichText::new("not loaded").weak());
                                        if v.label.starts_with("Shadow copy") && ev.removed.is_none() && ui.add_enabled(!busy, egui::Button::new("Load file listing")).on_hover_text("Read this shadow copy's file listing (as large as a whole volume)").clicked() {
                                            *job = Some(Job::Reload(ev.id, v.idx));
                                        }
                                    }
                                }
                            });
                        }
                    });
                }
                ui.add_space(8.0);
                ui.separator();
                ui.strong("Audit log (latest first)");
                egui::Grid::new("log").num_columns(3).striped(true).show(ui, |ui| {
                    for (at, action, detail) in &self.log {
                        ui.label(RichText::new(at).weak());
                        ui.label(action);
                        ui.label(RichText::new(detail).weak());
                        ui.end_row();
                    }
                });
            });
        });
    }

    // ---- File system ----

    fn files_tab(&mut self, ui: &mut egui::Ui, reader: &Reader, busy: bool) {
        if self.pane_detached {
            self.pane_max = false;
        }
        if self.pane_max {
            // The viewer and side pane take the whole tab; Restore (in the viewer's tab row) goes back.
            egui::CentralPanel::default().frame(egui::Frame::NONE).show(ui, |ui| self.bottom_inner(ui, reader, busy));
            return;
        }
        let tree = egui::Panel::left("tree").resizable(true).default_size(self.view.layout.tree).size_range(160.0..=600.0).show(ui, |ui| {
            ui.horizontal(|ui| {
                let mut chosen = None;
                egui::ComboBox::from_id_salt("volume").width(ui.available_width()).selected_text(self.current_volume().map(|v| self.volume_label(v)).unwrap_or_else(|| "(no volume)".into())).show_ui(ui, |ui| {
                    for v in self.volumes.iter().filter(|v| v.ingested.is_some()) {
                        if ui.selectable_label(self.vol == Some(v.id), self.volume_label(v)).clicked() {
                            chosen = Some(v.id);
                        }
                    }
                });
                if let Some(id) = chosen {
                    self.select_volume(id);
                }
            });
            ui.separator();
            egui::ScrollArea::both().auto_shrink([false; 2]).show(ui, |ui| {
                if let Some(vol) = self.vol {
                    let mut nav = None;
                    self.tree_node(ui, vol, "", "[root]", &mut nav);
                    if let Some(path) = nav {
                        self.nav_folder(&path);
                    }
                }
            });
        });

        // Leave the file list at least ~240 px: the viewer may take most of the rest, never all of it.
        let room = ui.available_height();
        let most = (room - 240.0).clamp(80.0, 700.0);
        let bottom = if self.pane_detached {
            let bar = egui::Panel::bottom("detail_away").show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("The viewer and side pane are in their own window.").weak());
                    if ui.button("Bring back").clicked() {
                        self.pane_detached = false;
                    }
                });
            });
            self.separate_window(ui.ctx(), reader, busy);
            bar
        } else {
            egui::Panel::bottom("detail").resizable(true).default_size(self.view.layout.detail.min(most)).size_range(80.0_f32.min(most)..=most).show(ui, |ui| self.bottom_inner(ui, reader, busy))
        };
        // The footer under the list: how many rows pass the filters, how many are highlighted or checked, and the path.
        let foot = footer_stats(&self.list, &self.files_table.visible, &self.multi, &self.marked_files);
        let foot_path = self.selected.as_ref().map(|f| format!("/{}", f.path)).unwrap_or_default();
        egui::Panel::bottom("files_footer").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{} of {} visible ({})", fmt::thousands(foot.shown as u64), fmt::thousands(foot.total as u64), fmt::human(foot.shown_bytes))).strong());
                ui.label(RichText::new(format!("| {} highlighted | {} checked ({})", fmt::thousands(foot.highlighted as u64), fmt::thousands(foot.checked as u64), fmt::human(foot.checked_bytes))).weak());
                if !foot_path.is_empty() {
                    ui.separator();
                    ui.add(egui::Label::new(RichText::new(&foot_path).weak()).truncate());
                }
            });
        });
        // Remember the panel sizes once a drag is over.
        self.view.layout.tree = tree.response.rect.width();
        if !self.pane_detached {
            self.view.layout.detail = bottom.response.rect.height();
        }
        if self.view.layout != self.view.saved_layout && !ui.input(|i| i.pointer.any_down()) {
            crate::prefs::save_layout(&self.view.layout);
            self.view.saved_layout = self.view.layout.clone();
        }

        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let mut run_search = false;
                let resp = ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("search file names").desired_width(260.0));
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    run_search = true;
                }
                if ui.button("Search").clicked() {
                    run_search = true;
                }
                if ui.add_enabled(!busy && self.current_volume().is_some(), egui::Button::new("File signature analysis")).on_hover_text("Reads every file of this volume (a hash and signature scan), then flags each file whose content does not fit its extension: RED for a program or one known kind of file under another kind's extension, YELLOW for the rest. Flags you set yourself are kept. Use the Signature analysis list to see the files.").clicked() {
                    self.sig_request = true;
                }
                let mut sig_view: Option<String> = None;
                egui::ComboBox::from_id_salt("sigmenu").selected_text("Signature analysis").show_ui(ui, |ui| {
                    for (label, status, tip) in SIG_VIEWS {
                        if ui.selectable_label(false, *label).on_hover_text(*tip).clicked() {
                            sig_view = Some(status.to_string());
                        }
                    }
                });
                if let Some(st) = sig_view {
                    self.mode = ListMode::Signature(st);
                    self.reload_list();
                }
                let mut uf_changed = false;
                let on = matches!(self.mode, ListMode::UserFiles);
                if ui.selectable_label(on, "User files").on_hover_text("Only the files people usually make or save themselves (pictures, video, audio, documents, email...), with the full path, leaving out Windows, program and AppData folders. Preview, bookmark or open them in the Timeline from here.").clicked() {
                    if on {
                        self.mode = ListMode::Folder;
                        self.reload_list();
                    } else {
                        uf_changed = true;
                    }
                }
                ui.menu_button("Types", |ui| {
                    for (i, (name, exts)) in crate::data::USER_GROUPS.iter().enumerate() {
                        uf_changed |= ui.checkbox(&mut self.uf_groups[i], *name).on_hover_text(exts.join(", ")).changed();
                    }
                    ui.separator();
                    uf_changed |= ui.checkbox(&mut self.uf_system, "Include Windows, program and AppData folders").changed();
                });
                if uf_changed {
                    self.mode = ListMode::UserFiles;
                    self.reload_list();
                }
                let mut pick: Option<String> = None;
                ui.menu_button("Filter", |ui| {
                    egui::ScrollArea::vertical().max_height(460.0).show(ui, |ui| {
                        pick = self.filter_picker(ui);
                    });
                    if pick.is_some() {
                        ui.close();
                    }
                });
                if let Some(id) = pick {
                    self.mode = ListMode::Filter(id);
                    self.reload_list();
                }
                let mut type_pick: Option<(crate::file_types::Kind, String)> = None;
                ui.menu_button("File Types", |ui| {
                    egui::ScrollArea::vertical().max_height(460.0).show(ui, |ui| {
                        type_pick = self.types_picker(ui);
                    });
                    if type_pick.is_some() {
                        ui.close();
                    }
                });
                if let Some((kind, key)) = type_pick {
                    self.mode = ListMode::FileType(kind, key);
                    self.reload_list();
                }
                egui::ComboBox::from_id_salt("quickfilter").selected_text("Quick filter").show_ui(ui, |ui| {
                    for (label, pat) in QUICK_FILTERS {
                        if ui.selectable_label(false, *label).on_hover_text("Filters the Name column; the same text works typed into the column's filter box").clicked() {
                            self.files_table.view.set_filter(0, pat.to_string());
                        }
                    }
                });
                if self.mode.is_flat() && ui.button("Clear").clicked() {
                    self.search.clear();
                    self.mode = ListMode::Folder;
                    self.reload_list();
                }
                if run_search && !self.search.trim().is_empty() {
                    self.mode = ListMode::Search(self.search.trim().to_string());
                    self.reload_list();
                }
            });
            let heading = match &self.mode {
                ListMode::Folder if self.recursive => format!("/{} and all subfolders", self.folder),
                ListMode::Folder => format!("/{}", self.folder),
                ListMode::UserFiles => format!("User files: {} found", fmt::thousands(self.page_total)),
                ListMode::Search(t) => format!("Search \"{t}\": {} found", fmt::thousands(self.page_total)),
                ListMode::Filter(id) => format!("Filter: {}{}: {} found", crate::file_filters::label(id), if self.filter_scope().is_empty() { String::new() } else { format!(" in /{}", self.folder) }, fmt::thousands(self.page_total)),
                ListMode::FileType(kind, key) => format!("File type, {}: {}{}: {} found", kind.label(), crate::file_types::shown(*kind, key), if self.filter_scope().is_empty() { String::new() } else { format!(" in /{}", self.folder) }, fmt::thousands(self.page_total)),
                ListMode::Signature(st) => format!(
                    "Signature analysis, {}: {} found{}",
                    SIG_VIEWS.iter().find(|v| v.1 == st).map_or(st.as_str(), |v| v.0),
                    fmt::thousands(self.page_total),
                    if self.list.is_empty() { " (the analysis runs with Process > Scan: run it on this volume first)" } else { "" }
                ),
            };
            let zone_note = if self.all_volumes && self.mode.is_flat() { "each volume's own time zone".to_string() } else { self.zone_of(self.vol).name().to_string() };
            ui.horizontal_wrapped(|ui| {
                let items = if self.list_paged() && self.page_total > self.list.len() as u64 {
                    let first = self.page * SEARCH_LIMIT + 1;
                    format!("rows {}-{} of {}", fmt::thousands(first as u64), fmt::thousands((first + self.list.len() - 1) as u64), fmt::thousands(self.page_total))
                } else {
                    format!("{} items", fmt::thousands(self.list.len() as u64))
                };
                ui.label(RichText::new(format!("{heading}    ({items})    times in {zone_note}")).weak());
                if self.list_paged() && self.page_total > SEARCH_LIMIT as u64 {
                    let pages = (self.page_total as usize).div_ceil(SEARCH_LIMIT);
                    let last = pages - 1;
                    let mut to = None;
                    if ui.add_enabled(self.page > 0, egui::Button::new("|<").small()).on_hover_text("First page").clicked() {
                        to = Some(0);
                    }
                    if ui.add_enabled(self.page > 0, egui::Button::new("<").small()).on_hover_text("Previous page").clicked() {
                        to = Some(self.page - 1);
                    }
                    ui.label(format!("page {} of {}", self.page + 1, pages));
                    if ui.add_enabled(self.page < last, egui::Button::new(">").small()).on_hover_text("Next page").clicked() {
                        to = Some(self.page + 1);
                    }
                    if ui.add_enabled(self.page < last, egui::Button::new(">|").small()).on_hover_text("Last page").clicked() {
                        to = Some(last);
                    }
                    if let Some(p) = to {
                        self.goto_page(p);
                    }
                }
                let busy = self.export_busy.load(Ordering::SeqCst);
                if ui.add_enabled(!busy && self.page_total > 0, egui::Button::new("Export list...").small()).on_hover_text("Save every row of this list (all pages, not just the rows shown) as a CSV file. Times are in UTC. Column filters are not applied.").clicked() {
                    self.export_list(ui.ctx());
                }
                let note = self.export_note.lock().map(|n| n.clone()).unwrap_or_default();
                if !note.is_empty() {
                    ui.label(RichText::new(note).weak());
                }
                ui.separator();
                ui.checkbox(&mut self.all_volumes, "all volumes");
                if ui.checkbox(&mut self.recursive, "include subfolders").on_hover_text("List every file below the selected folder, all levels deep, with the Path column (20,000 rows per page; use the page buttons for the rest)").changed() {
                    self.reload_list();
                }
                if self.recursive && ui.checkbox(&mut self.recursive_files_only, "files only").on_hover_text("With subfolders included: list only files, not the folder entries").changed() {
                    self.reload_list();
                }
                if ui.checkbox(&mut self.show_deleted, "show deleted").changed() {
                    self.children.clear();
                    self.reload_list();
                }
            });
            ui.separator();
            self.file_table(ui);
        });
    }

    fn tree_node(&mut self, ui: &mut egui::Ui, vol: i64, folder: &str, label: &str, nav: &mut Option<String>) {
        let id = tree_id(vol, folder);
        let state = egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, folder.is_empty());
        let selected = matches!(self.mode, ListMode::Folder) && self.folder.eq_ignore_ascii_case(folder);
        let header = state.show_header(ui, |ui| {
            if ui.selectable_label(selected, label).clicked() {
                *nav = Some(folder.to_string());
            }
        });
        header.body(|ui| {
            for child in self.children_of(vol, folder) {
                let path = if folder.is_empty() { child.clone() } else { format!("{folder}/{child}") };
                self.tree_node(ui, vol, &path, &child, nav);
            }
        });
    }

    /// Count of ticked rows with Select all / Clear and what can be done with several files at once.
    fn selection_bar(&mut self, ui: &mut egui::Ui) {
        let select_all = ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::A)) && ui.ctx().memory(|m| m.focused().is_none());
        let n = self.multi.len();
        let mut do_bookmark = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new(if n > 1 { format!("{n} selected") } else { "Click to select; Ctrl-click adds, Shift-click extends".to_string() }).weak());
            if ui.small_button("Select all shown").on_hover_text("Ctrl+A").clicked() || select_all {
                let ids: Vec<i64> = self.files_table.visible.iter().filter_map(|&i| self.list.get(i)).map(|f| f.id).collect();
                if self.selected.is_none() {
                    if let Some(&first) = self.files_table.visible.first() {
                        let row = self.list[first].clone();
                        self.select(Some(row));
                    }
                }
                self.multi.extend(ids);
            }
            if n > 1 {
                if ui.small_button("Clear").clicked() {
                    self.multi.clear();
                    if let Some(s) = &self.selected {
                        self.multi.insert(s.id);
                    }
                }
                ui.separator();
                do_bookmark = ui.small_button("Bookmark").on_hover_text("One bookmark per selected file, in the folder \"My Bookmarks\"").clicked();
                if ui.small_button("Add to hash set...").clicked() {
                    if let Some(v) = self.vol {
                        let paths = self.chosen_paths();
                        self.hs.open_make(HsSource::Paths { volume_id: v, paths }, format!("the {n} selected items"), true);
                    }
                }
                if ui.small_button("Export...").clicked() {
                    self.export_request = true;
                }
                if ui.small_button("Test entropy").clicked() {
                    self.entropy_request = Some(self.chosen_paths());
                }
            }
        });
        if do_bookmark {
            let ids: Vec<i64> = self.files_table.visible.iter().filter_map(|&i| self.list.get(i)).filter(|f| self.multi.contains(&f.id)).map(|f| f.id).collect();
            match hfs_case::Case::open(&self.path).and_then(|mut c| c.bookmark_files(&ids, "My Bookmarks", "selected in the file system")) {
                Ok(added) => {
                    self.bookmarks = data::bookmarks(&self.path).unwrap_or_default();
        self.marked_files = data::bookmarked_files(&self.path).unwrap_or_default();
                    self.counts.bookmarks += added as i64;
                    self.view.bookmark_note = format!("{added} file(s) bookmarked");
                }
                Err(e) => self.view.bookmark_note = format!("could not bookmark: {e}"),
            }
        }
        ui.separator();
    }

    fn file_table(&mut self, ui: &mut egui::Ui) {
        let searching = self.mode.is_flat() || self.recursive;
        let mut clicked: Option<usize> = None;
        let mut opened: Option<usize> = None;
        let mut send_to: Option<(String, Vec<String>, bool)> = None;
        let mut tl_go: Option<(i64, String, String, String, String)> = None;
        let mut export_now: Option<Vec<String>> = None;
        let mut filter_req: Option<(usize, String)> = None;
        let mut toggled: Option<(i64, bool)> = None;
        let mut flag_req: Option<(Vec<i64>, String)> = None;
        let mut bookmark_req: Option<(Vec<i64>, bool)> = None;
        let mut pick_tools_dir = false;
        self.selection_bar(ui);
        {
            // The rows to show: the loaded list, filtered and sorted by the column headers (folders stay on top).
            let (list, zones) = (&self.list, &self.zones);
            let virt = recycled_in_place(&self.mode, &self.folder);
            let text = |r: usize, c: usize| -> String {
                let f = &list[r];
                match c {
                    0 => display_name(f, virt),
                    1 if f.is_dir => String::new(),
                    1 => fmt::thousands(f.size),
                    2 => when(zones, f.volume_id, f.modified),
                    3 => when(zones, f.volume_id, f.created),
                    4 => when(zones, f.volume_id, f.accessed),
                    5 => f.status.clone().unwrap_or_default(),
                    6 => f.sig_type.clone().unwrap_or_default(),
                    7 => f.md5.clone().unwrap_or_default(),
                    8 => f.zone.clone().unwrap_or_default(),
                    _ => f.path.clone(),
                }
            };
            let key = |r: usize, c: usize| -> Key {
                let f = &list[r];
                match c {
                    0 => Key::text(&display_name(f, virt)),
                    1 => Key::num((!f.is_dir).then_some(f.size as f64)),
                    2 => Key::num(f.modified.map(|t| t as f64)),
                    3 => Key::num(f.created.map(|t| t as f64)),
                    4 => Key::num(f.accessed.map(|t| t as f64)),
                    5 => Key::text(f.status.as_deref().unwrap_or("")),
                    6 => Key::text(f.sig_type.as_deref().unwrap_or("")),
                    7 => Key::text(f.md5.as_deref().unwrap_or("")),
                    8 => Key::text(f.zone.as_deref().unwrap_or("")),
                    _ => Key::text(&f.path),
                }
            };
            let folders_first = |r: usize| u8::from(!list[r].is_dir);
            self.files_table.update(list.len(), &text, &key, Some(&folders_first));
            self.files_table.status(ui, list.len(), "files", &["Name", "Size", "Modified", "Created", "Accessed", "Signature", "Type", "MD5", "Zone.Identifier", "Path"], &text);
        }
        let virt = recycled_in_place(&self.mode, &self.folder);
        let TableState { view, visible, .. } = &mut self.files_table;
        let list = &self.list;
        let zones = &self.zones;
        let multi = &self.multi;
        let marked = &self.marked_files;
        let specs = [
            Column::initial(320.0).at_least(80.0).clip(true),
            Column::initial(100.0).at_least(40.0),
            Column::initial(140.0).at_least(40.0),
            Column::initial(140.0).at_least(40.0),
            Column::initial(140.0).at_least(40.0),
            Column::initial(80.0).at_least(40.0),
            Column::initial(90.0).at_least(40.0).clip(true),
            Column::initial(250.0).at_least(40.0).clip(true),
            Column::initial(260.0).at_least(40.0).clip(true),
            Column::remainder().at_least(120.0).clip(true),
        ];
        // The Path column belongs to search results only.
        view.inactive = if searching { None } else { Some(9) };
        let shown_cols = view.shown();
        view.fixed_titles(&["Name", "Size", "Modified", "Created", "Accessed", "Signature", "Type", "MD5", "Zone.Identifier (downloaded from)", "Path (search / subfolders)"]);
        let table = TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::exact(58.0));
        view.add_columns(table, &specs)
            .header(if view.inline_on { 46.0 } else { 22.0 }, |mut header| {
                header.col(|ui| {
                    ui.label(RichText::new("Mark").weak()).on_hover_text("Tick to bookmark a file; untick to remove its bookmark");
                });
                view.header_cells(&mut header, &["Name", "Size", "Modified", "Created", "Accessed", "Signature", "Type", "MD5", "Zone.Identifier", "Path"]);
            })
            .body(|body| {
                body.rows(20.0, visible.len(), |mut row| {
                    let shown = visible[row.index()];
                    let f = &list[shown];
                    row.set_selected(multi.contains(&f.id));
                    let infected = f.av.as_deref() == Some("Infected");
                    let tint = |t: RichText| if infected { t.color(MALWARE).strong() } else if f.deleted { t.color(DELETED) } else { t };
                    row.col(|ui| {
                        let mut on = marked.contains_key(&f.id);
                        if ui.checkbox(&mut on, "").changed() {
                            toggled = Some((f.id, on));
                        }
                        if let Some(flag) = marked.get(&f.id).filter(|x| !x.is_empty()) {
                            crate::flagui::dot(ui, flag);
                        }
                    });
                    let mut cells = crate::columns::Cells::new();
                    cells.col(|ui| {
                        if virt && f.recycled.is_some() {
                            ui.label(RichText::new("[Recycle Bin]").color(RECYCLED).strong()).on_hover_text("This item is in the Recycle Bin; it was deleted from this folder. The name is the one it had here.");
                        }
                        let l = ui.label(tint(RichText::new(format!("{}{}{}", if infected { "[MALWARE] " } else { "" }, if f.is_dir { "[dir] " } else { "" }, original_name(f, virt)))));
                        if infected {
                            l.on_hover_text(format!("ClamAV flagged this file: {}. Exporting or opening it may trigger your antivirus or harm this computer.", f.av_sig.as_deref().unwrap_or("unknown signature")));
                        }
                    });
                    cells.col(|ui| {
                        if !f.is_dir {
                            ui.label(fmt::thousands(f.size));
                        }
                    });
                    cells.col(|ui| {
                        ui.label(when(zones, f.volume_id, f.modified));
                    });
                    cells.col(|ui| {
                        ui.label(when(zones, f.volume_id, f.created));
                    });
                    cells.col(|ui| {
                        ui.label(when(zones, f.volume_id, f.accessed));
                    });
                    cells.col(|ui| {
                        if let Some(s) = &f.status {
                            let color = match s.as_str() {
                                "MISMATCH" | "ERROR" => WARN,
                                "Match" => GOOD,
                                _ => ui.visuals().text_color(),
                            };
                            ui.label(RichText::new(s).color(color));
                        }
                    });
                    cells.col(|ui| {
                        ui.label(f.sig_type.as_deref().unwrap_or(""));
                    });
                    cells.col(|ui| {
                        ui.label(RichText::new(f.md5.as_deref().unwrap_or("")).monospace());
                    });
                    cells.col(|ui| {
                        if let Some(z) = &f.zone {
                            ui.label(z.as_str()).on_hover_text("From this file's Zone.Identifier stream (Mark of the Web): the security zone and, when the browser recorded it, where the file was downloaded from");
                        }
                    });
                    if searching {
                        cells.col(|ui| {
                            ui.label(&f.path);
                        });
                    }
                    cells.flush(&mut row, &shown_cols);
                    let resp = row.response();
                    if resp.clicked() {
                        clicked = Some(shown);
                    }
                    if resp.double_clicked() {
                        opened = Some(shown);
                    }
                    resp.context_menu(|ui| {
                        let cells = [
                            display_name(f, virt),
                            if f.is_dir { String::new() } else { fmt::thousands(f.size) },
                            when(zones, f.volume_id, f.modified),
                            when(zones, f.volume_id, f.created),
                            when(zones, f.volume_id, f.accessed),
                            f.status.clone().unwrap_or_default(),
                            f.sig_type.clone().unwrap_or_default(),
                            f.md5.clone().unwrap_or_default(),
                            f.zone.clone().unwrap_or_default(),
                            f.path.clone(),
                        ];
                        if let Some(c) = crate::columns::filter_menu(ui, &["Name", "Size", "Modified", "Created", "Accessed", "Signature", "Type", "MD5", "Zone.Identifier", "Path"], &|c| cells[c].clone()) {
                            filter_req = Some(c);
                        }
                        ui.separator();
                        // The ticked rows when this row is one of them, otherwise just this row.
                        let chosen: Vec<&FileRow> = if multi.contains(&f.id) { list.iter().filter(|x| multi.contains(&x.id) && x.volume_id == f.volume_id).collect() } else { vec![f] };
                        {
                            let n = chosen.len();
                            let any_unmarked = chosen.iter().any(|x| !marked.contains_key(&x.id));
                            let any_marked = chosen.iter().any(|x| marked.contains_key(&x.id));
                            let what = if n == 1 { "file".to_string() } else { format!("{n} files") };
                            if ui.add_enabled(any_unmarked, egui::Button::new(format!("Bookmark {what}"))).clicked() {
                                bookmark_req = Some((chosen.iter().map(|x| x.id).collect(), true));
                                ui.close();
                            }
                            if ui.add_enabled(any_marked, egui::Button::new(format!("Remove bookmark of {what}"))).clicked() {
                                bookmark_req = Some((chosen.iter().map(|x| x.id).collect(), false));
                                ui.close();
                            }
                        }
                        {
                            let n = chosen.len();
                            let what = if n == 1 { if chosen[0].is_dir { "folder".to_string() } else { "file".to_string() } } else { format!("{n} items") };
                            if ui.button(format!("Export {what} to the case Exports folder")).on_hover_text("Copy to the Exports folder of this case (next to the case file, in <case>.hfsout), in a new folder named by date and time, with a hash manifest; nothing to choose").clicked() {
                                export_now = Some(chosen.iter().map(|x| x.path.clone()).collect());
                                ui.close();
                            }
                        }
                        if let Some(flag) = crate::flagui::menu(ui) {
                            flag_req = Some((chosen.iter().map(|x| x.id).collect(), flag));
                        }
                        ui.menu_button("Show in Timeline (1 hour either side)", |ui| {
                            for (label, t) in [("Modified", f.modified), ("Created", f.created), ("Accessed", f.accessed), ("MFT changed", f.mft_modified)] {
                                match t {
                                    Some(t) => {
                                        if ui.button(label).clicked() {
                                            tl_go = Some((t, "file".to_string(), "File system".to_string(), label.to_string(), f.name.clone()));
                                            ui.close();
                                        }
                                    }
                                    None => {
                                        ui.add_enabled(false, egui::Button::new(format!("{label} (no time)")));
                                    }
                                }
                            }
                        });
                        let kinds: Vec<(String, bool)> = chosen.iter().map(|x| (x.path.to_lowercase(), x.is_dir)).collect();
                        match crate::toolmenu::menus(ui, &kinds) {
                            Some(crate::toolmenu::Pick::Run { tool, window }) => send_to = Some((tool, chosen.iter().map(|x| x.path.clone()).collect(), window)),
                            Some(crate::toolmenu::Pick::ChooseDir) => pick_tools_dir = true,
                            None => {}
                        }
                    });
                });
            });
        if let Some((c, t)) = filter_req {
            self.files_table.view.set_filter(c, t);
        }
        if let Some((id, on)) = toggled {
            self.toggle_file_mark(id, on);
        }
        if let Some((ids, on)) = bookmark_req {
            let r = hfs_case::Case::open(&self.path).and_then(|mut c| if on { c.bookmark_files(&ids, "My Bookmarks", "bookmarked in the file system") } else { c.unbookmark_files(&ids) });
            match r {
                Ok(n) => {
                    self.bookmarks_changed();
                    self.view.bookmark_note = if on { format!("{n} file(s) bookmarked") } else { format!("{n} bookmark(s) removed") };
                }
                Err(e) => self.view.bookmark_note = format!("could not change the bookmark: {e}"),
            }
        }
        if let Some((ids, flag)) = flag_req {
            match hfs_case::Case::open(&self.path).and_then(|mut c| c.flag_files(&ids, &flag)) {
                Ok(n) => {
                    self.bookmarks_changed();
                    self.view.bookmark_note = format!("{n} file(s) flagged \"{}\"", if flag.is_empty() { "none" } else { &flag });
                }
                Err(e) => self.view.bookmark_note = format!("could not set the flag: {e}"),
            }
        }
        if pick_tools_dir {
            if let Some(d) = rfd::FileDialog::new().set_title("Folder holding the Eric Zimmerman tools").pick_folder() {
                if let Err(e) = hfs_case::eztools::set_tools_dir(&d) {
                    self.view.bookmark_note = format!("could not set the tools folder: {e}");
                }
            }
        }
        if send_to.is_some() {
            self.ez_request = send_to;
        }
        if tl_go.is_some() {
            self.tl_request = tl_go;
        }
        if export_now.is_some() {
            self.export_quick = export_now;
        }
        if let Some(i) = clicked {
            let mods = ui.input(|i| i.modifiers);
            let row = self.list[i].clone();
            let (keep, anchor) = (std::mem::take(&mut self.multi), self.anchor);
            self.select(Some(row.clone()));
            if mods.shift {
                // Everything between the anchor and this row, in the order shown.
                let vis = &self.files_table.visible;
                let a = anchor.and_then(|id| vis.iter().position(|&x| self.list[x].id == id));
                let b = vis.iter().position(|&x| x == i);
                if let (Some(a), Some(b)) = (a, b) {
                    if mods.command {
                        self.multi = keep;
                    }
                    self.multi.extend(vis[a.min(b)..=a.max(b)].iter().map(|&x| self.list[x].id));
                    self.anchor = anchor;
                }
            } else if mods.command {
                self.multi = keep;
                if !self.multi.remove(&row.id) {
                    self.multi.insert(row.id);
                }
            }
        }
        if let Some(i) = opened {
            let row = self.list[i].clone();
            if row.is_dir {
                self.search.clear();
                self.nav_folder(&row.path);
                set_open(ui.ctx(), row.volume_id, &row.path);
                self.select(None);
            } else if searching {
                let (vol, path) = (row.volume_id, row.path.clone());
                self.goto(ui.ctx(), vol, &path);
            }
        }
    }

    /// The bottom area of the File System tab: the viewer (left, about three quarters) and the side pane (right).
    fn separate_window(&mut self, ctx: &egui::Context, reader: &Reader, busy: bool) {
        let builder = egui::ViewportBuilder::default().with_title("HFS - Viewer and side pane").with_inner_size([980.0, 640.0]).with_min_inner_size([420.0, 260.0]);
        let mut want_close = false;
        ctx.show_viewport_immediate(egui::ViewportId::from_hash_of("hfs_separate_pane"), builder, |root, _class| {
            if root.ctx().input(|i| i.viewport().close_requested()) {
                want_close = true;
            }
            egui::CentralPanel::default().frame(egui::Frame::NONE).show(root, |ui| self.bottom_inner(ui, reader, busy));
        });
        if want_close {
            self.pane_detached = false;
        }
    }

    fn bottom_inner(&mut self, ui: &mut egui::Ui, reader: &Reader, busy: bool) {
        if self.view.layout.pane_open {
            let side = egui::Panel::right("actions").resizable(true).default_size(self.view.layout.actions).size_range(200.0..=700.0).show(ui, |ui| self.side_pane(ui, busy));
            self.view.layout.actions = side.response.rect.width();
        }
        // The viewer takes what the side pane leaves.
        egui::CentralPanel::default().frame(egui::Frame::NONE).show(ui, |ui| self.detail_pane(ui, reader, busy));
    }

    /// The viewer, frozen on the locked file when Lock is on.
    fn detail_pane(&mut self, ui: &mut egui::Ui, reader: &Reader, busy: bool) {
        let real = self.selected.clone();
        if let Some(l) = self.view.locked.clone() {
            self.selected = Some(l);
        }
        self.viewer_pane(ui, reader, busy);
        if self.view.locked.is_some() {
            self.selected = real;
        }
    }

    fn viewer_pane(&mut self, ui: &mut egui::Ui, reader: &Reader, busy: bool) {
        let applies = self.selected.as_ref().is_some_and(|s| !s.is_dir);
        ui.horizontal_wrapped(|ui| {
            // Viewer tabs that need file contents are greyed out for a folder (or no selection).
            for (d, label) in [(Detail::Info, "Info"), (Detail::Hex, "Hex"), (Detail::Text, "Text"), (Detail::Picture, "Picture"), (Detail::Native, "Native"), (Detail::Metadata, "Metadata")] {
                let enabled = d == Detail::Info || applies;
                if ui.add_enabled(enabled, egui::Button::selectable(self.view.detail == d, label)).clicked() {
                    self.view.detail = d;
                }
            }
            let locked = self.view.locked.is_some();
            if ui.add_enabled(locked || self.selected.is_some(), egui::Button::selectable(locked, if locked { "Locked" } else { "Lock" })).on_hover_text("Freeze the viewer on this file while you click through the list; click again to follow the list again").clicked() {
                self.view.locked = if locked { None } else { self.selected.clone() };
            }
            let open = self.view.layout.pane_open;
            if ui.add(egui::Button::selectable(open, "Side pane")).on_hover_text("Show or hide the pane on the right (Details, Bookmark, Filter)").clicked() {
                self.view.layout.pane_open = !open;
            }
            if !self.pane_detached {
                let (label, tip) = if self.pane_max { ("Restore", "Give the file list its room back") } else { ("Maximize", "Let the viewer and side pane fill the whole tab (the file list is hidden until you click Restore)") };
                if ui.button(label).on_hover_text(tip).clicked() {
                    self.pane_max = !self.pane_max;
                }
            }
            let (dlabel, dtip) = if self.pane_detached { ("Bring back", "Put the viewer and side pane back into the main window") } else { ("Separate", "Move the viewer and side pane into their own window (drag it to another screen)") };
            if ui.button(dlabel).on_hover_text(dtip).clicked() {
                self.pane_detached = !self.pane_detached;
            }
            if self.selected.as_ref().is_some_and(|s| !s.is_dir && crate::thumbs_ui::is_cache_name(&s.name)) {
                if ui.selectable_label(self.view.detail == Detail::Thumbs, "Thumbnails").on_hover_text("The pictures inside this Windows thumbnail file").clicked() {
                    self.view.detail = Detail::Thumbs;
                }
            }
            if let Some(sel) = &self.selected {
                ui.separator();
                if ui.add_enabled(!busy, egui::Button::new("Add to hash set...")).on_hover_text("Make a custom hash set from this file (or everything in this folder), or add it to one").clicked() {
                    if let Some(v) = self.vol {
                        let chosen = self.chosen_paths();
                        if chosen.len() > 1 {
                            self.hs.open_make(HsSource::Paths { volume_id: v, paths: chosen.clone() }, format!("the {} selected items", chosen.len()), true);
                        } else {
                            let what = if sel.is_dir { format!("folder {}", sel.path) } else { sel.path.clone() };
                            self.hs.open_make(HsSource::Paths { volume_id: v, paths: vec![sel.path.clone()] }, what, true);
                        }
                    }
                }
                if ui.add_enabled(!busy, egui::Button::new("Export...")).on_hover_text("Copy this file or folder to a folder on disk, with a hash manifest").clicked() {
                    self.export_request = true;
                }
                if ui.add_enabled(!busy, egui::Button::new("Test entropy")).on_hover_text("Does this file (or everything in this folder) look encrypted?").clicked() {
                    let chosen = self.chosen_paths();
                    self.entropy_request = Some(if chosen.len() > 1 { chosen } else { vec![sel.path.clone()] });
                }
                ui.label(RichText::new(&sel.path).weak());
            }
        });
        ui.separator();
        let Some(sel) = self.selected.clone() else {
            ui.label("Select a file.");
            return;
        };
        if self.view.detail == Detail::Info {
            self.info_pane(ui, &sel, busy);
            return;
        }
        if sel.is_dir {
            ui.label("A folder has no contents to show.");
            return;
        }
        self.request_contents(reader, &sel);
        ui.horizontal(|ui| {
            if !self.view.streams.is_empty() {
                let current = if self.view.stream.is_empty() { "(main data)".to_string() } else { self.view.stream.clone() };
                let mut choice = None;
                egui::ComboBox::from_id_salt("stream").selected_text(current).show_ui(ui, |ui| {
                    if ui.selectable_label(self.view.stream.is_empty(), "(main data)").clicked() {
                        choice = Some(String::new());
                    }
                    for (name, size) in &self.view.streams {
                        if ui.selectable_label(&self.view.stream == name, format!("{name} ({size} bytes)")).clicked() {
                            choice = Some(name.clone());
                        }
                    }
                });
                if let Some(c) = choice {
                    self.view.stream = c;
                    self.view.requested = None;
                    self.view.loaded = None;
                }
            }
            if let Some(Ok(l)) = &self.view.loaded {
                ui.label(RichText::new(format!("{} read{}", fmt::human(l.bytes.len() as u64), if l.truncated { ", file is longer (first 16 MiB shown)" } else { "" })).weak());
            }
        });
        let mut hex_bookmark: Option<crate::hex_ui::HexMark> = None;
        let mut meta_bookmark: Option<(String, String)> = None;
        let mut thumb_bookmark: Option<crate::thumbs_ui::ThumbMark> = None;
        let mut text_bookmark: Option<String> = None;
        let mut new_text_sel: Option<TextSel> = None;
        let text_sel_now = self.text_sel.clone().filter(|s| s.file_id == sel.id);
        match &self.view.loaded {
            None => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Reading from the image...");
                });
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(WARN));
            }
            Some(Ok(l)) if l.bytes.is_empty() => {
                ui.label("The file is empty.");
            }
            Some(Ok(l)) => match self.view.detail {
                Detail::Hex => {
                    self.hex_files.external_inspector = self.view.layout.pane_open;
                    let actions = self.hex_files.show(ui, "files", (sel.id, self.view.stream.clone(), l.bytes.len()), &l.bytes, true);
                    if let Some(mark) = actions.bookmark {
                        hex_bookmark = Some(mark);
                    }
                }
                Detail::Text => match fmt::as_text(&l.bytes, TEXT_CHARS) {
                    Some(mut text) => {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(match &text_sel_now {
                                Some(s) => format!("{} character(s) selected", s.text.chars().count()),
                                None => "Select text with the mouse to bookmark it".to_string(),
                            }).weak());
                            if text_sel_now.is_some() {
                                if let Some(flag) = crate::flagui::bookmark_menu_button(ui, "Bookmark selection") {
                                    text_bookmark = Some(flag);
                                }
                            }
                        });
                        let utf16 = l.bytes.starts_with(&[0xFF, 0xFE]) || l.bytes.starts_with(&[0xFE, 0xFF]);
                        let bom = if utf16 { 2 } else if l.bytes.starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 };
                        egui::ScrollArea::both().auto_shrink([false; 2]).show(ui, |ui| {
                            // A strong selection colour, so the swept text is easy to see in both themes.
                            ui.visuals_mut().selection.bg_fill = Color32::from_rgb(40, 100, 190);
                            ui.visuals_mut().selection.stroke = egui::Stroke::new(1.0, Color32::WHITE);
                            let out = egui::TextEdit::multiline(&mut text).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).interactive(true).show(ui);
                            if let Some(r) = out.cursor_range {
                                let (a, b) = (r.primary.index.0.min(r.secondary.index.0), r.primary.index.0.max(r.secondary.index.0));
                                if b > a {
                                    let chosen: String = text.chars().skip(a).take(b - a).collect();
                                    let (offset, length) = if utf16 {
                                        (bom + a * 2, (b - a) * 2)
                                    } else {
                                        let before: usize = text.chars().take(a).map(char::len_utf8).sum();
                                        (bom + before, chosen.len())
                                    };
                                    new_text_sel = Some(TextSel { file_id: sel.id, offset, length, text: chosen });
                                }
                            }
                        });
                    }
                    None => {
                        ui.label("This looks like binary data; see the Hex pane.");
                    }
                },
                Detail::Picture => {
                    let uri = format!("bytes://{}-{}-{}", sel.id, self.view.stream, l.bytes.len());
                    egui::ScrollArea::both().auto_shrink([false; 2]).show(ui, |ui| {
                        ui.add(egui::Image::from_bytes(uri, egui::load::Bytes::from(l.bytes.clone())).max_size(ui.available_size()).shrink_to_fit());
                    });
                }
                Detail::Thumbs => {
                    if crate::thumbs_ui::is_cache_name(&sel.name) {
                        let a = self.thumbs.show(ui, (sel.id, self.view.stream.clone(), l.bytes.len()), &sel.name, &l.bytes, l.truncated);
                        thumb_bookmark = a.bookmark;
                    } else {
                        ui.label("Select a thumbcache_*.db, iconcache_*.db or Thumbs.db file to see its pictures.");
                    }
                }
                Detail::Native => self.native.show(ui, (sel.id, self.view.stream.clone(), l.bytes.len()), &sel.name, &l.bytes),
                Detail::Metadata => meta_bookmark = meta_ui::pane(ui, &sel.name, &l.bytes, l.truncated),
                Detail::Info => {}
            },
        }
        if let Some(s) = new_text_sel {
            self.text_sel = Some(s);
        }
        if let (Some(flag), Some(s)) = (text_bookmark, text_sel_now) {
            let comment = format!("selected text, bytes {}-{}", s.offset, s.offset + s.length);
            let r = hfs_case::Case::open(&self.path).and_then(|mut c| c.bookmark_file_excerpt(s.file_id, "selection", &s.text, Some(s.offset as i64), Some(s.length as i64), "Text selections", &comment, &flag));
            self.view.bookmark_note = match r {
                Ok(_) => "selection bookmarked in \"Text selections\"".to_string(),
                Err(e) => format!("could not bookmark: {e}"),
            };
            self.refresh();
        }
        if let Some(m) = thumb_bookmark {
            let r = hfs_case::Case::open(&self.path).and_then(|mut c| c.bookmark_file_excerpt(sel.id, "selection", &m.excerpt, m.offset.map(|o| o as i64), m.length.map(|o| o as i64), "Thumbnails", &m.comment, &m.flag));
            self.view.bookmark_note = match r {
                Ok(_) => "picture bookmarked in \"Thumbnails\"".to_string(),
                Err(e) => format!("could not bookmark: {e}"),
            };
            self.refresh();
        }
        if let Some((flag, text)) = meta_bookmark {
            let r = hfs_case::Case::open(&self.path).and_then(|mut c| c.bookmark_file_excerpt(sel.id, "metadata", &text, None, None, "Metadata", "metadata of the file", &flag));
            self.view.bookmark_note = match r {
                Ok(_) => "metadata bookmarked in \"Metadata\"".to_string(),
                Err(e) => format!("could not bookmark: {e}"),
            };
            self.refresh();
        }
        if let Some(m) = hex_bookmark {
            self.bookmark_hex(sel.id, m);
        }
    }

    /// The built-in filters, grouped, each with how many files it finds in the volume (or all volumes) being listed.
    /// Returns the filter chosen. The numbers are read when this is first drawn and again after a job or a bookmark change.
    fn filter_picker(&mut self, ui: &mut egui::Ui) -> Option<String> {
        let vol = if self.all_volumes { None } else { self.vol };
        let scope = self.filter_scope();
        self.filter_counts.ensure(&self.path, vol, &scope, self.show_deleted);
        if !self.filter_counts.error.is_empty() {
            ui.colored_label(egui::Color32::from_rgb(200, 80, 60), &self.filter_counts.error);
        }
        if !self.all_volumes {
            let here = if self.folder.is_empty() { "[root]".to_string() } else { format!("/{}", self.folder) };
            if ui.checkbox(&mut self.filter_whole, "whole volume").on_hover_text("Off: filters look only in the selected folder and its subfolders. On: they look in the whole volume.").changed() {
                if matches!(self.mode, ListMode::Filter(_)) {
                    self.reload_list();
                }
            }
            ui.label(RichText::new(if self.filter_whole { "Counts for this volume".to_string() } else { format!("Counts for {here} and below") }).weak().small());
        } else {
            ui.label(RichText::new("Counts for all volumes").weak().small());
        }
        let mut pick = None;
        let mut group = "";
        for d in crate::file_filters::defs(0) {
            if d.group != group {
                group = d.group;
                ui.add_space(4.0);
                ui.label(RichText::new(group.to_uppercase()).strong().small());
            }
            let n = self.filter_counts.of(d.id);
            let active = matches!(&self.mode, ListMode::Filter(id) if id == d.id);
            if ui.add_enabled(n > 0 || active, egui::Button::selectable(active, format!("{} ({})", d.label, fmt::thousands(n as u64)))).on_hover_text(d.tip).clicked() {
                pick = Some(d.id.to_string());
            }
        }
        pick
    }

    /// File counts by extension or by detected signature, for the volume (or folder) being listed, with a search box.
    /// Returns the type chosen. A row lists those files.
    fn types_picker(&mut self, ui: &mut egui::Ui) -> Option<(crate::file_types::Kind, String)> {
        use crate::file_types::{shown, Kind};
        let vol = if self.all_volumes { None } else { self.vol };
        let scope = self.filter_scope();
        self.type_counts.ensure(&self.path, vol, &scope, self.show_deleted, self.type_kind);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.type_kind, Kind::Extension, "By extension").on_hover_text("What the file name says");
            ui.selectable_value(&mut self.type_kind, Kind::Signature, "By signature").on_hover_text("What the file's first bytes say (needs the signature analysis: Process > Scan)");
        });
        self.type_counts.ensure(&self.path, vol, &scope, self.show_deleted, self.type_kind);
        if !self.type_counts.error.is_empty() {
            ui.colored_label(egui::Color32::from_rgb(200, 80, 60), &self.type_counts.error);
        }
        if !self.all_volumes {
            let here = if self.folder.is_empty() { "[root]".to_string() } else { format!("/{}", self.folder) };
            if ui.checkbox(&mut self.filter_whole, "whole volume").on_hover_text("Off: count only the selected folder and its subfolders. On: the whole volume.").changed() {
                if matches!(self.mode, ListMode::FileType(..)) {
                    self.reload_list();
                }
            }
            ui.label(RichText::new(if self.filter_whole { "Counts for this volume".to_string() } else { format!("Counts for {here} and below") }).weak().small());
        } else {
            ui.label(RichText::new("Counts for all volumes").weak().small());
        }
        ui.add(egui::TextEdit::singleline(&mut self.type_search).hint_text("Find a type...").desired_width(f32::INFINITY));
        let needle = self.type_search.trim().to_lowercase();
        let rows = &self.type_counts.rows;
        let total: i64 = rows.iter().map(|r| r.count).sum();
        let none = rows.iter().find(|r| r.key.is_empty()).map_or(0, |r| r.count);
        if self.type_kind == Kind::Signature && total > 0 && none == total {
            ui.label(RichText::new("No signature results yet: run Process > Scan with the signature analysis on this volume.").weak().small());
        }
        ui.label(RichText::new(format!("{} types, {} files", fmt::thousands(rows.len() as u64), fmt::thousands(total as u64))).weak().small());
        ui.separator();
        let mut pick = None;
        egui::Grid::new("type_counts").num_columns(3).striped(true).spacing([14.0, 2.0]).show(ui, |ui| {
            for r in rows.iter().filter(|r| needle.is_empty() || shown(self.type_kind, &r.key).to_lowercase().contains(&needle)) {
                let active = matches!(&self.mode, ListMode::FileType(k, key) if *k == self.type_kind && *key == r.key);
                if ui.selectable_label(active, shown(self.type_kind, &r.key)).clicked() {
                    pick = Some((self.type_kind, r.key.clone()));
                }
                ui.label(RichText::new(fmt::thousands(r.count as u64)).monospace());
                ui.label(RichText::new(fmt::human(r.bytes as u64)).weak());
                ui.end_row();
            }
        });
        pick
    }

    /// The side pane (lower right of the File System tab): facts and bookmarking for the item clicked in the list. The
    /// viewer may be locked on another file; this pane always follows the list.
    fn side_pane(&mut self, ui: &mut egui::Ui, busy: bool) {
        ui.horizontal(|ui| {
            for tab in ["Details", "Bookmark", "Inspector", "Filter", "File Types"] {
                if ui.selectable_label(self.view.layout.pane_tab == tab, tab).clicked() {
                    self.view.layout.pane_tab = tab.to_string();
                }
            }
        });
        ui.separator();
        if self.view.layout.pane_tab == "Filter" {
            let mut pick: Option<String> = None;
            egui::ScrollArea::vertical().show(ui, |ui| {
                pick = self.filter_picker(ui);
            });
            if let Some(id) = pick {
                self.mode = ListMode::Filter(id);
                self.reload_list();
            }
            return;
        }
        if self.view.layout.pane_tab == "File Types" {
            let mut pick = None;
            egui::ScrollArea::vertical().show(ui, |ui| {
                pick = self.types_picker(ui);
            });
            if let Some((kind, key)) = pick {
                self.mode = ListMode::FileType(kind, key);
                self.reload_list();
            }
            return;
        }
        if self.view.layout.pane_tab == "Inspector" {
            self.pane_inspector(ui);
            return;
        }
        let Some(f) = self.selected.clone() else {
            ui.label("Click a file or folder in the list.");
            return;
        };
        if self.view.layout.pane_tab == "Bookmark" {
            self.pane_bookmark(ui, &f, busy);
            return;
        }
        egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
            egui::Grid::new("side_details").num_columns(2).spacing([12.0, 3.0]).show(ui, |ui| {
                let row = |ui: &mut egui::Ui, k: &str, v: String| {
                    if v.is_empty() {
                        return;
                    }
                    ui.label(RichText::new(k).weak());
                    ui.add(egui::Label::new(v).selectable(true).wrap());
                    ui.end_row();
                };
                row(ui, "Name", f.name.clone());
                row(ui, "Path", format!("/{}", f.path));
                row(ui, "Kind", format!("{}{}", if f.is_dir { "Folder" } else { "File" }, if f.deleted { " (deleted)" } else { "" }));
                if !f.is_dir {
                    row(ui, "Size", format!("{} bytes ({})", fmt::thousands(f.size), fmt::human(f.size)));
                }
                let zone = self.zone_of(Some(f.volume_id));
                for (label, t) in [("Created", f.created), ("Modified", f.modified), ("Accessed", f.accessed), ("Record changed", f.mft_modified)] {
                    let local = when(&self.zones, f.volume_id, t);
                    let utc = fmt::time(t);
                    // The UTC line is only added when the evidence zone shows something different.
                    row(ui, label, local.clone());
                    if utc != local {
                        row(ui, &format!("{label} (UTC)"), utc);
                    }
                }
                row(ui, "Times shown in", zone.name().to_string());
                row(ui, "Signature", f.status.as_ref().map(|s| format!("{s}{}", f.sig_type.as_deref().map(|t| format!(" - {t}")).unwrap_or_default())).unwrap_or_default());
                row(ui, "MD5", f.md5.clone().unwrap_or_default());
                row(ui, "SHA-256", f.sha256.clone().unwrap_or_default());
                row(ui, "Known file", f.known.map(|k| if k { "yes" } else { "no" }.to_string()).unwrap_or_default());
                row(ui, "Antivirus", f.av.as_ref().map(|v| format!("{v}{}", f.av_sig.as_deref().map(|s| format!(" - {s}")).unwrap_or_default())).unwrap_or_default());
                row(ui, "Bookmarked", self.marked_files.get(&f.id).map(|flag| if flag.is_empty() { "yes".to_string() } else { format!("yes, flag {flag}") }).unwrap_or_default());
            });
        });
    }

    /// The side pane's Inspector tab: the Data Inspector for the bytes selected in the Hex viewer.
    fn pane_inspector(&mut self, ui: &mut egui::Ui) {
        if self.view.detail != Detail::Hex {
            ui.label("Open the Hex tab of the viewer and select bytes: numbers, dates (FILETIME, Unix, FAT), GUIDs, SIDs and text appear here.");
            return;
        }
        // The viewer's file: the locked one, or the list selection.
        let Some(file_id) = self.view.locked.as_ref().or(self.selected.as_ref()).map(|f| f.id) else {
            ui.label("Select a file.");
            return;
        };
        let mark = match &self.view.loaded {
            Some(Ok(l)) if !l.bytes.is_empty() => self.hex_files.show_inspector(ui, &l.bytes, true).bookmark,
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(WARN));
                None
            }
            _ => {
                ui.label("No bytes loaded yet.");
                None
            }
        };
        if let Some(m) = mark {
            self.bookmark_hex(file_id, m);
        }
    }

    /// Bookmark a hex selection (from the viewer or the Inspector tab).
    fn bookmark_hex(&mut self, file_id: i64, m: crate::hex_ui::HexMark) {
        let r = hfs_case::Case::open(&self.path).and_then(|mut c| c.bookmark_file_excerpt(file_id, "selection", &m.excerpt, Some(m.offset as i64), Some(m.length as i64), "Hex selections", &m.comment, ""));
        self.view.bookmark_note = match r {
            Ok(_) => "hex selection bookmarked in \"Hex selections\"".to_string(),
            Err(e) => e.to_string(),
        };
        self.refresh();
    }

    /// The side pane's Bookmark tab: the same operations as the list's bookmark buttons (placeholder until the owner has
    /// settled the tag and bookmark model).
    fn pane_bookmark(&mut self, ui: &mut egui::Ui, f: &FileRow, busy: bool) {
        let mut ids: Vec<i64> = self.files_table.visible.iter().filter_map(|&i| self.list.get(i)).filter(|x| self.multi.contains(&x.id)).map(|x| x.id).collect();
        if ids.is_empty() {
            ids.push(f.id);
        }
        let marked = self.marked_files.contains_key(&f.id);
        ui.label(if marked { "This item is bookmarked." } else { "This item is not bookmarked." });
        ui.horizontal(|ui| {
            ui.label("Folder");
            ui.add(egui::TextEdit::singleline(&mut self.view.pane_folder).desired_width(ui.available_width()));
        });
        ui.add(egui::TextEdit::multiline(&mut self.view.pane_comment).hint_text("comment").desired_rows(3).desired_width(f32::INFINITY));
        let mut act: Option<bool> = None;
        ui.horizontal(|ui| {
            let ok = !busy && !self.view.pane_folder.trim().is_empty();
            if ui.add_enabled(ok, egui::Button::new(format!("Bookmark {} item(s)", ids.len()))).clicked() {
                act = Some(true);
            }
            if ui.add_enabled(!busy && marked, egui::Button::new("Remove bookmark")).clicked() {
                act = Some(false);
            }
        });
        if !self.view.bookmark_note.is_empty() {
            ui.label(RichText::new(&self.view.bookmark_note).weak());
        }
        if let Some(add) = act {
            let (folder, comment) = (self.view.pane_folder.trim().to_string(), self.view.pane_comment.trim().to_string());
            let r = hfs_case::Case::open(&self.path).and_then(|mut c| if add { c.bookmark_files(&ids, &folder, &comment) } else { c.unbookmark_files(&ids).map(|n| n as _) });
            match r {
                Ok(n) => {
                    self.bookmarks = data::bookmarks(&self.path).unwrap_or_default();
                    self.marked_files = data::bookmarked_files(&self.path).unwrap_or_default();
                    if add {
                        self.counts.bookmarks += n as i64;
                        self.view.pane_comment.clear();
                    }
                    self.view.bookmark_note = format!("{n} item(s) {}", if add { "bookmarked" } else { "unbookmarked" });
                }
                Err(e) => self.view.bookmark_note = format!("could not bookmark: {e}"),
            }
        }
    }

    fn request_contents(&mut self, reader: &Reader, sel: &FileRow) {
        let want = Some((sel.id, self.view.stream.clone()));
        if self.view.requested == want {
            return;
        }
        let Some(vol) = self.volumes.iter().find(|v| v.id == sel.volume_id) else { return };
        let Some(ev) = self.evidence.iter().find(|e| e.id == vol.evidence_id) else { return };
        self.view.seq += 1;
        self.view.loaded = None;
        self.view.requested = want;
        reader.request(ReadRequest { seq: self.view.seq, evidence_path: ev.path.clone(), partition: vol.idx, record: sel.record, stream: self.view.stream.clone(), limit: VIEW_LIMIT, raw_range: None });
    }

    fn info_pane(&mut self, ui: &mut egui::Ui, f: &FileRow, busy: bool) {
        egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
            egui::Grid::new("info").num_columns(2).spacing([16.0, 3.0]).show(ui, |ui| {
                let row = |ui: &mut egui::Ui, k: &str, v: String| {
                    ui.label(RichText::new(k).weak());
                    ui.add(egui::Label::new(v).selectable(true));
                    ui.end_row();
                };
                row(ui, "Name", f.name.clone());
                row(ui, "Path", format!("/{}", f.path));
                row(ui, "Kind", format!("{}{}", if f.is_dir { "Folder" } else { "File" }, if f.deleted { " (deleted)" } else { "" }));
                row(ui, "Record", f.record.to_string());
                if !f.is_dir {
                    row(ui, "Size", format!("{} bytes ({})", fmt::thousands(f.size), fmt::human(f.size)));
                }
                let zone = self.zone_of(Some(f.volume_id));
                row(ui, "Created", when(&self.zones, f.volume_id, f.created));
                row(ui, "Modified", when(&self.zones, f.volume_id, f.modified));
                row(ui, "Accessed", when(&self.zones, f.volume_id, f.accessed));
                row(ui, "Record changed", when(&self.zones, f.volume_id, f.mft_modified));
                row(ui, "Times shown in", zone.name().to_string());
                if let Some(z) = &f.zone {
                    row(ui, "Zone.Identifier", z.clone());
                }
                if let Some((from, at)) = &f.recycled {
                    row(ui, "Recycle Bin", format!("deleted from {from}"));
                    if let Some(t) = at {
                        row(ui, "Deleted (Recycle Bin)", when(&self.zones, f.volume_id, Some(*t)));
                    }
                }
                if let Some(s) = &f.status {
                    row(ui, "Signature", format!("{s}{}", f.sig_type.as_deref().map(|t| format!(" - {t}")).unwrap_or_default()));
                }
                if let Some(h) = &f.md5 {
                    row(ui, "MD5", h.clone());
                }
                if let Some(h) = &f.sha256 {
                    row(ui, "SHA-256", h.clone());
                }
                if let Some(e) = f.entropy {
                    row(ui, "Entropy", format!("{e:.3} bits per byte"));
                }
                if let Some(k) = f.known {
                    row(ui, "Known file", if k { "yes" } else { "no" }.into());
                }
                for (name, size) in &self.view.streams {
                    row(ui, "Stream", format!("{name} ({} bytes)", fmt::thousands(*size)));
                }
                for (stream, status, sig, md5) in &self.view.hashes {
                    if !stream.is_empty() {
                        row(ui, "Stream result", format!("{stream}: {status} {sig} {md5}"));
                    }
                }
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.view.bookmark_note).hint_text("bookmark comment").desired_width(320.0));
                let ok = !busy && !self.view.bookmark_note.trim().is_empty();
                if ui.add_enabled(ok, egui::Button::new("Bookmark")).clicked() {
                    let comment = self.view.bookmark_note.trim().to_string();
                    let result = hfs_case::Case::open(&self.path).and_then(|mut c| c.add_bookmark(Some(f.volume_id), Some(&f.path), "My Bookmarks", &comment));
                    match result {
                        Ok(_) => {
                            self.view.bookmark_note.clear();
                            self.bookmarks = data::bookmarks(&self.path).unwrap_or_default();
        self.marked_files = data::bookmarked_files(&self.path).unwrap_or_default();
                            self.counts.bookmarks += 1;
                        }
                        Err(e) => self.view.bookmark_note = format!("could not bookmark: {e}"),
                    }
                }
            });
        });
    }

    // ---- Change journal ----

    fn load_journal(&mut self) {
        self.j_volumes = data::journal_volumes(&self.path);
        // The file system view may be on a volume with no journal (a FAT card); move to one that has it.
        if let Some(first) = self.j_volumes.first().copied() {
            if self.vol.is_none_or(|v| !self.j_volumes.contains(&v)) {
                self.select_volume(first);
            }
        }
        let Some(vol) = self.vol else { return };
        match data::journal(&self.path, vol, &self.j_name, &self.j_reason, JOURNAL_LIMIT) {
            Ok(rows) => {
                self.j_rows = rows;
                self.j_for = Some(vol);
                self.journal_table.invalidate();
            }
            Err(e) => self.view.bookmark_note = e,
        }
    }

    fn journal_tab(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default().show(ui, |ui| {
            let mut reload = self.j_for != self.vol;
            ui.horizontal(|ui| {
                let mut chosen = None;
                egui::ComboBox::from_id_salt("jvolume").selected_text(self.current_volume().map(|v| self.volume_label(v)).unwrap_or_else(|| "(no volume)".into())).show_ui(ui, |ui| {
                    for v in self.volumes.iter().filter(|v| self.j_volumes.contains(&v.id)) {
                        if ui.selectable_label(self.vol == Some(v.id), self.volume_label(v)).clicked() {
                            chosen = Some(v.id);
                        }
                    }
                });
                if let Some(id) = chosen {
                    self.select_volume(id);
                    reload = true;
                }
                let a = ui.add(egui::TextEdit::singleline(&mut self.j_name).hint_text("name contains").desired_width(200.0));
                let b = ui.add(egui::TextEdit::singleline(&mut self.j_reason).hint_text("reason, e.g. FILE_DELETE").desired_width(200.0));
                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui.button("Filter").clicked() || ((a.lost_focus() || b.lost_focus()) && enter) {
                    reload = true;
                }
            });
            if reload {
                self.load_journal();
            }
            ui.label(RichText::new(format!("{} records{}", fmt::thousands(self.j_rows.len() as u64), if self.j_rows.len() >= JOURNAL_LIMIT { " (limit reached; narrow the filter)" } else { "" })).weak());
            ui.separator();
            let rows = &self.j_rows;
            let zone = self.zone_of(self.vol);
            let time_title = format!("Time ({})", zone.name());
            {
                let text = |r: usize, c: usize| -> String {
                    let j = &rows[r];
                    match c {
                        0 => j.time.map(|t| zone.format(t)).unwrap_or_default(),
                        1 => j.reasons.clone(),
                        2 => j.name.clone(),
                        _ => j.parent_path.clone(),
                    }
                };
                let key = |r: usize, c: usize| -> Key {
                    let j = &rows[r];
                    match c {
                        0 => Key::num(j.time.map(|t| t as f64)),
                        1 => Key::text(&j.reasons),
                        2 => Key::text(&j.name),
                        _ => Key::text(&j.parent_path),
                    }
                };
                self.journal_table.update(rows.len(), &text, &key, None);
                self.journal_table.status(ui, rows.len(), "change-journal", &[time_title.as_str(), "Reason", "Name", "Folder"], &text);
            }
            let TableState { view, visible, .. } = &mut self.journal_table;
            let specs = [
                Column::initial(150.0).at_least(60.0),
                Column::initial(300.0).at_least(60.0).clip(true),
                Column::initial(260.0).at_least(60.0).clip(true),
                Column::remainder().at_least(100.0).clip(true),
            ];
            let shown_cols = view.shown();
            let titles = [time_title.as_str(), "Reason", "Name", "Folder"];
            let table = TableBuilder::new(ui).striped(true).resizable(true);
            view.add_columns(table, &specs)
                .header(22.0, |mut h| view.header_cells(&mut h, &titles))
                .body(|body| {
                    body.rows(20.0, visible.len(), |mut row| {
                        let r = &rows[visible[row.index()]];
                        let mut cells = crate::columns::Cells::new();
                        cells.col(|ui| {
                            ui.label(r.time.map(|t| zone.format(t)).unwrap_or_default());
                        });
                        cells.col(|ui| {
                            ui.label(&r.reasons);
                        });
                        cells.col(|ui| {
                            ui.label(&r.name);
                        });
                        cells.col(|ui| {
                            ui.label(&r.parent_path);
                        });
                        cells.flush(&mut row, &shown_cols);
                    });
                });
        });
    }

    // ---- Timeline ----

    /// The Mark column: bookmark a file (folder "My Bookmarks") or take its bookmark away.
    fn toggle_file_mark(&mut self, file_id: i64, on: bool) {
        let r = hfs_case::Case::open(&self.path).and_then(|mut c| if on { c.bookmark_files(&[file_id], "My Bookmarks", "marked in the file system").map(|_| ()) } else { c.unbookmark_files(&[file_id]).map(|_| ()) });
        match r {
            Ok(()) => {
                self.bookmarks_changed();
                self.view.bookmark_note = if on { "File bookmarked".to_string() } else { "Bookmark removed".to_string() };
            }
            Err(e) => self.view.bookmark_note = format!("could not change the bookmark: {e}"),
        }
    }

    /// Bookmark something that is not a row of the file table (a carved file, a tool-result row, a keyword search).
    fn bookmark_snapshot(&mut self, mark: hfs_case::timemarks::TimelineMark, folder: &str, flag: &str) {
        match hfs_case::Case::open(&self.path).and_then(|mut c| c.bookmark_snapshots(&[mark], folder, "", flag)) {
            Ok(0) => self.view.bookmark_note = format!("already bookmarked in \"{folder}\""),
            Ok(_) => {
                self.bookmarks_changed();
                self.view.bookmark_note = format!("bookmarked in \"{folder}\"");
            }
            Err(e) => self.view.bookmark_note = format!("could not bookmark: {e}"),
        }
    }

    /// Bookmarks were added, moved or deleted: read them again everywhere they show.
    fn bookmarks_changed(&mut self) {
        self.bookmarks = data::bookmarks(&self.path).unwrap_or_default();
        self.marked_files = data::bookmarked_files(&self.path).unwrap_or_default();
        self.marked_carved = data::bookmarked_carved(&self.path);
        self.carved_table.invalidate();
        self.bookmarks_table.invalidate();
        self.filter_counts.invalidate();
        self.type_counts.invalidate();
        if let Ok(c) = data::counts(&self.path) {
            self.counts.bookmarks = c.bookmarks;
        }
        self.tl.refresh_marks(&self.path);
        self.art.refresh_marks(&self.path);
        self.hist.refresh_marks(&self.path);
        self.ev.refresh_marks(&self.path);
    }

    fn timeline_tab(&mut self, ui: &mut egui::Ui, switch_to: &mut Option<Tab>) {
        let volumes: Vec<(i64, String)> = self.volumes.iter().filter(|v| v.ingested.is_some()).map(|v| (v.id, self.volume_label(v))).collect();
        let out = self.tl.show(ui, &self.path, &volumes, &self.zones);
        if out.bookmarked > 0 {
            self.bookmarks_changed();
        }
        if let Some((v, p)) = out.goto {
            self.goto(&ui.ctx().clone(), v, &p);
            *switch_to = Some(Tab::Files);
        }
        if out.pick_tools_dir {
            if let Some(d) = rfd::FileDialog::new().set_title("Folder holding the Eric Zimmerman tools").pick_folder() {
                if let Err(e) = hfs_case::eztools::set_tools_dir(&d) {
                    self.view.bookmark_note = format!("could not set the tools folder: {e}");
                }
            }
        }
        if let Some((vol, tool, paths, window)) = out.tool {
            // The job runs on the current volume: make it the row's.
            self.select_volume(vol);
            self.ez_request = Some((tool, paths, window));
        }
    }

    // ---- Carved files ----

    fn load_carved(&mut self) {
        if self.c_ev.is_some_and(|e| !self.evidence.iter().any(|x| x.id == e)) {
            self.c_ev = None; // that evidence is gone from the case
        }
        match data::carved(&self.path, self.c_ev) {
            Ok(rows) => {
                self.c_rows = rows;
                self.carved_table.invalidate();
                self.c_for = Some(self.c_ev.unwrap_or(-1));
                self.c_sel = None;
                self.c_requested = None;
                self.view.loaded = None;
            }
            Err(e) => self.c_note = e,
        }
    }

    /// Ask the reader thread for the bytes of a carved file (read straight from the partition).
    fn request_carved(&mut self, reader: &Reader, item: &CarvedItem) {
        if self.c_requested == Some((item.volume_id, item.offset)) {
            return;
        }
        let Some(vol) = self.volumes.iter().find(|v| v.id == item.volume_id) else { return };
        let Some(ev) = self.evidence.iter().find(|e| e.id == vol.evidence_id) else { return };
        let (path, partition) = (ev.path.clone(), vol.idx);
        self.view.seq += 1;
        self.view.loaded = None;
        self.c_requested = Some((item.volume_id, item.offset));
        reader.request(ReadRequest { seq: self.view.seq, evidence_path: path, partition, record: 0, stream: String::new(), limit: VIEW_LIMIT, raw_range: Some((item.offset, item.length)), });
    }

    /// Write a carved file to `dest` (the whole file, whatever its size).
    fn save_carved(&self, item: &CarvedItem, dest: &Path) -> Result<(), String> {
        let vol = self.volumes.iter().find(|v| v.id == item.volume_id).ok_or("volume not found")?;
        let ev = self.evidence.iter().find(|e| e.id == vol.evidence_id).ok_or("evidence not found")?;
        let evidence = hfs_process::Evidence::open(Path::new(&ev.path)).map_err(|e| e.to_string())?;
        let part = evidence.partition(vol.idx).ok_or("partition not found")?;
        let image = evidence.volume_image(part);
        let mut out = std::io::BufWriter::new(std::fs::File::create(dest).map_err(|e| e.to_string())?);
        let mut buf = vec![0u8; 1 << 20];
        let mut done = 0u64;
        while done < item.length {
            let n = (buf.len() as u64).min(item.length - done) as usize;
            hfs_image::ImageSource::read_exact_at(image.as_ref(), item.offset + done, &mut buf[..n]).map_err(|e| e.to_string())?;
            std::io::Write::write_all(&mut out, &buf[..n]).map_err(|e| e.to_string())?;
            done += n as u64;
        }
        std::io::Write::flush(&mut out).map_err(|e| e.to_string())
    }

    fn carved_tab(&mut self, ui: &mut egui::Ui, reader: &Reader, want_dialog: &mut bool, busy: bool) {
        if self.c_for != Some(self.c_ev.unwrap_or(-1)) {
            self.load_carved();
        }
        egui::Panel::bottom("carved_detail").resizable(true).default_size(260.0).size_range(120.0..=700.0).show(ui, |ui| {
            let Some(item) = self.c_sel.and_then(|i| self.c_rows.get(i)).cloned() else {
                ui.label("Select a carved file to see its bytes.");
                return;
            };
            ui.horizontal(|ui| {
                for (d, label) in [(Detail::Info, "Info"), (Detail::Hex, "Hex"), (Detail::Picture, "Picture")] {
                    if ui.selectable_label(self.c_detail == d, label).clicked() {
                        self.c_detail = d;
                    }
                }
                ui.separator();
                if ui.button("Save as...").clicked() {
                    let name = format!("{:010}.{}", item.offset, item.ext);
                    if let Some(dest) = rfd::FileDialog::new().set_file_name(&name).save_file() {
                        self.c_note = match self.save_carved(&item, &dest) {
                            Ok(()) => format!("Saved {} bytes to {}", fmt::thousands(item.length), dest.display()),
                            Err(e) => format!("Could not save: {e}"),
                        };
                    }
                }
                ui.label(RichText::new(&self.c_note).weak());
            });
            ui.separator();
            if self.c_detail == Detail::Info {
                let start = self.volumes.iter().find(|v| v.id == item.volume_id).map_or(0, |v| v.start_lba * 512);
                egui::Grid::new("carved_info").num_columns(2).spacing([16.0, 3.0]).show(ui, |ui| {
                    let mut row = |k: &str, v: String| {
                        ui.label(RichText::new(k).weak());
                        ui.add(egui::Label::new(v).selectable(true));
                        ui.end_row();
                    };
                    row("Evidence", item.evidence.clone());
                    row("Volume", item.volume.clone());
                    row("Offset in volume", format!("{} (0x{:X})", fmt::thousands(item.offset), item.offset));
                    row("Offset in image", format!("{} (0x{:X})", fmt::thousands(start + item.offset), start + item.offset));
                    row("Length", format!("{} bytes ({})", fmt::thousands(item.length), fmt::human(item.length)));
                    row("Type", format!("{} - {}", item.ext, item.kind));
                    row("MD5", item.md5.clone());
                    row("SHA-256", item.sha256.clone());
                    row("Entropy", format!("{:.2} bits per byte", item.entropy));
                    if let Some(k) = item.known {
                        row("Hash set", if k { "known".into() } else { "not in the hash set".into() });
                    }
                });
                return;
            }
            self.request_carved(reader, &item);
            match &self.view.loaded {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Reading from the image...");
                    });
                }
                Some(Err(e)) => {
                    ui.label(RichText::new(e).color(WARN));
                }
                Some(Ok(l)) => match self.c_detail {
                    Detail::Picture => {
                        let uri = format!("bytes://carved-{}-{}-{}", item.volume_id, item.offset, l.bytes.len());
                        egui::ScrollArea::both().auto_shrink([false; 2]).show(ui, |ui| {
                            ui.add(egui::Image::from_bytes(uri, egui::load::Bytes::from(l.bytes.clone())).max_size(ui.available_size()).shrink_to_fit());
                        });
                    }
                    _ => {
                        let _ = self.hex_carved.show(ui, "carved", (item.offset as i64, String::new(), l.bytes.len()), &l.bytes, false);
                    }
                },
            }
        });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Evidence:");
                let label = self.c_ev.and_then(|id| self.evidence.iter().find(|e| e.id == id)).map_or("All evidence".to_string(), |e| e.label.clone());
                let mut chosen: Option<Option<i64>> = None;
                egui::ComboBox::from_id_salt("cevidence").selected_text(label).show_ui(ui, |ui| {
                    if ui.selectable_label(self.c_ev.is_none(), "All evidence").clicked() {
                        chosen = Some(None);
                    }
                    for e in self.evidence.iter().filter(|e| e.removed.is_none()) {
                        if ui.selectable_label(self.c_ev == Some(e.id), &e.label).clicked() {
                            chosen = Some(Some(e.id));
                        }
                    }
                });
                if let Some(c) = chosen {
                    self.c_ev = c;
                    self.c_for = None;
                }
                if ui.add_enabled(!busy, egui::Button::new("Carve for files...")).on_hover_text("Choose which kinds of file to look for, where to look, and in which volumes").clicked() {
                    *want_dialog = true;
                }
            });
            let total: u64 = self.c_rows.iter().map(|r| r.length).sum();
            ui.label(RichText::new(format!(
                "{} carved file(s), {}. Each is sized from its own structure (whole and consistent, or not reported); fragmented files and plain text cannot be carved.",
                fmt::thousands(self.c_rows.len() as u64),
                fmt::human(total)
            )).weak());
            ui.separator();
            let rows = &self.c_rows;
            const CARVED_HEADERS: [&str; 10] = ["Mark", "Evidence", "Volume", "Offset", "Length", "Type", "Format", "MD5", "Entropy", "Hash set"];
            let marked = &self.marked_carved;
            let selected = self.c_sel;
            let mut clicked = None;
            let mut bm_req: Option<(usize, String)> = None;
            let mut bm_all: Option<String> = None;
            {
                let mark_of = |x: &CarvedItem| -> String { marked.get(&(x.volume_id, x.offset as i64)).map(|f| if f.is_empty() { "Bookmarked".to_string() } else { f.clone() }).unwrap_or_default() };
                let known = |k: Option<bool>| match k {
                    Some(true) => "known",
                    Some(false) => "unknown",
                    None => "",
                };
                let text = |r: usize, c: usize| -> String {
                    let x = &rows[r];
                    match c {
                        0 => mark_of(x),
                        1 => x.evidence.clone(),
                        2 => x.volume.clone(),
                        3 => fmt::thousands(x.offset),
                        4 => fmt::thousands(x.length),
                        5 => x.ext.clone(),
                        6 => x.kind.clone(),
                        7 => x.md5.clone(),
                        8 => format!("{:.2}", x.entropy),
                        _ => known(x.known).to_string(),
                    }
                };
                let key = |r: usize, c: usize| -> Key {
                    let x = &rows[r];
                    match c {
                        0 => Key::text(&mark_of(x)),
                        1 => Key::text(&x.evidence),
                        2 => Key::text(&x.volume),
                        3 => Key::Num(x.offset as f64),
                        4 => Key::Num(x.length as f64),
                        5 => Key::text(&x.ext),
                        6 => Key::text(&x.kind),
                        7 => Key::text(&x.md5),
                        8 => Key::Num(x.entropy),
                        _ => Key::text(known(x.known)),
                    }
                };
                self.carved_table.update(rows.len(), &text, &key, None);
                self.carved_table.status(ui, rows.len(), "carved-files", &CARVED_HEADERS, &text);
            }
            ui.horizontal(|ui| {
                let n = self.carved_table.visible.len();
                if let Some(f) = crate::flagui::bookmark_menu_button(ui, &format!("Bookmark all {} shown", fmt::thousands(n as u64))) {
                    bm_all = Some(f);
                }
                ui.label(RichText::new("Use the Evidence box and the column funnels (Evidence, Type, ...) to choose which files are shown first.").weak());
            });
            let TableState { view, visible, .. } = &mut self.carved_table;
            let specs = [
                Column::initial(90.0).at_least(40.0),
                Column::initial(150.0).at_least(60.0).clip(true),
                Column::initial(110.0).at_least(40.0).clip(true),
                Column::initial(120.0).at_least(60.0),
                Column::initial(100.0).at_least(60.0),
                Column::initial(60.0).at_least(40.0),
                Column::initial(190.0).at_least(60.0).clip(true),
                Column::initial(250.0).at_least(60.0).clip(true),
                Column::initial(60.0).at_least(40.0),
                Column::remainder().at_least(60.0),
            ];
            let shown_cols = view.shown();
            let table = TableBuilder::new(ui).striped(true).resizable(true).sense(egui::Sense::click());
            view.add_columns(table, &specs)
                .header(22.0, |mut h| view.header_cells(&mut h, &CARVED_HEADERS))
                .body(|body| {
                    body.rows(20.0, visible.len(), |mut row| {
                        let shown = visible[row.index()];
                        let r = &rows[shown];
                        row.set_selected(selected == Some(shown));
                        let mut cells = crate::columns::Cells::new();
                        cells.col(|ui| match marked.get(&(r.volume_id, r.offset as i64)) {
                            Some(flag) if !flag.is_empty() => crate::flagui::cell(ui, flag),
                            Some(_) => {
                                ui.label("Bookmarked");
                            }
                            None => {}
                        });
                        cells.col(|ui| {
                            ui.label(&r.evidence);
                        });
                        cells.col(|ui| {
                            ui.label(&r.volume);
                        });
                        cells.col(|ui| {
                            ui.label(fmt::thousands(r.offset));
                        });
                        cells.col(|ui| {
                            ui.label(fmt::thousands(r.length));
                        });
                        cells.col(|ui| {
                            ui.label(&r.ext);
                        });
                        cells.col(|ui| {
                            ui.label(&r.kind);
                        });
                        cells.col(|ui| {
                            ui.label(RichText::new(&r.md5).monospace());
                        });
                        cells.col(|ui| {
                            ui.label(format!("{:.2}", r.entropy));
                        });
                        cells.col(|ui| {
                            ui.label(match r.known {
                                Some(true) => "known",
                                Some(false) => "unknown",
                                None => "",
                            });
                        });
                        cells.flush(&mut row, &shown_cols);
                        let resp = row.response();
                        if resp.clicked() {
                            clicked = Some(shown);
                        }
                        resp.context_menu(|ui| {
                            if let Some(flag) = crate::flagui::bookmark_menu(ui) {
                                bm_req = Some((shown, flag));
                            }
                        });
                    });
                });
            let carved_mark = |r: &CarvedItem| hfs_case::timemarks::TimelineMark {
                kind: "carved".into(),
                volume_id: Some(r.volume_id),
                ref_id: r.offset as i64,
                time: None,
                category: "Carved".into(),
                source: r.kind.clone(),
                name: format!("{:010}.{}", r.offset, r.ext),
                detail: format!("{}: {} bytes, MD5 {}, entropy {:.2}", r.evidence, r.length, r.md5, r.entropy),
            };
            if let Some((i, flag)) = bm_req {
                let mark = carved_mark(&self.c_rows[i]);
                self.bookmark_snapshot(mark, "Carved files", &flag);
            }
            if let Some(flag) = bm_all {
                let marks: Vec<_> = self.carved_table.visible.iter().map(|&i| carved_mark(&self.c_rows[i])).collect();
                let folder = format!("Carved files: {}", self.c_ev.and_then(|id| self.evidence.iter().find(|e| e.id == id)).map_or("all evidence", |e| e.label.as_str()));
                match hfs_case::Case::open(&self.path).and_then(|mut c| c.bookmark_snapshots(&marks, &folder, "", &flag)) {
                    Ok(n) => {
                        self.bookmarks_changed();
                        self.view.bookmark_note = format!("{n} carved file(s) bookmarked in \"{folder}\" ({} already bookmarked)", marks.len() - n);
                    }
                    Err(e) => self.view.bookmark_note = format!("could not bookmark: {e}"),
                }
            }
            if let Some(i) = clicked {
                self.c_sel = Some(i);
                self.c_requested = None;
                self.view.loaded = None;
            }
        });
    }

    // ---- Encryption (entropy) ----

    fn load_entropy(&mut self) {
        // Move to a volume that has results when the current one has none (and some other does).
        let have = data::entropy_volumes(&self.path);
        if let Some(first) = have.first().copied() {
            if self.vol.is_none_or(|v| !have.contains(&v)) && self.e_for.is_none() {
                self.select_volume(first);
            }
        }
        let Some(vol) = self.vol else { return };
        match data::entropy(&self.path, vol) {
            Ok(rows) => {
                self.e_rows = rows;
                self.entropy_table.invalidate();
                self.e_for = Some(vol);
                self.e_sel = None;
            }
            Err(e) => self.e_note = e,
        }
    }

    fn entropy_tab(&mut self, ui: &mut egui::Ui, new_job: &mut Option<Job>, busy: bool, switch_to: &mut Option<Tab>) {
        if self.e_for != self.vol {
            self.load_entropy();
        }
        let target = self.current_volume().map(|v| (v.evidence_id, v.idx));
        egui::Panel::bottom("entropy_detail").resizable(true).default_size(230.0).size_range(120.0..=600.0).show(ui, |ui| {
            let Some(item) = self.e_sel.and_then(|i| self.e_rows.get(i)).cloned() else {
                ui.label("Select a row to see the tests behind its verdict and how the entropy runs through the data.");
                return;
            };
            ui.horizontal(|ui| {
                ui.label(RichText::new(&item.name).strong());
                ui.label(RichText::new(format!("{}  -  {}", item.verdict_label(), item.confidence)).color(if item.verdict == "encrypted" { Color32::from_rgb(200, 60, 60) } else { WARN }));
                if !item.format.is_empty() {
                    ui.label(RichText::new(format!("starts like: {}", item.format)).weak());
                }
                if let Some(p) = &item.path {
                    if ui.small_button("Show in File System").clicked() {
                        *switch_to = Some(Tab::Files);
                        let ctx = ui.ctx().clone();
                        self.goto(&ctx, item.volume_id, p);
                    }
                }
            });
            ui.separator();
            ui.label(RichText::new("Entropy along the data (each bar is an equal part; full height is 8 bits per byte; red = looks random):").weak());
            let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width().min(640.0), 56.0), egui::Sense::hover());
            ui.painter().rect_filled(rect, 2.0, ui.visuals().extreme_bg_color);
            if !item.profile.is_empty() {
                let w = rect.width() / item.profile.len() as f32;
                for (i, v) in item.profile.iter().enumerate() {
                    let h = (v / 8.0).clamp(0.0, 1.0) * rect.height();
                    let color = if *v >= 7.99 { Color32::from_rgb(200, 60, 60) } else if *v >= 7.0 { WARN } else { Color32::from_rgb(90, 130, 190) };
                    let bar = egui::Rect::from_min_max(egui::pos2(rect.left() + w * i as f32 + 0.5, rect.bottom() - h), egui::pos2(rect.left() + w * (i + 1) as f32 - 0.5, rect.bottom()));
                    ui.painter().rect_filled(bar, 0.0, color);
                }
            }
            ui.add_space(4.0);
            egui::ScrollArea::vertical().show(ui, |ui| {
                for n in item.notes.lines() {
                    ui.label(n);
                }
                if item.bytes < item.size {
                    ui.label(RichText::new(format!("Sampled {} of {}.", fmt::human(item.bytes), fmt::human(item.size))).weak());
                }
            });
        });
        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(!busy && target.is_some(), egui::Button::new("Test files")).on_hover_text("Test the files the hash scan found to have entropy of 7.5 or more (every file when the volume was not scanned)").clicked() {
                    if let Some((ev, part)) = target {
                        *new_job = Some(Job::Entropy(EntropyRequest { evidence: ev, part, paths: Vec::new(), whole_volume: false }));
                    }
                }
                if ui.add_enabled(!self.e_rows.iter().all(|r| r.verdict != "encrypted"), egui::Button::new("Flag possible encryption")).on_hover_text("Flag every file judged \"possible encryption\" as Follow up (bookmarked in My Bookmarks)").clicked() {
                    match hfs_case::Case::open(&self.path).and_then(|mut c| c.flag_encrypted_files("Follow up")) {
                        Ok(n) => {
                            self.bookmarks_changed();
                            self.e_note = format!("{n} file(s) flagged Follow up");
                        }
                        Err(e) => self.e_note = format!("could not flag: {e}"),
                    }
                }
                if let Some(v) = self.current_volume() {
                    ui.label(RichText::new(self.volume_label(v)).weak());
                }
            });
            self.e_flags = data::flagged_paths(&self.path);
            let encrypted = self.e_rows.iter().filter(|r| r.verdict == "encrypted").count();
            ui.label(RichText::new(format!(
                "{} tested, {} with possible encryption. Encrypted data is statistically uniform; so is well-compressed data with no recognisable header, so this points, it does not prove. A file whose extension says one thing and whose bytes are uniform (Ext check: MISMATCH) is the stronger sign. Select a file elsewhere and press Test entropy to test it directly.",
                fmt::thousands(self.e_rows.len() as u64),
                fmt::thousands(encrypted as u64)
            )).weak());
            if !self.e_note.is_empty() {
                ui.label(RichText::new(&self.e_note).color(WARN));
            }
            ui.separator();
            let rows = &self.e_rows;
            let selected = self.e_sel;
            let mut clicked = None;
            let mut go = None;
            let mut flag_req: Option<(i64, String, String)> = None;
            const HEADERS: [&str; 9] = ["Verdict", "Confidence", "Entropy", "Chi-square p", "Serial corr.", "Random blocks", "Ext check", "Size", "Path"];
            {
                let text = |r: usize, c: usize| -> String {
                    let x = &rows[r];
                    match c {
                        0 => x.verdict_label().to_string(),
                        1 => x.confidence.clone(),
                        2 => format!("{:.4}", x.entropy),
                        3 => format!("{:.3}", x.chi_p),
                        4 => format!("{:.4}", x.serial),
                        5 => if x.blocks == 0 { String::new() } else { format!("{}/{}", x.random_blocks, x.blocks) },
                        6 => x.ext_check.clone(),
                        7 => fmt::thousands(x.size),
                        _ => x.path.clone().unwrap_or_else(|| "(whole volume)".to_string()),
                    }
                };
                let key = |r: usize, c: usize| -> Key {
                    let x = &rows[r];
                    match c {
                        0 => Key::text(x.verdict_label()),
                        1 => Key::Num(match x.confidence.as_str() { "high" => 2.0, "medium" => 1.0, _ => 0.0 }),
                        2 => Key::Num(x.entropy),
                        3 => Key::Num(x.chi_p),
                        4 => Key::Num(x.serial),
                        5 => Key::Num(if x.blocks == 0 { 0.0 } else { x.random_blocks as f64 / x.blocks as f64 }),
                        6 => Key::text(&x.ext_check),
                        7 => Key::Num(x.size as f64),
                        _ => Key::text(x.path.as_deref().unwrap_or("")),
                    }
                };
                self.entropy_table.update(rows.len(), &text, &key, None);
                self.entropy_table.status(ui, rows.len(), "entropy-tests", &HEADERS, &text);
            }
            let flagged = &self.e_flags;
            let TableState { view, visible, .. } = &mut self.entropy_table;
            let specs = [
                Column::initial(170.0).at_least(60.0),
                Column::initial(80.0).at_least(40.0),
                Column::initial(70.0).at_least(40.0),
                Column::initial(90.0).at_least(40.0),
                Column::initial(80.0).at_least(40.0),
                Column::initial(100.0).at_least(40.0),
                Column::initial(80.0).at_least(40.0),
                Column::initial(100.0).at_least(40.0),
                Column::remainder().at_least(100.0).clip(true),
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
                            if let Some(flag) = r.path.as_ref().and_then(|p| flagged.get(&(r.volume_id, p.clone()))).filter(|f| !f.is_empty()) {
                                crate::flagui::dot(ui, flag);
                            }
                            let color = if r.verdict == "encrypted" { Color32::from_rgb(200, 60, 60) } else if r.verdict == "not-uniform" { WARN } else { ui.visuals().text_color() };
                            ui.label(RichText::new(r.verdict_label()).color(color));
                        });
                        cells.col(|ui| {
                            ui.label(&r.confidence);
                        });
                        cells.col(|ui| {
                            ui.label(format!("{:.4}", r.entropy));
                        });
                        cells.col(|ui| {
                            ui.label(format!("{:.3}", r.chi_p));
                        });
                        cells.col(|ui| {
                            ui.label(format!("{:.4}", r.serial));
                        });
                        cells.col(|ui| {
                            ui.label(if r.blocks == 0 { String::new() } else { format!("{}/{}", r.random_blocks, r.blocks) });
                        });
                        cells.col(|ui| {
                            ui.label(if r.ext_check == "MISMATCH" { RichText::new("MISMATCH").color(WARN) } else { RichText::new(&r.ext_check) });
                        });
                        cells.col(|ui| {
                            ui.label(fmt::thousands(r.size));
                        });
                        cells.col(|ui| {
                            ui.label(r.path.as_deref().unwrap_or("(whole volume)"));
                        });
                        cells.flush(&mut row, &shown_cols);
                        if row.response().clicked() {
                            clicked = Some(shown);
                        }
                        if row.response().double_clicked() {
                            if let Some(p) = &r.path {
                                go = Some((r.volume_id, p.clone()));
                            }
                        }
                        if let Some(p) = &r.path {
                            row.response().context_menu(|ui| {
                                if ui.button("Go to in File System").clicked() {
                                    go = Some((r.volume_id, p.clone()));
                                    ui.close();
                                }
                                ui.separator();
                                if let Some(flag) = crate::flagui::bookmark_menu(ui) {
                                    flag_req = Some((r.volume_id, p.clone(), flag));
                                }
                                if let Some(flag) = crate::flagui::menu(ui) {
                                    flag_req = Some((r.volume_id, p.clone(), flag));
                                }
                            });
                        }
                    });
                });
            if let Some((vol, path, flag)) = flag_req {
                let r = hfs_case::Case::open(&self.path).and_then(|mut c| {
                    let ids = c.file_ids_by_path(vol, &[path])?;
                    if flag.is_empty() { c.bookmark_files(&ids, "Encryption", "possible encryption").map(|n| n as usize) } else { c.flag_files(&ids, &flag) }
                });
                match r {
                    Ok(_) => {
                        self.bookmarks_changed();
                        self.e_note = if flag.is_empty() { "bookmarked".to_string() } else { format!("flagged \"{flag}\"") };
                    }
                    Err(e) => self.e_note = format!("could not bookmark: {e}"),
                }
            }
            if let Some(i) = clicked {
                self.e_sel = Some(i);
            }
            if let Some((v, p)) = go {
                *switch_to = Some(Tab::Files);
                self.goto(&ui.ctx().clone(), v, &p);
            }
        });
    }

    // ---- Bookmarks ----

    /// The Quick Report dialog; the report is made on the spot (it only reads the case) into a new file.
    fn report_window(&mut self, ctx: &egui::Context) {
        let Some(d) = self.report.as_mut() else { return };
        let (mut make, mut close) = (false, false);
        let mut open_it: Option<PathBuf> = None;
        egui::Window::new("Quick Report").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
            ui.add(egui::TextEdit::singleline(&mut d.title).hint_text("title (default: the case name)").desired_width(420.0));
            ui.add(egui::TextEdit::multiline(&mut d.notes).hint_text("notes for the reader (optional)").desired_width(420.0).desired_rows(3));
            if !d.marks.is_empty() {
                let (n_on, n) = (d.marks.iter().filter(|m| m.on).count(), d.marks.len());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Bookmarks to include ({n_on} of {n})")).strong());
                    if ui.small_button("All").clicked() {
                        d.marks.iter_mut().for_each(|m| m.on = true);
                    }
                    if ui.small_button("None").clicked() {
                        d.marks.iter_mut().for_each(|m| m.on = false);
                    }
                    if ui.small_button("Flagged only").on_hover_text("Only bookmarks that carry a flag (Follow up, Relevant, ...)").clicked() {
                        d.marks.iter_mut().for_each(|m| m.on = !m.flag.is_empty());
                    }
                });
                egui::ScrollArea::vertical().max_height(240.0).id_salt("report_marks").show(ui, |ui| {
                    let mut i = 0;
                    while i < d.marks.len() {
                        let folder = d.marks[i].folder.clone();
                        let end = d.marks[i..].iter().position(|m| m.folder != folder).map_or(d.marks.len(), |p| i + p);
                        let on = d.marks[i..end].iter().filter(|m| m.on).count();
                        let mut all = on == end - i;
                        if ui.checkbox(&mut all, RichText::new(format!("{folder} ({on} of {})", end - i)).strong()).changed() {
                            d.marks[i..end].iter_mut().for_each(|m| m.on = all);
                        }
                        egui::CollapsingHeader::new("choose individual bookmarks").id_salt(("report_folder", &folder)).show(ui, |ui| {
                            for m in &mut d.marks[i..end] {
                                let text = if m.flag.is_empty() { m.label.clone() } else { format!("{}  [{}]", m.label, m.flag) };
                                ui.checkbox(&mut m.on, text);
                            }
                        });
                        i = end;
                    }
                });
            }
            ui.add_space(4.0);
            ui.checkbox(&mut d.opts.thumbnails, "Pictures: show bookmarked pictures as thumbnails (made from the evidence when the Gallery has none)");
            ui.checkbox(&mut d.opts.metadata, "Metadata of bookmarked files (when it has been read)");
            ui.checkbox(&mut d.opts.hash_hits, "Hash set matches");
            ui.checkbox(&mut d.opts.keywords, "Keyword searches");
            ui.checkbox(&mut d.opts.encryption, "Data that looks encrypted");
            ui.checkbox(&mut d.opts.carved, "Carved files");
            ui.checkbox(&mut d.opts.case_notes, "Case notes (the Case Notes text, with its hash of record and whether the file still matches it)");
            ui.checkbox(&mut d.opts.csv, "Also write a CSV of the bookmarks");
            ui.add_space(4.0);
            ui.label(RichText::new("Report formats").strong());
            ui.horizontal(|ui| {
                ui.checkbox(&mut d.opts.html, "HTML").on_hover_text("One self-contained web page (opens in any browser)");
                ui.checkbox(&mut d.opts.docx, "Word (DOCX)").on_hover_text("An editable Word document with the same content");
                ui.checkbox(&mut d.opts.pdf, "PDF").on_hover_text("Printed by Microsoft Edge or Google Chrome, which must be installed");
            });
            ui.horizontal(|ui| {
                ui.label("Audit log rows:");
                ui.add(egui::DragValue::new(&mut d.opts.log_rows).range(0..=5000));
            });
            ui.horizontal(|ui| {
                if ui.button("Report name and location...").clicked() {
                    if let Some(p) = rfd::FileDialog::new().set_title("Report name and location (the extension is set for each format)").set_file_name("report").save_file() {
                        d.dest = Some(p);
                    }
                }
                ui.label(RichText::new(d.dest.as_ref().map_or("(no name or location chosen yet)".to_string(), |p| p.display().to_string())).weak());
            });
            match &d.result {
                Some(Ok(files)) => {
                    for p in files {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("Written: {}", p.display())).color(GOOD));
                            if ui.small_button("Open").clicked() {
                                open_it = Some(p.clone());
                            }
                        });
                    }
                }
                Some(Err(e)) => {
                    ui.label(RichText::new(e).color(WARN));
                }
                None => {}
            }
            ui.horizontal(|ui| {
                make = ui.add_enabled(d.dest.is_some() && (d.opts.html || d.opts.docx || d.opts.pdf), egui::Button::new("Make report")).clicked();
                close = ui.button("Close").clicked();
            });
        });
        if make {
            let all = d.marks.iter().all(|m| m.on);
            let mut opts = d.opts.clone();
            opts.title = Some(d.title.clone());
            opts.notes = d.notes.clone();
            opts.bookmarks = (!all).then(|| d.marks.iter().filter(|m| m.on).map(|m| m.id).collect());
            let dest = d.dest.clone().expect("file chosen");
            d.result = Some(match hfs_case::Case::open(&self.path).and_then(|c| hfs_case::report::quick_report(&c, &dest, &opts)) {
                Ok(r) => Ok([Some(r.html), r.docx, r.pdf, r.csv].into_iter().flatten().collect::<Vec<_>>()),
                Err(e) => Err(format!("could not make the report: {e}")),
            });
        }
        if let Some(p) = open_it {
            let _ = hfs_case::no_window(std::process::Command::new("cmd").args(["/C", "start", ""]).arg(&p)).spawn();
        }
        if close {
            self.report = None;
        }
    }

    fn bookmarks_tab(&mut self, ui: &mut egui::Ui, switch_to: &mut Option<Tab>) {
        // Screenshot hook: HFS_GUI_WRAP=<column> wraps that column of the table.
        if let Some(c) = std::env::var("HFS_GUI_WRAP").ok().and_then(|v| v.parse::<usize>().ok()) {
            self.bookmarks_table.view.wrap = Some(c);
            self.bookmarks_wrap_init = true;
        }
        // The Item column wraps from the start, so a bookmark's contents can be read; the header menu still turns it off.
        if !self.bookmarks_wrap_init {
            self.bookmarks_wrap_init = true;
            self.bookmarks_table.view.wrap = Some(6);
        }
        let mut changed = false;
        egui::Panel::left("bm_folders").resizable(true).default_size(210.0).show(ui, |ui| {
            changed |= self.bm.folders_panel(ui, &self.path, &self.bookmarks);
        });
        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Double-click a bookmark to show the file, the moment in the Timeline, or the row in Artifacts.").weak());
                if ui.add_enabled(!self.bookmarks.is_empty(), egui::Button::new("Make hash set from bookmarked files...")).on_hover_text("A custom hash set of every bookmarked file, to match against other evidence").clicked() {
                    self.hs.open_make(HsSource::Bookmarks, "the bookmarked files".to_string(), false);
                }
                let n_mismatch = self.bookmarks.iter().filter(|b| b.flag.starts_with("Mismatch")).count();
                if n_mismatch > 0 && ui.button(format!("Remove signature-mismatch bookmarks ({n_mismatch})")).on_hover_text("Deletes the bookmarks the signature scan made on its own (RED/YELLOW) and clears the mismatch flag from any bookmark you made yourself. The MISMATCH status stays in the file list; nothing in the evidence changes.").clicked() {
                    match hfs_case::Case::open(&self.path).and_then(|mut c| c.remove_signature_mismatch_bookmarks()) {
                        Ok((d, c)) => {
                            self.bookmarks_changed();
                            self.view.bookmark_note = format!("{d} signature-mismatch bookmark(s) removed, {c} flag(s) cleared");
                        }
                        Err(e) => self.view.bookmark_note = format!("could not remove them: {e}"),
                    }
                }
                if ui.button("Quick Report...").on_hover_text("A report (HTML, Word and/or PDF) of the evidence, the bookmarks (with thumbnails and hashes), hash set matches, searches and the audit log").clicked() {
                    let marks = report_marks(&self.bookmarks);
                    self.report = Some(ReportDialog { title: String::new(), notes: String::new(), marks, opts: hfs_case::report::ReportOptions::default(), dest: None, result: None });
                }
            });
            self.report_window(ui.ctx());
            ui.separator();
            let shown = self.bm.shown(&self.bookmarks);
            let folders = crate::bookmarks_ui::folder_counts(&self.bookmarks);
            changed |= self.bm.toolbar(ui, &self.path, &self.bookmarks, &shown, &folders);
            ui.separator();
            let mut go = None;
            let mut focus = None;
            let mut clicked = None;
            let mut art_cat: Option<String> = None;
            let rows = &self.bookmarks;
            let zones = &self.zones;
            const HEAD: [&str; 7] = ["Flag", "Folder", "Comment", "Time (evidence zone)", "Kind", "Evidence", "Item"];
            {
                let text = |r: usize, c: usize| -> String {
                    let b = &rows[shown[r]];
                    match c {
                        0 => b.flag.clone(),
                        1 => b.folder.clone(),
                        2 => b.comment.clone(),
                        3 => b.time.map(|t| b.volume_id.map_or_else(|| fmt::time(Some(t)), |v| when(zones, v, Some(t)))).unwrap_or_default(),
                        4 => if !b.kind.is_empty() { format!("{}: {}", b.category, b.source) } else { "File".to_string() },
                        5 => b.evidence.clone().unwrap_or_default(),
                        _ => if !b.kind.is_empty() { b.name.clone() } else { b.path.clone().unwrap_or_default() },
                    }
                };
                let key = |r: usize, c: usize| if c == 3 { Key::num(rows[shown[r]].time.map(|t| t as f64)) } else { Key::text(&text(r, c)) };
                self.bookmarks_table.update(shown.len(), &text, &key, None);
                self.bookmarks_table.status(ui, shown.len(), "bookmarks", &HEAD, &text);
            }
            let multi = &self.bm.multi;
            let wrap = self.bookmarks_table.view.wrap;
            let wrap_w = &self.bookmarks_wrap_w;
            let painter = ui.painter().clone();
            let TableState { view, visible, .. } = &mut self.bookmarks_table;
            let specs = [
                Column::initial(100.0).at_least(50.0).clip(true),
                Column::initial(120.0).at_least(60.0).clip(true),
                Column::initial(300.0).at_least(60.0).clip(true),
                Column::initial(150.0).at_least(60.0).clip(true),
                Column::initial(180.0).at_least(60.0).clip(true),
                Column::initial(100.0).at_least(60.0).clip(true),
                Column::remainder().at_least(100.0).clip(true),
            ];
            let shown_cols = view.shown();
            let table = TableBuilder::new(ui).striped(true).resizable(true).sense(egui::Sense::click());
            view.add_columns(table, &specs)
                .header(22.0, |mut h| view.header_cells(&mut h, &HEAD))
                .body(|body| {
                    let heights: Vec<f32> = if let Some(c) = wrap {
                        visible.iter().map(|&p| {
                            let b = &rows[shown[p]];
                            let t = match c { 0 => b.flag.clone(), 1 => b.folder.clone(), 2 => b.comment.clone(), 4 => if !b.kind.is_empty() { format!("{}: {}", b.category, b.source) } else { "File".to_string() }, 5 => b.evidence.clone().unwrap_or_default(), 6 => item_text(b), _ => String::new() };
                            crate::columns::wrapped_height(&painter, &t, wrap_w.get(), 22.0)
                        }).collect()
                    } else {
                        Vec::new()
                    };
                    let mut draw = |mut row: egui_extras::TableRow<'_, '_>| {
                        let pos = visible[row.index()];
                        let b = &rows[shown[pos]];
                        row.set_selected(multi.contains(pos));
                        let when_text = b.time.map(|t| b.volume_id.map_or_else(|| fmt::time(Some(t)), |v| when(zones, v, Some(t)))).unwrap_or_default();
                        let mut cells = crate::columns::Cells::new();
                        cells.col(|ui| crate::flagui::cell(ui, &b.flag));
                        cells.col(|ui| {
                            if wrap == Some(1) { wrap_w.set(ui.available_width()); ui.add(egui::Label::new(&b.folder).wrap()); } else { ui.label(&b.folder); }
                        });
                        cells.col(|ui| {
                            if wrap == Some(2) { wrap_w.set(ui.available_width()); ui.add(egui::Label::new(&b.comment).wrap()); } else { ui.label(&b.comment); }
                        });
                        cells.col(|ui| {
                            ui.label(when_text);
                        });
                        cells.col(|ui| {
                            let t = if !b.kind.is_empty() { format!("{}: {}", b.category, b.source) } else { "File".to_string() };
                            if wrap == Some(4) { wrap_w.set(ui.available_width()); ui.add(egui::Label::new(t).wrap()); } else { ui.label(t); }
                        });
                        cells.col(|ui| {
                            let t = b.evidence.as_deref().unwrap_or("");
                            if wrap == Some(5) { wrap_w.set(ui.available_width()); ui.add(egui::Label::new(t).wrap()); } else { ui.label(t); }
                        });
                        cells.col(|ui| {
                            let l = if wrap == Some(6) {
                                wrap_w.set(ui.available_width());
                                ui.add(egui::Label::new(item_text(b)).wrap())
                            } else {
                                ui.label(if !b.kind.is_empty() { b.name.as_str() } else { b.path.as_deref().unwrap_or("") })
                            };
                            if !b.excerpt.is_empty() {
                                l.on_hover_text(format!("{}: {}", b.what, b.excerpt));
                            } else if !b.detail.is_empty() {
                                l.on_hover_text(&b.detail);
                            }
                        });
                        cells.flush(&mut row, &shown_cols);
                        let resp = row.response();
                        if resp.clicked() {
                            clicked = Some(pos);
                        }
                        if resp.double_clicked() {
                            if let Some(t) = b.time {
                                // A bookmarked timeline row: open the timeline at that moment.
                                focus = Some((t, b.kind.clone(), b.category.clone(), b.source.clone(), b.name.clone()));
                            } else if b.kind == "artifact" {
                                // An artifact without a time is not on the timeline: show it in the Artifacts tab.
                                art_cat = Some(b.source.clone());
                            } else if let (Some(v), Some(p)) = (b.volume_id, &b.path) {
                                go = Some((v, p.clone()));
                            }
                        }
                    };
                    if wrap.is_some() {
                        body.heterogeneous_rows(heights.into_iter(), &mut draw);
                    } else {
                        body.rows(22.0, visible.len(), &mut draw);
                    }
                });
            if let Some(pos) = clicked {
                let m = ui.input(|i| i.modifiers);
                self.bm.multi.click(pos, &self.bookmarks_table.visible, m.shift, m.command);
                self.bm.load_comment(&self.bookmarks, &shown);
            }
            if let Some(cat) = art_cat {
                self.art.set_category(cat);
                *switch_to = Some(Tab::Artifacts);
            }
            if let Some((t, kind, category, source, name)) = focus {
                self.tl.focus_time(t, &kind, &category, &source, &name);
                *switch_to = Some(Tab::Timeline);
            }
            if let Some((v, p)) = go {
                self.goto(&ui.ctx().clone(), v, &p);
                *switch_to = Some(Tab::Files);
            }
        });
        if changed {
            self.bookmarks_changed();
        }
    }

    // ---- SQL ----

    fn run_sql(&mut self) {
        self.sql_result = Some(data::sql(&self.path, &self.sql_text, SQL_LIMIT));
        // A new result has its own columns: start with no sort and no filters.
        let columns = self.sql_result.as_ref().and_then(|r| r.as_ref().ok()).map_or(0, |(c, _)| c.len());
        self.sql_table = TableState::new(columns, None);
    }

    fn sql_tab(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("sqlin").resizable(true).default_size(110.0).show(ui, |ui| {
            let editor = ui.add(egui::TextEdit::multiline(&mut self.sql_text).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).desired_rows(4).hint_text("SELECT ... (read-only; tables: evidence, volumes, files, streams, hashes, usn, bookmarks, log)"));
            let ctrl_enter = editor.has_focus() && ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::Enter));
            ui.horizontal(|ui| {
                if ui.button("Run (Ctrl+Enter)").clicked() || ctrl_enter {
                    self.run_sql();
                }
                if let Some(Ok((_, rows))) = &self.sql_result {
                    ui.label(RichText::new(format!("{} rows{}", fmt::thousands(rows.len() as u64), if rows.len() >= SQL_LIMIT { " (limit reached)" } else { "" })).weak());
                }
            });
        });
        egui::CentralPanel::default().show(ui, |ui| match &self.sql_result {
            None => {
                ui.label("Run a query.");
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(WARN));
            }
            Some(Ok((cols, rows))) => {
                {
                    // Cells are text; a column of numbers sorts and compares as numbers.
                    let text = |r: usize, c: usize| rows[r].get(c).cloned().unwrap_or_default();
                    let key = |r: usize, c: usize| Key::auto(rows[r].get(c).map_or("", String::as_str));
                    self.sql_table.update(rows.len(), &text, &key, None);
                    let headers: Vec<&str> = cols.iter().map(String::as_str).collect();
                    self.sql_table.status(ui, rows.len(), "query", &headers, &text);
                }
                let TableState { view, visible, .. } = &mut self.sql_table;
                let table = TableBuilder::new(ui).striped(true).resizable(true).max_scroll_height(f32::INFINITY);
                let specs: Vec<Column> = cols.iter().map(|_| Column::initial(150.0).at_least(40.0).clip(true)).collect();
                let shown_cols = view.shown();
                let titles: Vec<&str> = cols.iter().map(String::as_str).collect();
                view.add_columns(table, &specs)
                    .header(22.0, |mut h| view.header_cells(&mut h, &titles))
                    .body(|body| {
                        body.rows(20.0, visible.len(), |mut row| {
                            let mut cells = crate::columns::Cells::new();
                            for cell in &rows[visible[row.index()]] {
                                cells.col(move |ui| {
                                    ui.label(cell);
                                });
                            }
                            cells.flush(&mut row, &shown_cols);
                        });
                    });
            }
        });
    }
}

/// A selection of text in the Text pane: where it is in the file (bytes) and what it says.
#[derive(Clone)]
struct TextSel {
    file_id: i64,
    offset: usize,
    length: usize,
    text: String,
}

fn tree_id(vol: i64, folder: &str) -> egui::Id {
    egui::Id::unique(("tree", vol, folder.to_lowercase()))
}

/// Expand a folder in the tree.
fn set_open(ctx: &egui::Context, vol: i64, folder: &str) {
    let mut state = egui::collapsing_header::CollapsingState::load_with_default_open(ctx, tree_id(vol, folder), folder.is_empty());
    state.set_open(true);
    state.store(ctx);
}

/// What the Item column shows when it wraps: the item's name or path, then the bookmarked text (a selection or a
/// metadata excerpt) or the row's details underneath, so the contents can be read without hovering.
fn item_text(b: &BookmarkItem) -> String {
    let head = if !b.kind.is_empty() { b.name.clone() } else { b.path.clone().unwrap_or_default() };
    let body = if !b.excerpt.is_empty() { b.excerpt.as_str() } else { b.detail.as_str() };
    if body.is_empty() {
        head
    } else {
        format!("{head}
{body}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: i64, size: u64, is_dir: bool) -> FileRow {
        FileRow { id, volume_id: 1, record: id as u64, name: format!("f{id}"), path: format!("f{id}"), is_dir, deleted: false, size, created: None, modified: None, accessed: None, mft_modified: None, status: None, sig_type: None, md5: None, sha256: None, entropy: None, known: None, av: None, av_sig: None, zone: None, recycled: None }
    }

    #[test]
    fn the_footer_counts_shown_highlighted_and_checked_rows_and_their_sizes() {
        let list = vec![row(1, 100, false), row(2, 50, false), row(3, 0, true), row(4, 1000, false)];
        // Rows 1, 2 and 3 pass the filters; row 4 does not.
        let visible = [0usize, 1, 2];
        let highlighted: BTreeSet<i64> = [2, 4].into_iter().collect();
        let checked: HashMap<i64, String> = [(1, String::new()), (4, "red".to_string())].into_iter().collect();
        let st = footer_stats(&list, &visible, &highlighted, &checked);
        assert_eq!(st, FooterStats { shown: 3, total: 4, shown_bytes: 150, highlighted: 1, checked: 1, checked_bytes: 100 });
        assert_eq!(footer_stats(&[], &[], &BTreeSet::new(), &HashMap::new()), FooterStats::default());
        // A stale visible index (the list was swapped a frame ago) must not panic.
        assert_eq!(footer_stats(&[], &[3], &BTreeSet::new(), &HashMap::new()).shown_bytes, 0);
    }
}
