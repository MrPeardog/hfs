//! Triage: one action that goes through a Windows volume of the case, makes sure its registry artifacts and event
//! logs have been read, and writes ready-made views of them (what ran, who logged on, what persists, what looks
//! wrong) as CSV files in a run folder of the Tool Results tab, plus a `01-findings.csv` of things worth looking at
//! first. Everything comes from the case's own parsers (`artifacts`, `events`, the file listing and the change
//! journal); nothing is copied out of the image and no other program is run.
//!
//! Run folder: `<case file>.hfsout/eztools/<UTC time>-HFS-Triage/{out,log.txt,run.json}` (the layout the Tool Results
//! tab reads). A step that HFS cannot do yet is listed in `00-triage-summary.csv` as "not yet", not left out.
//!
//! Findings are pointers for the examiner, not conclusions: each says what rule raised it and where to look.

use std::collections::BTreeMap;
use std::path::PathBuf;

use hfs_fs::time::format_utc;
use rusqlite::{types::ValueRef, ToSql};
use serde_json::json;

use crate::casetype::{self, CaseType};
use crate::eztools::{sha256_file, Output};
use crate::ops::{check_cancel, pick_volume, Progress};
use crate::{other, Case, Error, Result};

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub evidence_id: i64,
    pub part: Option<usize>,
    /// Read the registry artifacts and the event logs again even if the case already holds them.
    pub refresh: bool,
    /// The case types to target (empty = General). `None`: the types chosen for the case (`casetype::selected`).
    /// A type only adds findings and changes their order; it never removes one.
    pub case_types: Option<Vec<CaseType>>,
}

#[derive(Debug, Clone)]
pub struct Step {
    pub group: String,
    pub name: String,
    /// done | nothing found | not yet | skipped
    pub status: String,
    pub rows: usize,
    pub file: String,
    pub note: String,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub folder: PathBuf,
    pub steps: Vec<Step>,
    pub findings: usize,
    pub high: usize,
    pub medium: usize,
    pub outputs: Vec<Output>,
    pub seconds: f64,
    /// The case types this run targeted (empty = General), and how many findings are marked Targeted.
    pub case_types: Vec<CaseType>,
    pub targeted: usize,
}

/// One thing worth a look.
#[derive(Debug, Clone)]
struct Finding {
    severity: &'static str,
    area: &'static str,
    time: String,
    what: String,
    detail: String,
    source: &'static str,
    target: Target,
}

/// Where a finding points: the stored row (or file) to open. `kind` is "event", "artifact", "file" or "" (no row: the
/// `source` label names the nearest list). `id` is the row id in the case database (events.id / artifacts.id).
#[derive(Debug, Clone, Default)]
pub struct Target {
    pub kind: &'static str,
    pub id: i64,
    pub volume: i64,
    pub path: String,
}

/// CSV headers of the link-target columns written at the end of 01-findings.csv.
pub const TARGET_COLUMNS: [&str; 4] = ["Target kind", "Target id", "Volume", "Target path"];

impl Target {
    fn event(id: i64, volume: i64) -> Self {
        Target { kind: "event", id, volume, path: String::new() }
    }
    fn artifact(id: i64, volume: i64) -> Self {
        Target { kind: "artifact", id, volume, path: String::new() }
    }
    fn file(volume: i64, path: &str) -> Self {
        Target { kind: "file", id: 0, volume, path: path.trim_start_matches('/').to_string() }
    }
}

fn sev_rank(s: &str) -> u8 {
    match s {
        "High" => 0,
        "Medium" => 1,
        _ => 2,
    }
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub(crate) fn csv_row(fields: &[String]) -> String {
    let mut s = fields.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(",");
    s.push_str("\r\n");
    s
}

/// The value of `key=` in an event's `name=value; name=value` data text.
fn kv(data: &str, key: &str) -> String {
    let prefix = format!("{key}=");
    data.split("; ").find_map(|p| p.strip_prefix(prefix.as_str()).map(str::to_string)).unwrap_or_default()
}

fn one_line(s: &str, max: usize) -> String {
    let t: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.chars().count() > max {
        format!("{}...", t.chars().take(max).collect::<String>())
    } else {
        t
    }
}

/// Which group of the triage list an artifact category belongs to.
fn group_of(category: &str) -> &'static str {
    let c = category.to_lowercase();
    if c.contains("execution") || c.contains("shimcache") || c.contains("amcache") || c.contains("prefetch") {
        "Evidence of execution"
    } else if c.starts_with("web ") {
        "Web activity"
    } else if c.contains("cloud storage") {
        "Cloud storage"
    } else if c.contains("ntfs log") {
        "File system metadata"
    } else if c.contains("autorun") || c.contains("service") || c.contains("scheduled task") {
        "Persistence"
    } else if c.contains("shell") || c.contains("mru") || c.contains("jump") || c.contains("lnk") || c.contains("recycle") || c.contains("timeline") || c.contains("thumbnail") {
        "User and file activity"
    } else {
        "System and registry"
    }
}

struct Ctx<'a> {
    case: &'a Case,
    out: PathBuf,
    volume_id: i64,
    tz: String,
    steps: Vec<Step>,
    /// Strong $SI/$FN candidates found by the timestamp check (for the findings).
    stomp: Vec<crate::timestomp::Candidate>,
}

impl Ctx<'_> {
    /// Write the result of a query as a CSV (header from the column names); returns the number of rows. A query
    /// with no rows writes no file.
    fn export(&self, sql: &str, args: &[&dyn ToSql], file: &str) -> Result<usize> {
        let mut st = self.case.conn.prepare(sql)?;
        let names: Vec<String> = st.column_names().iter().map(|s| s.to_string()).collect();
        let mut text = csv_row(&names);
        let mut n = 0usize;
        let mut rows = st.query(args)?;
        while let Some(r) = rows.next()? {
            let mut cells = Vec::with_capacity(names.len());
            for i in 0..names.len() {
                cells.push(match r.get_ref(i)? {
                    ValueRef::Null => String::new(),
                    ValueRef::Integer(v) => v.to_string(),
                    ValueRef::Real(v) => v.to_string(),
                    ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                    ValueRef::Blob(_) => "(binary)".to_string(),
                });
            }
            text.push_str(&csv_row(&cells));
            n += 1;
        }
        if n > 0 {
            std::fs::write(self.out.join(file), text)?;
        }
        Ok(n)
    }

    fn step(&mut self, group: &str, name: &str, file: &str, rows: usize, note: &str) {
        let status = if rows > 0 { "done" } else { "nothing found" };
        self.steps.push(Step { group: group.into(), name: name.into(), status: status.into(), rows, file: if rows > 0 { file.into() } else { String::new() }, note: note.into() });
    }

    fn not_yet(&mut self, group: &str, name: &str, note: &str) {
        self.steps.push(Step { group: group.into(), name: name.into(), status: "not yet".into(), rows: 0, file: String::new(), note: note.into() });
    }

    /// Events of this volume matching a SQL condition over `provider`, `event_id`, `data`, `summary`:
    /// (unix time, local time, event id, summary, data, row id in the events table).
    fn events(&self, cond: &str, limit: usize) -> Result<Vec<(i64, String, i64, String, String, i64)>> {
        let sql = format!(
            "SELECT COALESCE(e.time, 0), COALESCE(hfs_local_time(e.time, ?2), ''), e.event_id, COALESCE(e.summary, ''), COALESCE(e.data, ''), e.id \
             FROM events e JOIN event_logs l ON l.id = e.log_id WHERE l.volume_id = ?1 AND ({cond}) ORDER BY e.time LIMIT {limit}"
        );
        let mut st = self.case.conn.prepare(&sql)?;
        let rows = st.query_map(rusqlite::params![self.volume_id, self.tz], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

const SEC: &str = "Microsoft-Windows-Security-Auditing";

/// Event views: preset name, file, group.
const EVENT_VIEWS: &[(&str, &str, &str)] = &[
    ("logons", "30-events-logons.csv", "System and security logs"),
    ("failed-logons", "31-events-failed-logons.csv", "System and security logs"),
    ("accounts", "32-events-account-changes.csv", "System and security logs"),
    ("rdp", "33-events-remote-desktop.csv", "System and security logs"),
    ("services", "34-events-services.csv", "Persistence"),
    ("tasks", "35-events-scheduled-tasks.csv", "Persistence"),
    ("powershell", "36-events-powershell.csv", "System and security logs"),
    ("processes", "37-events-process-creation.csv", "Evidence of execution"),
    ("cleared", "38-events-logs-cleared.csv", "System and security logs"),
    ("defender", "39-events-defender.csv", "System and security logs"),
    ("usb", "40-events-usb.csv", "User and file activity"),
];

/// Places a user can run or drop programs from without administrator rights.
const WRITABLE_PLACES: &[&str] = &["/appdata/", "/temp/", "/users/public/", "/programdata/", "/downloads/", "/$recycle.bin/"];

/// SQL: does the text of `col` (paths with `/` or `\`) point into one of the user-writable places?
fn writable_condition(col: &str) -> String {
    WRITABLE_PLACES.iter().map(|p| format!("'/' || replace(lower({col}), char(92), '/') LIKE '%{p}%'")).collect::<Vec<_>>().join(" OR ")
}

/// SQL: task details that name a script host or a download-and-run pattern.
const TASK_RISKY: &str = "(lower(detail) LIKE '%powershell%' OR lower(detail) LIKE '%wscript%' OR lower(detail) LIKE '%cscript%' OR lower(detail) LIKE '%mshta%' OR lower(detail) LIKE '%rundll32%' OR lower(detail) LIKE '%regsvr32%' OR lower(detail) LIKE '%cmd.exe /c%' OR lower(detail) LIKE '%http:%' OR lower(detail) LIKE '%https:%' OR lower(detail) LIKE '%; hidden%' OR instr(lower(detail), '%localappdata%') > 0 OR instr(lower(detail), '%appdata%') > 0 OR instr(lower(detail), '%temp%') > 0 OR instr(lower(detail), '%programdata%') > 0)";

/// Run the triage on one volume. Reads the artifacts and events first when the case does not hold them yet.
pub fn run(case: &mut Case, o: &Options, progress: &mut dyn FnMut(Progress<'_>)) -> Result<Report> {
    let started = std::time::Instant::now();
    let row = case.evidence_by_id(o.evidence_id)?;
    let vol = pick_volume(case, o.evidence_id, o.part)?;
    let files: i64 = case.conn.query_row("SELECT COUNT(*) FROM files WHERE volume_id = ?", [vol.id], |r| r.get(0))?;
    if files == 0 {
        return other(format!("evidence {} partition {} has no file listing yet: load it (browse or Reload on the Evidence tab) first", o.evidence_id, vol.idx));
    }
    case.log("triage-start", &format!("evidence {} partition {}{}", o.evidence_id, vol.idx, if o.refresh { " (artifacts and events read again)" } else { "" }))?;

    let outcome = (|| -> Result<Report> {
        let targets = [(o.evidence_id, vol.idx)];
        let have_art: i64 = case.conn.query_row("SELECT COUNT(*) FROM artifact_runs WHERE volume_id = ?", [vol.id], |r| r.get(0))?;
        if o.refresh || have_art == 0 {
            progress(Progress::Note("Triage: reading registry artifacts..."));
            crate::artifacts::collect(case, &targets, progress)?;
        }
        check_cancel().map_err(Error::Io)?;
        let have_ev: i64 = case.conn.query_row("SELECT COUNT(*) FROM event_logs WHERE volume_id = ?", [vol.id], |r| r.get(0))?;
        if o.refresh || have_ev == 0 {
            progress(Progress::Note("Triage: reading event logs..."));
            crate::events::collect(case, &targets, &crate::events::EventsOptions::default(), progress)?;
        }
        check_cancel().map_err(Error::Io)?;

        let stamp = format_utc(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)).replace([' ', ':'], "-");
        let mut dir_name = case.path().file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "case".into());
        dir_name.push_str(".hfsout");
        let folder = std::path::absolute(case.path())?.with_file_name(dir_name).join("eztools").join(format!("{stamp}-HFS-Triage-{}-p{}", o.evidence_id, vol.idx));
        let out = folder.join("out");
        std::fs::create_dir_all(&out)?;

        let mut cx = Ctx { case, out: out.clone(), volume_id: vol.id, tz: row.tz.clone(), steps: Vec::new(), stomp: Vec::new() };
        let vid = vol.id;
        let tz = row.tz.clone();

        // ---- registry and file-based artifacts, one CSV per category ----
        progress(Progress::Note("Triage: artifacts..."));
        let cats: Vec<String> = {
            let mut st = cx.case.conn.prepare("SELECT DISTINCT category FROM artifacts WHERE volume_id = ? ORDER BY category")?;
            let v = st.query_map([vid], |r| r.get(0))?.collect::<std::result::Result<Vec<String>, _>>()?;
            v
        };
        for (i, c) in cats.iter().enumerate() {
            let file = format!("{:02}-artifacts-{}.csv", 10 + i.min(19), crate::export::safe_component(&c.to_lowercase().replace(' ', "-")));
            let n = cx.export(
                "SELECT category AS Category, name AS Name, detail AS Detail, COALESCE(hfs_local_time(time, ?2), '') AS Time, time_note AS \"Time is\", user AS User, source AS Source \
                 FROM artifacts WHERE volume_id = ?1 AND category = ?3 ORDER BY time DESC, name",
                &[&vid, &tz, c],
                &file,
            )?;
            cx.step(group_of(c), &format!("Artifacts: {c}"), &file, n, "");
        }
        if cats.is_empty() {
            cx.not_yet("System and registry", "Registry artifacts", "no registry hives or artifact files were found on this volume (not a Windows system volume?)");
        }
        check_cancel().map_err(Error::Io)?;

        // ---- event log views ----
        progress(Progress::Note("Triage: event logs..."));
        for (preset, file, group) in EVENT_VIEWS {
            let Some(p) = crate::events::preset(preset) else { continue };
            let sql = format!(
                "SELECT time AS Time, log AS Log, event_id AS \"Event ID\", level AS Level, provider AS Provider, computer AS Computer, user_sid AS \"User SID\", summary AS Summary, data AS Data \
                 FROM event_rows WHERE volume_id = ?1 AND {} ORDER BY time",
                p.condition()
            );
            let n = cx.export(&sql, &[&vid], file)?;
            cx.step(group, &format!("Events: {} ({})", preset, p.about), file, n, "");
        }
        check_cancel().map_err(Error::Io)?;

        // ---- file system ----
        progress(Progress::Note("Triage: file system..."));
        let n = cx.export(
            &format!(
                "SELECT path AS Path, size AS Size, COALESCE(hfs_local_time(created, ?2), '') AS Created, COALESCE(hfs_local_time(modified, ?2), '') AS Modified, \
                 CASE deleted WHEN 1 THEN 'deleted' ELSE '' END AS Deleted FROM files \
                 WHERE volume_id = ?1 AND is_dir = 0 AND (lower(name) LIKE '%.exe' OR lower(name) LIKE '%.dll' OR lower(name) LIKE '%.sys' OR lower(name) LIKE '%.scr' \
                 OR lower(name) LIKE '%.ps1' OR lower(name) LIKE '%.bat' OR lower(name) LIKE '%.cmd' OR lower(name) LIKE '%.vbs' OR lower(name) LIKE '%.js' OR lower(name) LIKE '%.hta' OR lower(name) LIKE '%.lnk') \
                 AND ({}) ORDER BY created DESC LIMIT 20000",
                writable_condition("path")
            ),
            &[&vid, &tz],
            "50-files-programs-in-user-writable-places.csv",
        )?;
        cx.step("File system metadata", "Programs and scripts in user-writable places (AppData, Temp, Public, ProgramData, Downloads, Recycle Bin)", "50-files-programs-in-user-writable-places.csv", n, "by name, newest first; deleted entries included");

        let usn_rows: i64 = cx.case.conn.query_row("SELECT COUNT(*) FROM usn WHERE volume_id = ?", [vid], |r| r.get(0))?;
        if usn_rows == 0 {
            cx.not_yet("File system metadata", "Change journal bursts (mass delete / rename)", "the change journal ($UsnJrnl) has not been loaded for this volume: Process > Load change journal, then run the triage again");
        } else {
            let n = cx.export(
                "SELECT hfs_local_time((time / 60) * 60, ?2) AS Minute, SUM(reasons LIKE '%FILE_DELETE%') AS Deletes, SUM(reasons LIKE '%RENAME_NEW_NAME%') AS Renames, \
                 SUM(reasons LIKE '%FILE_CREATE%') AS Creates, COUNT(*) AS Records FROM usn WHERE volume_id = ?1 AND time IS NOT NULL \
                 GROUP BY time / 60 HAVING Deletes >= 50 OR Renames >= 50 ORDER BY Deletes + Renames DESC LIMIT 500",
                &[&vid, &tz],
                "51-usn-bursts.csv",
            )?;
            cx.step("File system metadata", "Change journal bursts: minutes with 50 or more deletions or renames", "51-usn-bursts.csv", n, &format!("{usn_rows} journal records read"));
        }
        {
            use crate::timestomp::{analyze, Class};
            progress(Progress::Note("Triage: comparing $STANDARD_INFORMATION and $FILE_NAME times (reads the whole MFT)..."));
            match analyze(cx.case, o.evidence_id, Some(vol.idx)) {
                Ok(list) => {
                    let strong = list.iter().filter(|c| c.class == Class::Strong).count();
                    let batch = list.iter().filter(|c| c.class == Class::Batch).count();
                    let weak = list.len() - strong - batch;
                    let mut text = csv_row(&["Candidate", "Path", "Deleted", "Why", "$SI created (UTC)", "$FN created (UTC)", "$SI modified (UTC)", "$FN modified (UTC)", "MFT record"].map(String::from));
                    // Strong and batch rows are all written; the weak ones (mostly copied/installed files) are capped.
                    let weak_cap: usize = std::env::var("HFS_TRIAGE_WEAK_ROWS").ok().and_then(|v| v.parse().ok()).unwrap_or(5_000);
                    let mut weak_written = 0usize;
                    for c in list.iter().filter(|c| c.class != Class::Weak || { weak_written += 1; weak_written <= weak_cap }) {
                        text.push_str(&csv_row(&[
                            match c.class { Class::Strong => "Strong", Class::Batch => "Batch", Class::Weak => "Weak" }.to_string(),
                            c.path.clone(),
                            if c.deleted { "yes".into() } else { String::new() },
                            c.reason.clone(),
                            c.si_created.clone(),
                            c.fn_created.clone(),
                            c.si_modified.clone(),
                            c.fn_modified.clone(),
                            c.record.to_string(),
                        ]));
                    }
                    if !list.is_empty() {
                        std::fs::write(cx.out.join("52-timestamp-candidates.csv"), text)?;
                    }
                    cx.step("File system metadata", "$STANDARD_INFORMATION vs $FILE_NAME times: candidates for changed time stamps", "52-timestamp-candidates.csv", list.len(), &format!("{strong} strong, {batch} batch (installer-style, 3+ in one second), {weak} weak; a pointer only: copied, moved or extracted files can look the same; the CSV holds all strong and batch rows and the first 5,000 weak ones"));
                    cx.stomp = list.into_iter().filter(|c| c.class == Class::Strong).collect();
                }
                Err(e) => cx.not_yet("File system metadata", "$STANDARD_INFORMATION vs $FILE_NAME times (timestamp tampering)", &format!("not run: {e}")),
            }
        }
        // $LogFile: read with the other artifacts (category "NTFS log"); the CSV is written with them.
        {
            let n: i64 = cx.case.conn.query_row("SELECT COUNT(*) FROM artifacts WHERE volume_id = ?1 AND category = 'NTFS log'", [vid], |r| r.get(0)).unwrap_or(0);
            if n == 0 {
                cx.step("File system metadata", "$LogFile transaction log", "", 0, "no $LogFile events (not an NTFS volume, or the log could not be read; see the notes of the artifact run)");
            }
        }

        // ---- where the other artifacts are (parsers still to come) ----
        let n = inventory(&cx, "60-artifact-locations.csv")?;
        cx.step("Other artifacts", "Where Amcache, scheduled tasks, startup folders, browser databases and cloud-sync data are on the volume", "60-artifact-locations.csv", n, "file locations and times only; Prefetch is read in full (the Execution CSV); the other content parsers are listed below");
        cx.not_yet("Web activity", "Browser cookies, saved logins, form history, cache, deleted history records", "only visits, downloads and search terms of Chrome, Edge (and other Chromium browsers), Firefox, and the history of Internet Explorer / legacy Edge (WebCacheV01.dat) are read");
        cx.not_yet("Cloud storage", "Cloud file lists: OneDrive sync database (.dat), Dropbox filecache.dbx (encrypted), OneDrive ODL logs", "not read; accounts, sync folders and logs' date range are in the Cloud storage CSV, and the Google Drive / Backup and Sync readers are untested on real data (no sample)");

        // ---- internet history, divided by user and browser ----
        {
            let summary = crate::history::by_user(cx.case, vid)?;
            if !summary.is_empty() {
                let when = |t: Option<i64>| -> String {
                    match t {
                        Some(u) => cx.case.conn.query_row("SELECT COALESCE(hfs_local_time(?1, ?2), '')", rusqlite::params![u, tz], |r| r.get(0)).unwrap_or_default(),
                        None => String::new(),
                    }
                };
                let mut text = csv_row(&["User", "Browser", "Page visits", "Downloads", "Searches", "First seen", "Last seen", "File"].map(String::from));
                let mut files = 0usize;
                let mut total = 0usize;
                for s in &summary {
                    let file = format!("71-history-{}-{}.csv", crate::history::file_safe(&s.user), crate::history::file_safe(&s.browser));
                    let n = cx.export(
                        &format!(
                            "SELECT COALESCE(hfs_local_time(time, ?2), '') AS Time, CASE category WHEN 'Web history' THEN 'Visit' WHEN 'Web download' THEN 'Download' ELSE 'Search' END AS Type, \
                             name AS \"URL or item\", detail AS Detail, source AS Source FROM artifacts WHERE volume_id = ?1 AND category IN ('Web history', 'Web download', 'Web search') \
                             AND COALESCE(user, '') = ?3 AND {} = ?4 ORDER BY time, id",
                            crate::history::BROWSER_SQL
                        ),
                        &[&vid, &tz, &s.user, &s.browser],
                        &file,
                    )?;
                    total += n;
                    files += usize::from(n > 0);
                    text.push_str(&csv_row(&[s.user.clone(), s.browser.clone(), s.visits.to_string(), s.downloads.to_string(), s.searches.to_string(), when(s.first), when(s.last), file]));
                }
                std::fs::write(out.join("70-internet-history-by-user.csv"), text)?;
                cx.step("Web activity", "Internet history by user: one file per user and browser", "70-internet-history-by-user.csv", summary.len(), &format!("{total} rows in {files} file(s) named 71-history-USER-BROWSER.csv; Chrome, Edge, Brave, Opera, Vivaldi, Firefox, Internet Explorer / legacy Edge"));
            } else {
                cx.step("Web activity", "Internet history by user: one file per user and browser", "", 0, "no browser history found for any user");
            }
        }

        // ---- findings ----
        progress(Progress::Note("Triage: looking for things worth a look..."));
        let case_types: Vec<CaseType> = match &o.case_types {
            Some(t) => t.clone(),
            None => casetype::selected(cx.case)?,
        };
        let mut findings = findings(&cx)?;
        // A case type adds findings for the evidence typical of it; every general finding stays.
        if !case_types.is_empty() {
            progress(Progress::Note("Triage: looking for evidence typical of the case type..."));
            for t in casetype::targeted_findings(cx.case, Some(cx.volume_id), &case_types)? {
                findings.push(Finding { severity: t.severity, area: t.area, time: String::new(), what: t.what, detail: t.detail, source: t.source, target: Target::default() });
            }
        }
        findings.sort_by(|a, b| a.time.cmp(&b.time));
        let mut findings = collapse(findings);
        let targeted_of = |f: &Finding| casetype::is_targeted(&case_types, f.area, &format!("{} {}", f.what, f.detail), f.source);
        // General order: severity, then time. Targeted order: severity, targeted first, then time.
        findings.sort_by(|a, b| sev_rank(a.severity).cmp(&sev_rank(b.severity)).then_with(|| a.time.cmp(&b.time)));
        let general_order = findings.clone();
        findings.sort_by_cached_key(|f| (sev_rank(f.severity), !targeted_of(f), f.time.clone()));
        let write_findings = |rows: &[Finding], file: &str| -> Result<()> {
            let mut head = vec!["Severity", "Area", "Time", "Finding", "Detail", "Where to look"];
            if !case_types.is_empty() {
                head.push("Relevance");
            }
            // Trailing columns, always last: where the finding points (old readers ignore them).
            head.extend(TARGET_COLUMNS);
            let mut text = csv_row(&head.into_iter().map(String::from).collect::<Vec<_>>());
            for f in rows {
                let mut cells = vec![f.severity.to_string(), f.area.to_string(), f.time.clone(), f.what.clone(), f.detail.clone(), f.source.to_string()];
                if !case_types.is_empty() {
                    cells.push(if targeted_of(f) { "Targeted" } else { "General" }.to_string());
                }
                cells.extend([f.target.kind.to_string(), if f.target.id > 0 { f.target.id.to_string() } else { String::new() }, if f.target.volume > 0 { f.target.volume.to_string() } else { String::new() }, f.target.path.clone()]);
                text.push_str(&csv_row(&cells));
            }
            std::fs::write(out.join(file), text)?;
            Ok(())
        };
        write_findings(&findings, "01-findings.csv")?;
        let targeted = if case_types.is_empty() { 0 } else { findings.iter().filter(|f| targeted_of(f)).count() };
        if !case_types.is_empty() {
            // The same rows in the order a General run would give them, so the examiner can look without the type's emphasis.
            write_findings(&general_order, "01-findings-general-order.csv")?;
        }
        let (high, medium) = (findings.iter().filter(|f| f.severity == "High").count(), findings.iter().filter(|f| f.severity == "Medium").count());
        let type_note = if case_types.is_empty() { String::new() } else { format!("; case type {} (indicator list version {}): {} targeted, listed first within each severity; 01-findings-general-order.csv has the same rows in general order", casetype::labels(&case_types), casetype::PROFILE_VERSION, targeted) };
        cx.steps.insert(0, Step { group: "Findings".into(), name: "Things worth a look first (rules, not conclusions)".into(), status: if findings.is_empty() { "nothing found".into() } else { "done".into() }, rows: findings.len(), file: "01-findings.csv".into(), note: format!("{high} high, {medium} medium{type_note}") });

        // ---- summary, log, run.json ----
        let mut summary = csv_row(&["Group", "Step", "Status", "Rows", "File", "Note"].map(String::from));
        for s in &cx.steps {
            summary.push_str(&csv_row(&[s.group.clone(), s.name.clone(), s.status.clone(), s.rows.to_string(), s.file.clone(), s.note.clone()]));
        }
        std::fs::write(out.join("00-triage-summary.csv"), summary)?;
        let steps = cx.steps.clone();
        let log: String = steps.iter().map(|s| format!("[{}] {}: {} row(s) {}\r\n", s.status, s.name, s.rows, s.note)).collect();
        std::fs::write(folder.join("log.txt"), log)?;

        let mut outputs = Vec::new();
        let mut names: Vec<PathBuf> = std::fs::read_dir(&out)?.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
        names.sort();
        for p in names {
            outputs.push(Output { name: p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), size: p.metadata()?.len(), sha256: sha256_file(&p)? });
        }
        let seconds = started.elapsed().as_secs_f64();
        let record = json!({
            "tool": "HFS Triage",
            "version": env!("CARGO_PKG_VERSION"),
            "program": "HFS built-in triage (reads the case's own artifacts, events, file listing and change journal; no other program is run)",
            "command": format!("triage evidence {} partition {}", o.evidence_id, vol.idx),
            "evidence_id": o.evidence_id,
            "partition": vol.idx,
            "case_types": case_types.iter().map(|t| t.key()).collect::<Vec<_>>(),
            "case_type_profile_version": casetype::PROFILE_VERSION,
            "targeted_findings": targeted,
            "input_files": 0,
            "exit_code": 0,
            "seconds": seconds,
            "steps": steps.iter().map(|s| json!({"group": s.group, "name": s.name, "status": s.status, "rows": s.rows, "file": s.file, "note": s.note})).collect::<Vec<_>>(),
            "outputs": outputs.iter().map(|x| json!({"name": x.name, "size": x.size, "sha256": x.sha256})).collect::<Vec<_>>(),
        });
        std::fs::write(folder.join("run.json"), serde_json::to_string_pretty(&record).unwrap_or_default())?;
        Ok(Report { folder, steps, findings: findings.len(), high, medium, outputs, seconds, case_types, targeted })
    })();
    match &outcome {
        Ok(r) => case.log("triage", &format!("evidence {} partition {}: {} step(s), {} finding(s) ({} high, {} medium), {} output file(s) in {}; case type {} (indicator list version {}), {} targeted", o.evidence_id, vol.idx, r.steps.len(), r.findings, r.high, r.medium, r.outputs.len(), r.folder.display(), casetype::labels(&r.case_types), casetype::PROFILE_VERSION, r.targeted))?,
        Err(e) => case.log("triage-stopped", &format!("stopped: {e}"))?,
    }
    outcome
}

/// One finding for a run of the same finding close together (a script block split over many events, a service
/// restarting): the first one, with how many more followed within 5 minutes. `findings` must be sorted by time.
fn collapse(findings: Vec<Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    let mut last: BTreeMap<(&'static str, &'static str, String), (usize, String, usize)> = BTreeMap::new(); // key -> (index in out, last time, extra)
    for f in findings {
        let key = (f.severity, f.area, f.what.clone());
        if let Some((idx, last_time, extra)) = last.get_mut(&key) {
            if within_five_minutes(last_time, &f.time) {
                *extra += 1;
                *last_time = f.time.clone();
                let o = &mut out[*idx];
                o.detail = format!("{} (+{} more like this within 5 minutes, up to {})", o.detail.split(" (+").next().unwrap_or(""), extra, f.time);
                continue;
            }
        }
        last.insert(key, (out.len(), f.time.clone(), 0));
        out.push(f);
    }
    out
}

fn within_five_minutes(a: &str, b: &str) -> bool {
    within_secs(a, b, 300)
}

/// Both are "YYYY-MM-DD HH:MM:SS" local times; true when they are not more than `limit` seconds apart (or either is unreadable: not close).
fn within_secs(a: &str, b: &str, limit: i64) -> bool {
    fn secs(s: &str) -> Option<i64> {
        let (d, t) = s.split_once(' ')?;
        let mut dp = d.split('-').map(|x| x.parse::<i64>().ok());
        let (y, m, day) = (dp.next()??, dp.next()??, dp.next()??);
        let mut tp = t.split(':').map(|x| x.parse::<i64>().ok());
        let (h, mi, se) = (tp.next()??, tp.next()??, tp.next()??);
        // days from a fixed epoch are enough for a 5-minute comparison; months are taken as 31 days
        Some((((y * 12 + m) * 31 + day) * 24 + h) * 3600 + mi * 60 + se)
    }
    match (secs(a), secs(b)) {
        (Some(x), Some(y)) => (y - x).abs() <= limit,
        _ => false,
    }
}

/// Files of the volume that are known places of artifacts: kind, path, size, times.
fn inventory(cx: &Ctx, file: &str) -> Result<usize> {
    // (kind, SQL condition over lower-cased '/'-prefixed path `p` and file name `n`)
    let kinds: &[(&str, &str)] = &[
        ("Prefetch", "p LIKE '%/windows/prefetch/%' AND n LIKE '%.pf'"),
        ("Amcache", "p LIKE '%/appcompat/programs/%' AND (n LIKE 'amcache.hve%' OR n LIKE 'recentfilecache.bcf')"),
        ("Registry hive", "(p LIKE '%/system32/config/%' AND n IN ('system','software','sam','security','default')) OR n IN ('ntuser.dat','usrclass.dat')"),
        ("Event log", "p LIKE '%/winevt/logs/%' AND n LIKE '%.evtx'"),
        ("Scheduled task", "p LIKE '%/windows/system32/tasks/%'"),
        ("Startup folder", "p LIKE '%/start menu/programs/startup/%'"),
        ("Browser database (Chrome/Edge)", "(p LIKE '%/google/chrome/user data/%' OR p LIKE '%/microsoft/edge/user data/%') AND n IN ('history','cookies','web data','login data','favicons','top sites','session storage')"),
        ("Browser database (Firefox)", "p LIKE '%/mozilla/firefox/profiles/%' AND n IN ('places.sqlite','cookies.sqlite','formhistory.sqlite','favicons.sqlite','sessionstore.jsonlz4')"),
        ("Cloud sync: OneDrive", "p LIKE '%/appdata/local/microsoft/onedrive/%' AND (n LIKE '%.dat' OR n LIKE '%.db' OR n LIKE '%.odl' OR n LIKE '%.sqlite')"),
        ("Cloud sync: Dropbox", "p LIKE '%/appdata/%/dropbox/%' AND (n LIKE '%.dbx' OR n LIKE '%.sqlite%' OR n LIKE '%.db')"),
        ("Cloud sync: Google Drive", "p LIKE '%/appdata/local/google/drivefs/%' AND (n LIKE '%.db' OR n LIKE '%.sqlite%')"),
        ("NTFS metadata", "n IN ('$mft','$logfile','$usnjrnl','$j')"),
    ];
    let parts: Vec<String> = kinds
        .iter()
        .map(|(k, cond)| format!("SELECT '{k}' AS Kind, path AS Path, size AS Size, created, modified, deleted FROM (SELECT path, name, size, created, modified, deleted, '/' || lower(path) AS p, lower(name) AS n FROM files WHERE volume_id = ?1 AND is_dir = 0) WHERE {cond}"))
        .collect();
    let sql = format!(
        "SELECT Kind, Path, Size, COALESCE(hfs_local_time(created, ?2), '') AS Created, COALESCE(hfs_local_time(modified, ?2), '') AS Modified, CASE deleted WHEN 1 THEN 'deleted' ELSE '' END AS Deleted FROM ({}) ORDER BY Kind, Path LIMIT 50000",
        parts.join(" UNION ALL ")
    );
    cx.export(&sql, &[&cx.volume_id, &cx.tz], file)
}

/// Rules that raise a finding. Each reads what the case already holds.
fn findings(cx: &Ctx) -> Result<Vec<Finding>> {
    let mut out: Vec<Finding> = Vec::new();

    // Failed logons: 5 or more for one account and source within 10 minutes.
    let failed = cx.events(&format!("provider = '{SEC}' AND event_id = 4625"), 100_000)?;
    let mut groups: BTreeMap<(String, String), Vec<(i64, String, i64)>> = BTreeMap::new();
    for (t, local, _, _, data, eid) in &failed {
        let user = kv(data, "TargetUserName");
        let ip = kv(data, "IpAddress");
        groups.entry((user, ip)).or_default().push((*t, local.clone(), *eid));
    }
    for ((user, ip), v) in &groups {
        let (mut i, mut j) = (0usize, 0usize);
        while i < v.len() {
            while j < v.len() && v[j].0 - v[i].0 <= 600 {
                j += 1;
            }
            if j - i >= 5 {
                out.push(Finding { severity: "Medium", area: "Logons", time: v[i].1.clone(), what: format!("{} failed logons for \"{}\" from {} within 10 minutes", j - i, user, if ip.is_empty() { "(no address)" } else { ip }), detail: format!("from {} to {}", v[i].1, v[j - 1].1), source: "Events: failed logons (4625)", target: Target::event(v[i].2, cx.volume_id) });
                i = j;
            } else {
                i += 1;
            }
            if j < i {
                j = i;
            }
        }
    }

    // Accounts created and added to powerful groups.
    for (_, local, _, summary, _, eid) in cx.events(&format!("provider = '{SEC}' AND event_id = 4720"), 500)? {
        out.push(Finding { severity: "Medium", area: "Accounts", time: local, what: "A user account was created".into(), detail: one_line(&summary, 300), source: "Events: account changes (4720)", target: Target::event(eid, cx.volume_id) });
    }
    for (_, local, id, summary, data, eid) in cx.events(&format!("provider = '{SEC}' AND event_id IN (4728, 4732, 4756)"), 2000)? {
        let l = format!("{summary} {data}").to_lowercase();
        if l.contains("administrators") || l.contains("domain admins") || l.contains("enterprise admins") {
            // Windows setup and system services add their own accounts: a computer account (name ends in $) is only noted.
            let by_machine = kv(&data, "SubjectUserName").ends_with('$');
            out.push(Finding { severity: if by_machine { "Info" } else { "High" }, area: "Accounts", time: local, what: format!("A member was added to an administrative group (event {id}){}", if by_machine { " by a computer account" } else { "" }), detail: one_line(&summary, 300), source: "Events: account changes", target: Target::event(eid, cx.volume_id) });
        }
    }

    // Special privileges (4672) by account, system accounts left out.
    let mut priv_by: BTreeMap<String, (usize, String, String, i64)> = BTreeMap::new();
    for (_, local, _, _, data, eid) in cx.events(&format!("provider = '{SEC}' AND event_id = 4672"), 200_000)? {
        let u = kv(&data, "SubjectUserName");
        let ul = u.to_lowercase();
        if u.is_empty() || ["system", "local service", "network service"].contains(&ul.as_str()) || ul.starts_with("dwm-") || ul.starts_with("umfd-") || u.ends_with('$') {
            continue;
        }
        let e = priv_by.entry(u).or_insert((0, local.clone(), local.clone(), eid));
        e.0 += 1;
        e.2 = local;
    }
    for (u, (n, first, last, eid)) in priv_by {
        out.push(Finding { severity: "Info", area: "Logons", time: first.clone(), what: format!("Special privileges assigned to \"{u}\" {n} time(s)"), detail: format!("first {first}, last {last}"), source: "Events: logons (4672)", target: Target::event(eid, cx.volume_id) });
    }

    // Remote Desktop logons (type 10) by account and source.
    let mut rdp: BTreeMap<(String, String), (usize, String, i64)> = BTreeMap::new();
    for (_, local, _, _, data, eid) in cx.events(&format!("provider = '{SEC}' AND event_id = 4624"), 200_000)? {
        if kv(&data, "LogonType") == "10" {
            let e = rdp.entry((kv(&data, "TargetUserName"), kv(&data, "IpAddress"))).or_insert((0, local.clone(), eid));
            e.0 += 1;
        }
    }
    for ((u, ip), (n, first, eid)) in rdp {
        out.push(Finding { severity: "Info", area: "Logons", time: first, what: format!("{n} Remote Desktop logon(s) of \"{u}\" from {}", if ip.is_empty() { "(no address)" } else { &ip }), detail: String::new(), source: "Events: logons (4624, type 10)", target: Target::event(eid, cx.volume_id) });
    }

    // PowerShell that downloads, decodes or hides what it runs.
    // Strong words count alone; the weak ones (normal in admin tools: Server Manager starts PowerShell with -NoProfile and
    // a bypassed execution policy) are only reported beside a strong one.
    const PS_STRONG: &[&str] = &["-enc ", "-encodedcommand", "frombase64string", "downloadstring", "downloadfile", "invoke-expression", "iex ", "iex(", "invoke-webrequest", "net.webclient", "mimikatz", "invoke-shellcode", "reflection.assembly"];
    const PS_WEAK: &[&str] = &["-noprofile", "-w hidden", "-windowstyle hidden", "bypass"];
    let mut seen_ps = 0;
    for (_, local, id, summary, data, eid) in cx.events("(provider = 'Microsoft-Windows-PowerShell' AND event_id IN (4103, 4104)) OR (provider = 'PowerShell' AND event_id IN (400, 800))", 100_000)? {
        let l = format!("{summary} {data}").to_lowercase();
        let strong: Vec<&&str> = PS_STRONG.iter().filter(|w| l.contains(**w)).collect();
        let weak: Vec<&&str> = PS_WEAK.iter().filter(|w| l.contains(**w)).collect();
        let mut hits = strong.clone();
        if !strong.is_empty() {
            hits.extend(weak);
        }
        if hits.is_empty() || seen_ps >= 2000 {
            continue;
        }
        seen_ps += 1;
        let high = l.contains("mimikatz") || l.contains("downloadstring") || l.contains("net.webclient") || l.contains("frombase64string");
        out.push(Finding { severity: if high { "High" } else { "Medium" }, area: "PowerShell", time: local, what: format!("PowerShell text with {} (event {id})", hits.iter().map(|w| format!("\"{}\"", w.trim())).collect::<Vec<_>>().join(", ")), detail: one_line(&data, 300), source: "Events: PowerShell", target: Target::event(eid, cx.volume_id) });
    }

    // Scheduled tasks created (Security 4698, Task Scheduler 106).
    for (_, local, id, summary, _, eid) in cx.events(&format!("(provider = '{SEC}' AND event_id = 4698) OR (provider = 'Microsoft-Windows-TaskScheduler' AND event_id = 106)"), 500)? {
        out.push(Finding { severity: "Medium", area: "Persistence", time: local, what: format!("A scheduled task was created (event {id})"), detail: one_line(&summary, 300), source: "Events: scheduled tasks", target: Target::event(eid, cx.volume_id) });
    }

    // Services installed (System 7045, Security 4697); worse when they start from a user-writable place or a shell.
    for (_, local, id, summary, data, eid) in cx.events(&format!("(provider = 'Service Control Manager' AND event_id = 7045) OR (provider = '{SEC}' AND event_id = 4697)"), 1000)? {
        let l = format!("{summary} {data}").to_lowercase();
        let bad = ["\\temp\\", "\\appdata\\", "\\programdata\\", "\\users\\public\\", "powershell", "cmd.exe", "%comspec%", "frombase64"].iter().any(|w| l.contains(w));
        // Drivers and services of Windows itself and of installed programs are in the services view, not findings.
        let usual = ["%systemroot%\\system32\\", "\\systemroot\\system32\\", "c:\\windows\\system32\\", "\\driverstore\\", "system32\\drivers\\", "\\windows\\system32\\", "\\program files\\", "\\program files (x86)\\"].iter().any(|w| l.contains(w));
        if usual && !bad {
            continue;
        }
        out.push(Finding { severity: if bad { "High" } else { "Medium" }, area: "Persistence", time: local, what: format!("A service was installed (event {id}){}", if bad { ": runs from a user-writable place or a shell" } else { "" }), detail: one_line(&summary, 300), source: "Events: services", target: Target::event(eid, cx.volume_id) });
    }

    // Logs cleared, Defender detections.
    for (_, local, id, summary, _, eid) in cx.events(&format!("(provider = '{SEC}' AND event_id = 1102) OR (provider = 'Microsoft-Windows-Eventlog' AND event_id IN (104, 1102))"), 500)? {
        out.push(Finding { severity: "High", area: "Anti-forensics", time: local, what: format!("An event log was cleared (event {id})"), detail: one_line(&summary, 300), source: "Events: logs cleared", target: Target::event(eid, cx.volume_id) });
    }
    for (_, local, id, summary, _, eid) in cx.events("provider = 'Microsoft-Windows-Windows Defender' AND event_id IN (1116, 1117)", 500)? {
        out.push(Finding { severity: "High", area: "Detections", time: local, what: format!("Windows Defender {} (event {id})", if id == 1116 { "detected malware" } else { "acted on malware" }), detail: one_line(&summary, 300), source: "Events: Defender", target: Target::event(eid, cx.volume_id) });
    }

    // Change journal bursts.
    {
        let mut st = cx.case.conn.prepare(
            "SELECT hfs_local_time((time / 60) * 60, ?2), SUM(reasons LIKE '%FILE_DELETE%'), SUM(reasons LIKE '%RENAME_NEW_NAME%') FROM usn \
             WHERE volume_id = ?1 AND time IS NOT NULL GROUP BY time / 60 HAVING SUM(reasons LIKE '%FILE_DELETE%') >= 50 OR SUM(reasons LIKE '%RENAME_NEW_NAME%') >= 50 ORDER BY time / 60 LIMIT 5000",
        )?;
        let rows = st.query_map(rusqlite::params![cx.volume_id, cx.tz], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
        // Busy minutes less than 10 minutes apart are one episode.
        let mut episodes: Vec<(String, String, i64, i64, usize)> = Vec::new(); // start, end, deletes, renames, minutes
        for (minute, d, r) in rows {
            match episodes.last_mut() {
                Some(e) if within_secs(&e.1, &minute, 600) => {
                    e.1 = minute;
                    e.2 += d;
                    e.3 += r;
                    e.4 += 1;
                }
                _ => episodes.push((minute.clone(), minute, d, r, 1)),
            }
        }
        for (start, end, d, r, minutes) in episodes {
            out.push(Finding {
                severity: if d + r >= 1000 { "High" } else { "Medium" },
                area: "File activity",
                time: start.clone(),
                what: format!("{d} deletions and {r} renames in {minutes} busy minute(s) between {start} and {end}"),
                detail: "mass deletion or renaming: ransomware, wiping, an uninstall or a clean-up; see the change journal around this time".into(),
                source: "File system: change journal bursts", target: Target::default(),
            });
        }
    }

    // Programs that start by themselves from a user-writable place.
    {
        let sql = format!("SELECT COALESCE(hfs_local_time(time, ?2), ''), name, COALESCE(detail, ''), id FROM artifacts WHERE volume_id = ?1 AND category LIKE '%utorun%' AND ({}) LIMIT 200", writable_condition("name || ' ' || COALESCE(detail, '')"));
        let mut st = cx.case.conn.prepare(&sql)?;
        let rows = st.query_map(rusqlite::params![cx.volume_id, cx.tz], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
        for (t, name, detail, aid) in rows {
            // Per-user installs of well-known programs live in AppData too: noted, not raised.
            let l = detail.to_lowercase().replace('/', "\\");
            let usual = ["\\appdata\\local\\microsoft\\onedrive\\", "\\appdata\\local\\microsoft\\teams\\", "\\appdata\\local\\programs\\", "\\appdata\\local\\google\\chrome\\", "\\appdata\\local\\microsoft\\edge\\", "\\appdata\\roaming\\microsoft\\teams\\"].iter().any(|w| l.contains(w));
            out.push(Finding { severity: if usual { "Info" } else { "Medium" }, area: "Persistence", time: t, what: format!("Autorun entry \"{name}\" starts something in a user-writable place"), detail: one_line(&detail, 300), source: "Artifacts: Autorun", target: Target::artifact(aid, cx.volume_id) });
        }
    }
    // Programs Prefetch says ran from a user-writable place (one finding per program, with its newest run).
    {
        let sql = format!("SELECT COALESCE(hfs_local_time(MAX(time), ?2), ''), name, MAX(run_count_text), MAX(id) FROM (SELECT id, time, name, substr(detail, instr(detail, 'Run count: '), 14) AS run_count_text FROM artifacts WHERE volume_id = ?1 AND category = 'Prefetch' AND time IS NOT NULL AND ({})) GROUP BY name ORDER BY MAX(time) DESC LIMIT 200", writable_condition("name"));
        let mut st = cx.case.conn.prepare(&sql)?;
        let rows = st.query_map(rusqlite::params![cx.volume_id, cx.tz], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
        for (t, name, runs, aid) in rows {
            let l = name.to_lowercase().replace('\\', "/");
            let usual = ["/appdata/local/microsoft/onedrive/", "/appdata/local/microsoft/teams/", "/appdata/local/programs/", "/appdata/local/google/", "/appdata/local/microsoft/edge", "/appdata/roaming/microsoft/teams/", "/appdata/local/temp/{", "/windows/temp/{", "/programdata/microsoft/windows defender/", "/programdata/package cache/", "/google/", "/temp/cr_", "/temp/gum", "/windows/temp/cr_", "/packages/microsoft.microsoftedge", "/dismhost.exe"].iter().any(|w| l.contains(w));
            out.push(Finding { severity: if usual { "Info" } else { "Medium" }, area: "Execution", time: t, what: format!("A program ran from a user-writable place: {name}"), detail: one_line(&runs, 80), source: "Artifacts: Prefetch", target: Target::artifact(aid, cx.volume_id) });
        }
    }
    // Scheduled tasks (outside \Microsoft\) that run something from a user-writable place or through a script host.
    {
        let sql = format!("SELECT COALESCE(hfs_local_time(time, ?2), ''), name, COALESCE(detail, ''), id FROM artifacts WHERE volume_id = ?1 AND category = 'Scheduled task' AND lower(name) NOT LIKE '/microsoft/%' AND replace(lower(name), char(92), '/') NOT LIKE '/microsoft/%' AND (({}) OR {}) LIMIT 200", writable_condition("detail"), TASK_RISKY);
        let mut st = cx.case.conn.prepare(&sql)?;
        let rows = st.query_map(rusqlite::params![cx.volume_id, cx.tz], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
        for (t, name, detail, aid) in rows {
            let l = detail.to_lowercase().replace('\\', "/");
            let usual = ["/appdata/local/microsoft/onedrive/", "%localappdata%/microsoft/onedrive/", "/appdata/local/microsoft/teams/", "/google/update/", "/google/googleupdater/", "/microsoft/edgeupdate/", "/appdata/local/programs/"].iter().any(|w| l.contains(w));
            out.push(Finding { severity: if usual { "Info" } else { "Medium" }, area: "Persistence", time: t, what: format!("Scheduled task \"{name}\" runs from a user-writable place or through a script host"), detail: one_line(&detail, 300), source: "Artifacts: Scheduled task", target: Target::artifact(aid, cx.volume_id) });
        }
    }
    // Cloud storage: an account that was signed in, or a sync folder that holds files, means data may have left (or
    // arrived through) the machine. Installed-but-never-signed-in clients give no finding (the Artifacts rows say so).
    {
        let sql = "SELECT COALESCE(hfs_local_time(time, ?2), ''), name, COALESCE(detail, ''), id FROM artifacts WHERE volume_id = ?1 AND category = 'Cloud storage' AND (\
                   (name LIKE 'OneDrive % account%' AND detail LIKE '%E-mail: %') OR name LIKE 'Dropbox % account' OR name LIKE 'Google Drive account folder%' OR name = 'Google Backup and Sync account' \
                   OR (name LIKE '%sync folder%' AND detail LIKE 'Content: %file(s)%')) ORDER BY time";
        let mut st = cx.case.conn.prepare(sql)?;
        let rows = st.query_map(rusqlite::params![cx.volume_id, cx.tz], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
        for (t, name, detail, aid) in rows {
            let folder = name.contains("sync folder");
            out.push(Finding {
                severity: "Info",
                area: "Cloud storage",
                time: t,
                what: if folder { format!("{name} holds files") } else { format!("Cloud storage account: {name}") },
                detail: one_line(&detail, 300),
                source: "Artifacts: Cloud storage", target: Target::artifact(aid, cx.volume_id),
            });
        }
    }
    // $LogFile: alternate data streams and encryption attributes created recently, and change-journal records the log
    // holds that the loaded journal does not (a journal with gaps, or one that was deleted).
    {
        let sql = "SELECT COALESCE(hfs_local_time(time, ?2), ''), name, COALESCE(detail, ''), id FROM artifacts WHERE volume_id = ?1 AND category = 'NTFS log' AND detail LIKE 'Action: Special attribute created%' ORDER BY id LIMIT 300";
        let mut st = cx.case.conn.prepare(sql)?;
        let rows = st.query_map(rusqlite::params![cx.volume_id, cx.tz], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
        for (t, name, detail, aid) in rows {
            let zone = detail.contains("\"Zone.Identifier\"");
            let efs = detail.contains("$EFS");
            let reparse = detail.contains("reparse point");
            if zone || reparse {
                continue; // downloads mark files this way all the time; reparse points are links and OneDrive placeholders
            }
            out.push(Finding {
                severity: if efs { "Info" } else { "Medium" },
                area: "File system",
                time: t,
                what: if efs { format!("A file was encrypted with EFS: {name}") } else { format!("An alternate data stream was created on {name}") },
                detail: one_line(&detail, 300),
                source: "Artifacts: NTFS log", target: Target::artifact(aid, cx.volume_id),
            });
        }
        let usn_sql = "SELECT detail FROM artifacts WHERE volume_id = ?1 AND category = 'NTFS log' AND detail LIKE 'Action: USN record in the log%'";
        let mut st = cx.case.conn.prepare(usn_sql)?;
        let details = st.query_map([cx.volume_id], |r| r.get::<_, String>(0))?.collect::<std::result::Result<Vec<_>, _>>()?;
        let journal: i64 = cx.case.conn.query_row("SELECT COUNT(*) FROM usn WHERE volume_id = ?1", [cx.volume_id], |r| r.get(0)).unwrap_or(0);
        let mut only_log = 0usize;
        for d in &details {
            let Some(n) = d.split("USN ").nth(1).and_then(|s| s.split(';').next()).and_then(|s| s.trim().parse::<i64>().ok()) else { continue };
            let known: i64 = cx.case.conn.query_row("SELECT COUNT(*) FROM usn WHERE volume_id = ?1 AND offset = ?2", rusqlite::params![cx.volume_id, n], |r| r.get(0)).unwrap_or(1);
            if known == 0 {
                only_log += 1;
            }
        }
        if !details.is_empty() && journal > 0 && only_log > 0 {
            out.push(Finding {
                severity: "Info",
                area: "File system",
                time: String::new(),
                what: format!("$LogFile holds {only_log} change-journal records that the loaded change journal does not"),
                detail: format!("{} journal records are in the log in all; the journal in the image has gaps or ends earlier. Look at Artifacts > NTFS log (action: USN record in the log).", details.len()),
                source: "Artifacts: NTFS log", target: Target::default(),
            });
        } else if !details.is_empty() && journal == 0 {
            out.push(Finding {
                severity: "Info",
                area: "File system",
                time: String::new(),
                what: format!("$LogFile holds {} change-journal records and no change journal is loaded", details.len()),
                detail: "Load the change journal (Process) to compare, or read the NTFS log rows in Artifacts.".into(),
                source: "Artifacts: NTFS log", target: Target::default(),
            });
        }
    }
    // Downloads: the browser's own warnings, and programs or scripts fetched from the web.
    {
        let sql = "SELECT COALESCE(hfs_local_time(time, ?2), ''), name, COALESCE(detail, ''), id FROM artifacts WHERE volume_id = ?1 AND category = 'Web download' ORDER BY time";
        let mut st = cx.case.conn.prepare(sql)?;
        let rows = st.query_map(rusqlite::params![cx.volume_id, cx.tz], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
        let risky = [".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".hta", ".scr", ".jar", ".iso", ".img", ".lnk", ".dll", ".apk"];
        for (t, name, detail, aid) in rows {
            let lc = name.to_lowercase();
            let flagged = detail.contains("Browser warning:");
            let program = risky.iter().any(|x| lc.ends_with(x));
            if flagged {
                out.push(Finding { severity: "Medium", area: "Web activity", time: t, what: format!("The browser warned about a download: {name}"), detail: one_line(&detail, 300), source: "Artifacts: Web download", target: Target::artifact(aid, cx.volume_id) });
            } else if program {
                out.push(Finding { severity: "Info", area: "Web activity", time: t, what: format!("A program or script was downloaded: {name}"), detail: one_line(&detail, 300), source: "Artifacts: Web download", target: Target::artifact(aid, cx.volume_id) });
            }
        }
    }
    // $STANDARD_INFORMATION earlier than $FILE_NAME with no fractional seconds: possible changed time stamps.
    for c in cx.stomp.iter().take(100) {
        let t: String = match c.fn_created_unix {
            Some(u) => cx.case.conn.query_row("SELECT COALESCE(hfs_local_time(?1, ?2), '')", rusqlite::params![u, cx.tz], |r| r.get(0)).unwrap_or_default(),
            None => String::new(),
        };
        out.push(Finding {
            severity: "Medium",
            area: "File activity",
            time: t,
            what: format!("Possible changed time stamps: {}{}", c.path, if c.deleted { " (deleted)" } else { "" }),
            detail: format!("$SI created {} but its name was created {}; modified {} (name {}). Time shown is when the name was created", c.si_created, c.fn_created, c.si_modified, c.fn_modified),
            source: "File system: $SI vs $FN times", target: Target::file(cx.volume_id, &c.path),
        });
    }
    if cx.stomp.len() > 100 {
        out.push(Finding { severity: "Info", area: "File activity", time: String::new(), what: format!("{} more strong $SI/$FN candidates are in the timestamp CSV", cx.stomp.len() - 100), detail: String::new(), source: "File system: $SI vs $FN times", target: Target::default() });
    }

    // Antivirus verdicts already stored for this volume (ClamAV scan): one High finding per infected file.
    {
        let mut st = cx.case.conn.prepare("SELECT path, COALESCE(signature, ''), scanned_at, deleted FROM av_findings WHERE volume_id = ?1 ORDER BY path LIMIT 1000")?;
        let rows = st.query_map([cx.volume_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)? != 0)))?.collect::<std::result::Result<Vec<_>, _>>()?;
        for (path, sig, at, deleted) in rows {
            out.push(Finding { severity: "High", area: "Detections", time: at, what: format!("Antivirus flagged {path}{}", if deleted { " (deleted file)" } else { "" }), detail: format!("signature {sig}; a signature match is a pointer, check it before acting; time shown is when the scan ran"), source: "Antivirus scan (ClamAV)", target: Target::file(cx.volume_id, &path) });
        }
        let scanned: i64 = cx.case.conn.query_row("SELECT COUNT(*) FROM av_runs WHERE volume_id = ?1", [cx.volume_id], |r| r.get(0))?;
        if scanned == 0 {
            out.push(Finding { severity: "Info", area: "Detections", time: String::new(), what: "This volume has not been scanned with the antivirus engine".into(), detail: "right-click the volume > Antivirus scan (ClamAV); a clean result is still not proof of safety".into(), source: "Antivirus scan (ClamAV)", target: Target::default() });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_data_is_read_by_key_and_text_is_tidied() {
        let d = "TargetUserName=bob; IpAddress=10.0.0.5; LogonType=10";
        assert_eq!(kv(d, "IpAddress"), "10.0.0.5");
        assert_eq!(kv(d, "LogonType"), "10");
        assert_eq!(kv(d, "Missing"), "");
        assert_eq!(kv("SubjectUserName=a; TargetUserName=b", "UserName"), "", "a key is matched whole");
        assert_eq!(one_line("a\r\n  b\tc", 10), "a b c");
        assert_eq!(one_line("abcdefghij", 4), "abcd...");
        assert_eq!(csv_row(&["a,b".into(), "c\"d".into(), "e".into()]), "\"a,b\",\"c\"\"d\",e\r\n");
    }

    #[test]
    fn repeats_within_five_minutes_become_one_finding() {
        let f = |t: &str, what: &str| Finding { severity: "Medium", area: "PowerShell", time: t.into(), what: what.into(), detail: "d".into(), source: "s", target: Target::default() };
        let v = collapse(vec![f("2026-10-13 16:19:10", "x"), f("2026-10-13 16:19:11", "x"), f("2026-10-13 16:22:00", "x"), f("2026-10-13 16:19:12", "y"), f("2026-10-13 17:00:00", "x")]);
        assert_eq!(v.len(), 3, "x in one run, y, and x an hour later");
        assert!(v[0].detail.contains("+2 more"), "{}", v[0].detail);
        assert!(within_five_minutes("2026-10-13 23:59:59", "2026-10-14 00:00:30"), "across midnight");
        assert!(!within_five_minutes("2026-10-13 16:00:00", "2026-10-13 16:06:00"));
        assert!(!within_five_minutes("", "2026-10-13 16:06:00"));
    }

    #[test]
    fn categories_fall_into_the_triage_groups() {
        assert_eq!(group_of("Program execution"), "Evidence of execution");
        assert_eq!(group_of("ShimCache"), "Evidence of execution");
        assert_eq!(group_of("Autorun"), "Persistence");
        assert_eq!(group_of("Jump List"), "User and file activity");
        assert_eq!(group_of("USB device"), "System and registry");
    }
    #[test]
    fn a_collapsed_finding_keeps_the_link_target_of_its_first_event() {
        let f = |t: &str, id: i64| Finding { severity: "Medium", area: "PowerShell", time: t.into(), what: "w".into(), detail: "d".into(), source: "s", target: Target::event(id, 7) };
        let out = collapse(vec![f("2026-01-01 10:00:00", 11), f("2026-01-01 10:01:00", 12)]);
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].target.kind, out[0].target.id, out[0].target.volume), ("event", 11, 7));
    }

    #[test]
    fn file_targets_have_no_leading_slash_and_the_columns_are_named() {
        assert_eq!(Target::file(3, "/Users/a/b.exe").path, "Users/a/b.exe");
        assert_eq!(TARGET_COLUMNS, ["Target kind", "Target id", "Volume", "Target path"]);
    }

}
