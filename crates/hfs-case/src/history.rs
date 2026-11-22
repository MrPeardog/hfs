//! Internet history of a volume as a stand-alone job: locate the browsers' databases, read visits, downloads and
//! search terms, and store them as Artifacts rows of the categories `Web history`, `Web download` and `Web search`.
//!
//! Only those rows are replaced, so the registry artifacts and everything else already stored stay as they are.
//! The same reader runs inside the general artifacts job and the triage; this is the quick way to get just the
//! internet history. Every row carries the Windows user whose profile the database was in; [`by_user`] sums them up.

use std::collections::BTreeMap;

use hfs_fs::Entry;
use rusqlite::params;

use crate::ops::{check_cancel, open_image, pick_volume, Progress};
use crate::{other, Case, Error, Result};

/// The artifact categories that make up the internet history.
pub const CATEGORIES: [&str; 3] = ["Web history", "Web download", "Web search"];

#[derive(Debug, Default, Clone)]
pub struct HistoryReport {
    pub rows: usize,
    /// Rows per "browser" as named in the rows (Chrome, Edge, Firefox, Internet Explorer ...).
    pub by_browser: BTreeMap<String, usize>,
    pub notes: Vec<String>,
    pub seconds: f64,
}

/// What one user did in one browser: counts and the first and last time seen (Unix seconds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSummary {
    pub user: String,
    pub browser: String,
    pub visits: i64,
    pub downloads: i64,
    pub searches: i64,
    pub first: Option<i64>,
    pub last: Option<i64>,
}

/// SQL: the browser name out of the detail text, which always starts with `Browser: NAME;`.
pub const BROWSER_SQL: &str = "CASE WHEN detail LIKE 'Browser: %' THEN substr(detail, 10, instr(detail || ';', ';') - 10) ELSE '' END";

/// Read the internet history of the chosen volumes `(evidence id, partition)`, replacing the history rows stored for them.
pub fn collect(case: &mut Case, targets: &[(i64, usize)], progress: &mut dyn FnMut(Progress)) -> Result<HistoryReport> {
    let started = std::time::Instant::now();
    if targets.is_empty() {
        return other("no volumes chosen");
    }
    case.log("history-start", &format!("{} volume(s)", targets.len()))?;
    let mut report = HistoryReport::default();
    let outcome = (|| -> Result<()> {
        for (evidence_id, part) in targets {
            check_cancel().map_err(Error::Io)?;
            let row = case.evidence_by_id(*evidence_id)?;
            let vol = pick_volume(case, *evidence_id, Some(*part))?;
            progress(Progress::Note(&format!("internet history of {} partition {}", row.label, vol.idx)));
            let ev = open_image(&row)?;
            let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
            let fs = ev.mount(partition)?;
            let entries: Vec<Entry> = case.load_entries(vol.id)?.into_iter().map(|(_, e)| e).collect();
            let mut notes: Vec<String> = Vec::new();
            let mut rows = crate::browser::rows(fs.as_ref(), &entries, &mut notes);
            check_cancel().map_err(Error::Io)?;
            progress(Progress::Note("Internet Explorer and legacy Edge (WebCacheV01.dat)..."));
            rows.extend(crate::ie::rows(fs.as_ref(), &entries, &mut notes));
            let tx = case.conn.transaction()?;
            tx.execute(&format!("DELETE FROM artifacts WHERE volume_id = ? AND category IN ({})", CATEGORIES.iter().map(|c| format!("'{c}'")).collect::<Vec<_>>().join(",")), [vol.id])?;
            {
                let mut ins = tx.prepare("INSERT INTO artifacts(volume_id, category, name, detail, time, floating, time_note, user, source) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)")?;
                for a in &rows {
                    ins.execute(params![vol.id, a.category, a.name, a.detail, a.time, a.time_note, a.user, a.source])?;
                    let browser = a.detail.strip_prefix("Browser: ").map(|d| d.split(';').next().unwrap_or("").to_string()).unwrap_or_default();
                    *report.by_browser.entry(browser).or_default() += 1;
                }
            }
            tx.commit()?;
            report.rows += rows.len();
            report.notes.extend(notes.into_iter().map(|n| format!("{} partition {}: {n}", row.label, vol.idx)));
        }
        Ok(())
    })();
    report.seconds = started.elapsed().as_secs_f64();
    match &outcome {
        Ok(()) => case.log("history", &format!("{} row(s) in {:.1}s", report.rows, report.seconds))?,
        Err(e) => case.log("history-stopped", &format!("stopped: {e}"))?,
    }
    outcome?;
    Ok(report)
}

/// Counts per user and browser for one volume, from the stored rows.
pub fn by_user(case: &Case, volume_id: i64) -> Result<Vec<UserSummary>> {
    let sql = format!(
        "SELECT COALESCE(user, ''), {BROWSER_SQL} AS browser, SUM(category = 'Web history'), SUM(category = 'Web download'), SUM(category = 'Web search'), MIN(time), MAX(time) \
         FROM artifacts WHERE volume_id = ?1 AND category IN ('Web history', 'Web download', 'Web search') GROUP BY 1, 2 ORDER BY 1, 2"
    );
    let mut st = case.conn.prepare(&sql)?;
    let rows = st.query_map([volume_id], |r| Ok(UserSummary { user: r.get(0)?, browser: r.get(1)?, visits: r.get(2)?, downloads: r.get(3)?, searches: r.get(4)?, first: r.get(5)?, last: r.get(6)? }))?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

/// A name that is safe inside a file name.
pub fn file_safe(s: &str) -> String {
    let t: String = s.chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' }).collect();
    if t.is_empty() { "unknown".into() } else { t }
}
