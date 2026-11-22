//! Timeline extras kept in the case: tool CSVs imported as timeline rows (so what an external tool wrote plots on the same
//! graph as everything else) and the examiner's saved timeline filters. Also the time parser the CSV import uses.

use rusqlite::params;

use crate::{now_utc, other, Case, Result};

/// One imported row, ready to store.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportRow {
    /// Unix seconds, UTC.
    pub time: i64,
    pub name: String,
    pub detail: String,
}

/// An imported CSV as listed.
#[derive(Debug, Clone)]
pub struct ImportInfo {
    pub id: i64,
    pub name: String,
    pub source_path: String,
    pub tool: String,
    pub time_column: String,
    pub zone: String,
    pub imported_at: String,
    pub rows: i64,
    pub skipped: i64,
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn valid_date(y: i64, m: i64, d: i64) -> bool {
    if !(1..=12).contains(&m) || d < 1 || !(1601..=9999).contains(&y) {
        return false;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][(m - 1) as usize];
    d <= days
}

/// Read a zone offset such as `UTC`, `Z`, `+02:00`, `-0500` or `+5` as seconds east of UTC.
pub fn parse_offset(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("utc") || s.eq_ignore_ascii_case("z") || s.eq_ignore_ascii_case("gmt") {
        return Some(0);
    }
    let sign = match s.as_bytes()[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let rest = &s[1..];
    let (h, m): (i64, i64) = match rest.split_once(':') {
        Some((h, m)) => (h.parse().ok()?, m.parse().ok()?),
        None if rest.len() == 4 => (rest[..2].parse().ok()?, rest[2..].parse().ok()?),
        None => (rest.parse().ok()?, 0),
    };
    (h <= 14 && m <= 59).then_some(sign * (h * 3600 + m * 60))
}

/// Read a time from the text forms tools write: ISO 8601 (`2021-03-04T12:34:56.1234567Z`, `2021-03-04 12:34:56`,
/// `2021-03-04`, with or without a `Z` / `+hh:mm`), US style (`3/4/2021 1:02:03 PM`), and bare numbers (Unix seconds or
/// milliseconds, or a Windows FILETIME). `zoneless_offset` (seconds east of UTC) is applied to times that name no zone.
/// Returns Unix seconds (UTC), or `None` when it is not a time.
pub fn parse_time_text(text: &str, zoneless_offset: i64) -> Option<i64> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if t.bytes().all(|b| b.is_ascii_digit()) {
        let n: i64 = t.parse().ok()?;
        return match t.len() {
            9..=10 => Some(n),
            12..=13 => Some(n / 1000),
            17..=18 => {
                let secs = n / 10_000_000 - 11_644_473_600;
                (secs > 0).then_some(secs)
            }
            _ => None,
        };
    }
    // Split date and clock.
    let (date, rest) = match t.find(['T', ' ']) {
        Some(i) => (&t[..i], t[i + 1..].trim()),
        None => (t, ""),
    };
    let (y, m, d) = if date.contains('-') {
        let mut p = date.split('-');
        let (y, m, d) = (p.next()?.parse::<i64>().ok()?, p.next()?.parse::<i64>().ok()?, p.next()?.parse::<i64>().ok()?);
        if p.next().is_some() {
            return None;
        }
        (y, m, d)
    } else if date.contains('/') {
        let mut p = date.split('/');
        let (m, d, y) = (p.next()?.parse::<i64>().ok()?, p.next()?.parse::<i64>().ok()?, p.next()?.parse::<i64>().ok()?);
        if p.next().is_some() {
            return None;
        }
        (if y < 100 { 2000 + y } else { y }, m, d)
    } else {
        return None;
    };
    if !valid_date(y, m, d) {
        return None;
    }
    let mut secs_of_day = 0i64;
    let mut offset = zoneless_offset;
    if !rest.is_empty() {
        let mut clock = rest.to_string();
        // AM / PM
        let upper = clock.to_ascii_uppercase();
        let mut pm = None;
        if let Some(stripped) = upper.strip_suffix("PM") {
            pm = Some(true);
            clock = stripped.trim().to_string();
        } else if let Some(stripped) = upper.strip_suffix("AM") {
            pm = Some(false);
            clock = stripped.trim().to_string();
        }
        // A trailing zone: Z, +hh:mm, -hh:mm, +hhmm, or " UTC".
        let mut zone_text = String::new();
        if let Some(stripped) = clock.strip_suffix(['Z', 'z']) {
            clock = stripped.to_string();
        } else if let Some(stripped) = clock.strip_suffix("UTC") {
            clock = stripped.trim().to_string();
        } else if let Some(i) = clock.rfind(['+', '-']).filter(|&i| i > 0) {
            zone_text = clock[i..].to_string();
            clock.truncate(i);
        }
        if !zone_text.is_empty() {
            offset = parse_offset(zone_text.trim())?;
        } else if rest.ends_with(['Z', 'z']) || rest.to_ascii_uppercase().ends_with("UTC") {
            offset = 0;
        }
        let clock = clock.trim();
        let (hms, _frac) = clock.split_once('.').unwrap_or((clock, ""));
        let parts: Vec<i64> = hms.split(':').map(|p| p.trim().parse().ok()).collect::<Option<_>>()?;
        if !(2..=3).contains(&parts.len()) {
            return None;
        }
        let mut h = parts[0];
        if let Some(pm) = pm {
            if !(1..=12).contains(&h) {
                return None;
            }
            h = h % 12 + if pm { 12 } else { 0 };
        }
        let (mi, s) = (parts[1], parts.get(2).copied().unwrap_or(0));
        if h > 23 || mi > 59 || s > 60 {
            return None;
        }
        secs_of_day = h * 3600 + mi * 60 + s;
    }
    Some(days_from_civil(y, m, d) * 86_400 + secs_of_day - offset)
}

impl Case {
    /// Store rows read from a tool's CSV as timeline rows. `name` becomes the Source of every row.
    #[allow(clippy::too_many_arguments)]
    pub fn add_timeline_import(&mut self, name: &str, source_path: &str, tool: &str, time_column: &str, zone: &str, rows: &[ImportRow], skipped: usize) -> Result<i64> {
        if name.trim().is_empty() {
            return other("give the imported timeline a name");
        }
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO timeline_imports(name, source_path, tool, time_column, zone, imported_at, rows, skipped) VALUES (?,?,?,?,?,?,?,?)",
            params![name.trim(), source_path, tool, time_column, zone, now_utc(), rows.len() as i64, skipped as i64],
        )?;
        let id = tx.last_insert_rowid();
        {
            let mut ins = tx.prepare("INSERT INTO timeline_import_rows(import_id, time, source, name, detail) VALUES (?,?,?,?,?)")?;
            for r in rows {
                ins.execute(params![id, r.time, name.trim(), r.name, r.detail])?;
            }
        }
        tx.commit()?;
        self.log("timeline-import", &format!("{} row(s) of \"{}\" ({source_path}) added to the timeline, {skipped} without a readable time", rows.len(), name.trim()))?;
        Ok(id)
    }

    pub fn timeline_imports(&self) -> Result<Vec<ImportInfo>> {
        let mut st = self.conn.prepare("SELECT id, name, COALESCE(source_path,''), COALESCE(tool,''), time_column, zone, imported_at, rows, skipped FROM timeline_imports ORDER BY id")?;
        let v = st
            .query_map([], |r| {
                Ok(ImportInfo { id: r.get(0)?, name: r.get(1)?, source_path: r.get(2)?, tool: r.get(3)?, time_column: r.get(4)?, zone: r.get(5)?, imported_at: r.get(6)?, rows: r.get(7)?, skipped: r.get(8)? })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(v)
    }

    /// Take an imported CSV out of the timeline. Returns how many rows went.
    pub fn delete_timeline_import(&mut self, id: i64) -> Result<usize> {
        let n: i64 = self.conn.query_row("SELECT COUNT(*) FROM timeline_import_rows WHERE import_id = ?", [id], |r| r.get(0))?;
        let gone = self.conn.execute("DELETE FROM timeline_imports WHERE id = ?", [id])?;
        if gone > 0 {
            self.log("timeline-import-delete", &format!("imported timeline {id} removed ({n} rows)"))?;
        }
        Ok(n as usize)
    }

    /// Save a timeline filter under a name (replacing one with the same name).
    pub fn save_timeline_filter(&mut self, name: &str, settings: &str) -> Result<()> {
        let name = name.trim();
        if name.is_empty() {
            return other("give the filter a name");
        }
        self.conn.execute(
            "INSERT INTO timeline_filters(name, settings, saved_at) VALUES (?1, ?2, ?3) ON CONFLICT(name) DO UPDATE SET settings = excluded.settings, saved_at = excluded.saved_at",
            params![name, settings, now_utc()],
        )?;
        Ok(())
    }

    /// Saved filters as (name, settings), by name.
    pub fn timeline_filters(&self) -> Result<Vec<(String, String)>> {
        let mut st = self.conn.prepare("SELECT name, settings FROM timeline_filters ORDER BY name COLLATE NOCASE")?;
        let v = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(v)
    }

    pub fn delete_timeline_filter(&mut self, name: &str) -> Result<bool> {
        Ok(self.conn.execute("DELETE FROM timeline_filters WHERE name = ?", [name])? > 0)
    }
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

impl Case {
    /// Write the bookmarked timeline rows (and only those: not bookmarked files or text excerpts) as a timeline CSV,
    /// in time order. Refuses to overwrite a file. Returns how many rows were written.
    pub fn export_bookmarked_timeline(&self, dest: &std::path::Path) -> Result<usize> {
        let mut st = self.conn.prepare(
            "SELECT i.time, CASE WHEN e.id IS NULL THEN NULL ELSE hfs_local_time(i.time, e.tz) END, e.tz, i.category, i.source, i.kind, i.name, COALESCE(i.detail,''), b.folder, b.comment, COALESCE(d.flag,''),
                    COALESCE(e.label || ' - partition ' || v.idx, ''), b.created_at
             FROM bookmarks b
             JOIN bookmark_items i ON i.bookmark_id = b.id
             LEFT JOIN bookmark_details d ON d.bookmark_id = b.id
             LEFT JOIN volumes v ON v.id = i.volume_id LEFT JOIN evidence e ON e.id = v.evidence_id
             WHERE i.time IS NOT NULL
             ORDER BY i.time, b.id",
        )?;
        let mut out = String::from("Date/time (UTC),Date/time (evidence zone),Zone,Category,Source,Kind,Item,Detail,Folder,Comment,Flag,Evidence,Bookmarked at\r\n");
        let mut n = 0;
        let rows = st.query_map([], |r| {
            Ok([
                crate::report::utc_text(r.get::<_, i64>(0)?),
                r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, Option<String>>(9)?.unwrap_or_default(),
                r.get::<_, String>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, String>(12)?,
            ])
        })?;
        for r in rows {
            let r = r?;
            out.push_str(&r.iter().map(|s| csv_field(s)).collect::<Vec<_>>().join(","));
            out.push_str("\r\n");
            n += 1;
        }
        std::fs::OpenOptions::new().write(true).create_new(true).open(dest).and_then(|mut f| std::io::Write::write_all(&mut f, out.as_bytes()))?;
        self.log("timeline-export", &format!("{n} bookmarked timeline row(s) written to {}", dest.display()))?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(y: i64, m: i64, d: i64, h: i64, mi: i64, s: i64) -> i64 {
        days_from_civil(y, m, d) * 86_400 + h * 3600 + mi * 60 + s
    }

    #[test]
    fn times_in_the_forms_tools_write() {
        let want = t(2021, 3, 4, 12, 34, 56);
        for s in ["2021-03-04T12:34:56Z", "2021-03-04 12:34:56", "2021-03-04T12:34:56.1234567Z", "2021-03-04 12:34:56.789", "3/4/2021 12:34:56", "3/4/2021 12:34:56 PM", "2021-03-04T14:34:56+02:00", "2021-03-04 07:34:56-0500", "2021-03-04 12:34:56 UTC"] {
            assert_eq!(parse_time_text(s, 0), Some(want), "{s}");
        }
        assert_eq!(parse_time_text("2021-03-04", 0), Some(t(2021, 3, 4, 0, 0, 0)));
        assert_eq!(parse_time_text("2021-03-04 12:34", 0), Some(t(2021, 3, 4, 12, 34, 0)));
        assert_eq!(parse_time_text("3/4/21 1:02:03 AM", 0), Some(t(2021, 3, 4, 1, 2, 3)));
        assert_eq!(parse_time_text("12/31/2020 12:00:00 AM", 0), Some(t(2020, 12, 31, 0, 0, 0)), "12 AM is midnight");
        // A zone-less time takes the offset given; a time that names its zone ignores it.
        assert_eq!(parse_time_text("2021-03-04 12:34:56", 3600), Some(want - 3600));
        assert_eq!(parse_time_text("2021-03-04T12:34:56Z", 3600), Some(want));
        // Numbers: Unix seconds, milliseconds, FILETIME.
        assert_eq!(parse_time_text("1614861296", 0), Some(want));
        assert_eq!(parse_time_text("1614861296000", 0), Some(want));
        assert_eq!(parse_time_text("132593348960000000", 0), Some(want));
        // Not times.
        for s in ["", "hello", "2021-13-01", "2021-02-30", "2021-03-04 25:00:00", "12345", "1/2", "0000-00-00 00:00:00"] {
            assert_eq!(parse_time_text(s, 0), None, "{s}");
        }
    }

    #[test]
    fn zone_offsets() {
        assert_eq!(parse_offset("UTC"), Some(0));
        assert_eq!(parse_offset(""), Some(0));
        assert_eq!(parse_offset("+02:00"), Some(7200));
        assert_eq!(parse_offset("-0530"), Some(-19_800));
        assert_eq!(parse_offset("+5"), Some(18_000));
        assert_eq!(parse_offset("+15:00"), None);
        assert_eq!(parse_offset("America/New_York"), None);
    }

    #[test]
    fn imports_and_saved_filters_round_trip() {
        let dir = std::env::temp_dir().join(format!("hfs_tlx_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x.hfscase");
        let _ = std::fs::remove_file(&path);
        let mut case = Case::create(&path, "x", "e").unwrap();
        let rows = vec![ImportRow { time: 100, name: "a".into(), detail: "d1".into() }, ImportRow { time: 200, name: "b".into(), detail: "".into() }];
        assert!(case.add_timeline_import(" ", "p.csv", "tool", "Time", "UTC", &rows, 0).is_err());
        let id = case.add_timeline_import("AmCache", "C:/x/amcache.csv", "AmcacheParser", "FileKeyLastWriteTimestamp", "UTC", &rows, 3).unwrap();
        let list = case.timeline_imports().unwrap();
        assert_eq!((list.len(), list[0].rows, list[0].skipped, list[0].name.as_str()), (1, 2, 3, "AmCache"));
        let n: i64 = case.conn.query_row("SELECT COUNT(*) FROM timeline_import_rows WHERE source='AmCache'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2);
        assert_eq!(case.delete_timeline_import(id).unwrap(), 2);
        assert!(case.timeline_imports().unwrap().is_empty());
        let n: i64 = case.conn.query_row("SELECT COUNT(*) FROM timeline_import_rows", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "the rows go with their import");

        // Bookmarked timeline rows export on their own, in time order, and never overwrite a file.
        let mk = |kind: &str, time: i64, name: &str| crate::timemarks::TimelineMark { kind: kind.into(), volume_id: None, ref_id: 1, time: Some(time), category: "Imported (tool CSV)".into(), source: "AmCache".into(), name: name.into(), detail: "a, \"quoted\" detail".into() };
        case.bookmark_timeline(&[mk("import", 200, "later"), mk("import", 100, "earlier")], "Tool rows", "check").unwrap();
        let out = dir.join("bm.csv");
        let _ = std::fs::remove_file(&out);
        assert_eq!(case.export_bookmarked_timeline(&out).unwrap(), 2);
        let text = std::fs::read_to_string(&out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("Date/time (UTC),Date/time (evidence zone)"), "{text}");
        assert!(lines[1].starts_with("1970-01-01 00:01:40,") && lines[1].contains("earlier") && lines[1].contains("\"a, \"\"quoted\"\" detail\"") && lines[1].contains("Tool rows,check"), "{text}");
        assert!(lines[2].starts_with("1970-01-01 00:03:20,"));
        assert!(case.export_bookmarked_timeline(&out).is_err(), "an existing file is not overwritten");

        assert!(case.save_timeline_filter("  ", "{}").is_err());
        case.save_timeline_filter("Logons", "{\"a\":1}").unwrap();
        case.save_timeline_filter("Execution", "{\"b\":2}").unwrap();
        case.save_timeline_filter("Logons", "{\"a\":3}").unwrap(); // the same name replaces it
        let f = case.timeline_filters().unwrap();
        assert_eq!(f, vec![("Execution".to_string(), "{\"b\":2}".to_string()), ("Logons".to_string(), "{\"a\":3}".to_string())]);
        assert!(case.delete_timeline_filter("Execution").unwrap() && !case.delete_timeline_filter("Execution").unwrap());
        assert_eq!(case.timeline_filters().unwrap().len(), 1);
    }
}
