//! Bookmarks of timeline rows. A timeline row is a file time, a change-journal record, an artifact or an event; the
//! bookmark is an ordinary row of `bookmarks` (folder, comment, date) plus a `bookmark_items` row that keeps what the
//! timeline row said at that moment, so it stays meaningful when artifacts or events are read again later. The Artifacts
//! and Events tabs bookmark their rows the same way (`bookmark_artifacts`, `bookmark_events`), so they show up, starred,
//! in the timeline too. An artifact without a time (an installed program, a local account) is bookmarked with no time.
//!
//! A bookmark on a file time also sets `bookmarks.file_id`, so the Bookmarks tab, hash sets made from bookmarks and
//! the report treat it like any other file bookmark. The same row in the same folder is bookmarked once.

use rusqlite::{params, OptionalExtension};

use crate::{now_utc, other, Case, Result};

/// One timeline row to bookmark.
#[derive(Debug, Clone)]
pub struct TimelineMark {
    /// `file`, `journal`, `artifact`, `event`, `email`, `carved`, `keyword` or `import`.
    pub kind: String,
    pub volume_id: Option<i64>,
    /// `files.id`, the journal's rowid, `artifacts.id` or `events.id` at the time.
    pub ref_id: i64,
    /// Unix seconds, UTC; none for an artifact that has no time.
    pub time: Option<i64>,
    /// The timeline category (`File system`, `Program execution`, ...).
    pub category: String,
    /// The time type, artifact category, or event provider and id.
    pub source: String,
    /// Path, artifact name or event summary.
    pub name: String,
    pub detail: String,
}

/// The timeline category an artifact category belongs to (the same grouping the Timeline tab uses).
pub fn timeline_category(artifact_category: &str) -> &'static str {
    match artifact_category {
        "Program execution" | "ShimCache" | "Autorun" => "Program execution",
        "Jump List" | "LNK file" | "MRU list" | "Shellbag" | "Windows Timeline" => "File/folder opening",
        "Recycle Bin" => "Deleted file",
        "USB device" | "Mounted device" => "Device",
        "Network" | "Network interface" => "Network",
        "Local account" => "Account",
        c if c.starts_with("Web ") => "Web activity",
        _ => "System",
    }
}

/// The kinds of row the Timeline, Artifacts and Events tabs bookmark.
const TIMELINE_KINDS: &[&str] = &["file", "journal", "artifact", "event", "email", "carved", "keyword", "import"];

impl Case {
    /// Bookmark these timeline rows in `folder` with one comment. Rows already bookmarked in that folder are left
    /// alone. Returns how many were added.
    pub fn bookmark_timeline(&mut self, marks: &[TimelineMark], folder: &str, comment: &str) -> Result<usize> {
        self.bookmark_timeline_flagged(marks, folder, comment, "")
    }

    /// As `bookmark_timeline`, and flag the new bookmarks (an empty flag leaves them unflagged).
    pub fn bookmark_timeline_flagged(&mut self, marks: &[TimelineMark], folder: &str, comment: &str, flag: &str) -> Result<usize> {
        let ids = self.add_marks_of(marks, folder, comment, TIMELINE_KINDS)?;
        if !flag.is_empty() {
            self.set_flag(&ids, flag)?;
        }
        let added = ids.len();
        self.log("bookmark-timeline", &format!("{added} timeline row(s) bookmarked in \"{folder}\": {comment}"))?;
        Ok(added)
    }

    /// Bookmark rows of the `artifacts` table (by id) in `folder`; they are stored like timeline rows.
    pub fn bookmark_artifacts(&mut self, ids: &[i64], folder: &str, comment: &str) -> Result<usize> {
        self.bookmark_artifacts_flagged(ids, folder, comment, "")
    }

    /// As `bookmark_artifacts`, and flag the new bookmarks.
    pub fn bookmark_artifacts_flagged(&mut self, ids: &[i64], folder: &str, comment: &str, flag: &str) -> Result<usize> {
        let mut marks = Vec::new();
        {
            let mut st = self.conn.prepare("SELECT volume_id, category, name, COALESCE(detail, ''), time FROM artifacts WHERE id = ?")?;
            for &id in ids {
                if let Some(m) = st
                    .query_row([id], |r| {
                        let category: String = r.get(1)?;
                        Ok(TimelineMark { kind: "artifact".into(), volume_id: r.get(0)?, ref_id: id, time: r.get(4)?, category: timeline_category(&category).into(), source: category, name: r.get(2)?, detail: r.get(3)? })
                    })
                    .optional()?
                {
                    marks.push(m);
                }
            }
        }
        let new_ids = self.add_marks_of(&marks, folder, comment, TIMELINE_KINDS)?;
        if !flag.is_empty() {
            self.set_flag(&new_ids, flag)?;
        }
        let added = new_ids.len();
        self.log("bookmark-artifacts", &format!("{added} artifact row(s) bookmarked in \"{folder}\": {comment}"))?;
        Ok(added)
    }

    /// Bookmark rows of the `events` table (by id) in `folder`; they are stored like timeline rows.
    pub fn bookmark_events(&mut self, ids: &[i64], folder: &str, comment: &str) -> Result<usize> {
        self.bookmark_events_flagged(ids, folder, comment, "")
    }

    /// As `bookmark_events`, and flag the new bookmarks.
    pub fn bookmark_events_flagged(&mut self, ids: &[i64], folder: &str, comment: &str, flag: &str) -> Result<usize> {
        let mut marks = Vec::new();
        {
            let mut st = self.conn.prepare(
                "SELECT l.volume_id, e.provider || ' ' || e.event_id, COALESCE(e.summary, ''), COALESCE(e.data, ''), e.time
                 FROM events e JOIN event_logs l ON l.id = e.log_id WHERE e.id = ?",
            )?;
            for &id in ids {
                if let Some(m) = st
                    .query_row([id], |r| Ok(TimelineMark { kind: "event".into(), volume_id: r.get(0)?, ref_id: id, time: r.get(4)?, category: "Event log".into(), source: r.get(1)?, name: r.get(2)?, detail: r.get(3)? }))
                    .optional()?
                {
                    marks.push(m);
                }
            }
        }
        let new_ids = self.add_marks_of(&marks, folder, comment, TIMELINE_KINDS)?;
        if !flag.is_empty() {
            self.set_flag(&new_ids, flag)?;
        }
        let added = new_ids.len();
        self.log("bookmark-events", &format!("{added} event(s) bookmarked in \"{folder}\": {comment}"))?;
        Ok(added)
    }

    /// Bookmarks for carved files, rows of a tool's output and keyword searches (see `flags.rs`); returns their ids.
    pub(crate) fn add_snapshot_marks(&mut self, marks: &[TimelineMark], folder: &str, comment: &str) -> Result<Vec<i64>> {
        self.add_marks_of(marks, folder, comment, &["carved", "tool-result", "keyword-search", "keyword-hit", "email"])
    }

    fn add_marks_of(&mut self, marks: &[TimelineMark], folder: &str, comment: &str, allowed: &[&str]) -> Result<Vec<i64>> {
        if let Some(m) = marks.iter().find(|m| !allowed.contains(&m.kind.as_str())) {
            return other(format!("unknown timeline row kind \"{}\"", m.kind));
        }
        let at = now_utc();
        let tx = self.conn.transaction()?;
        let mut added: Vec<i64> = Vec::new();
        {
            let mut exists = tx.prepare(
                "SELECT 1 FROM bookmark_items i JOIN bookmarks b ON b.id = i.bookmark_id
                 WHERE b.folder = ?1 AND i.kind = ?2 AND IFNULL(i.volume_id, 0) = IFNULL(?3, 0) AND i.time IS ?4 AND i.source = ?5 AND i.name = ?6",
            )?;
            let mut file = tx.prepare("SELECT id, path FROM files WHERE id = ?1")?;
            let mut ins = tx.prepare("INSERT INTO bookmarks(file_id, folder, path, comment, created_at) VALUES (?, ?, ?, ?, ?)")?;
            let mut ins_item = tx.prepare("INSERT INTO bookmark_items(bookmark_id, kind, volume_id, ref_id, time, category, source, name, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")?;
            for m in marks {
                if exists.exists(params![folder, m.kind, m.volume_id, m.time, m.source, m.name])? {
                    continue;
                }
                let (file_id, path) = if m.kind == "file" {
                    match file.query_row([m.ref_id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))).optional()? {
                        Some((id, p)) => (Some(id), Some(p)),
                        None => (None, None),
                    }
                } else {
                    (None, None)
                };
                ins.execute(params![file_id, folder, path, comment, at])?;
                let id = tx.last_insert_rowid();
                ins_item.execute(params![id, m.kind, m.volume_id, m.ref_id, m.time, m.category, m.source, m.name, m.detail])?;
                added.push(id);
            }
        }
        tx.commit()?;
        Ok(added)
    }

    /// Remove the bookmarks of these timeline rows, in every folder. Returns how many bookmarks were removed.
    pub fn unbookmark_timeline(&mut self, marks: &[TimelineMark]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let mut removed = 0;
        {
            let mut del = tx.prepare(
                "DELETE FROM bookmarks WHERE id IN (
                    SELECT i.bookmark_id FROM bookmark_items i
                    WHERE i.kind = ?1 AND IFNULL(i.volume_id, 0) = IFNULL(?2, 0) AND i.time IS ?3 AND i.source = ?4 AND i.name = ?5)",
            )?;
            for m in marks {
                removed += del.execute(params![m.kind, m.volume_id, m.time, m.source, m.name])?;
            }
        }
        tx.commit()?;
        self.log("unbookmark-timeline", &format!("{removed} timeline bookmark(s) removed"))?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case() -> (Case, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("hfs_timemarks_{}_{:?}", std::process::id(), std::thread::current().id()).replace(['(', ')', ' '], "_"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.hfscase");
        let _ = std::fs::remove_file(&path);
        let case = Case::create(&path, "t", "e").unwrap();
        case.conn
            .execute_batch(
                "INSERT INTO evidence(id,label,path,format,size_bytes,added_at) VALUES (1,'Laptop','x','E01',1,'t');
                 INSERT INTO volumes(id,evidence_id,idx,scheme,start_lba,sectors,fs) VALUES (1,1,3,'GPT',0,0,'NTFS');
                 INSERT INTO files(id,volume_id,record,seq,parent,name,path,is_dir,deleted,size,created,modified) VALUES (7,1,10,1,5,'a.txt','Users/a.txt',0,0,5,100,200);",
            )
            .unwrap();
        (case, path)
    }

    fn mark(kind: &str, ref_id: i64, time: i64, source: &str, name: &str) -> TimelineMark {
        TimelineMark { kind: kind.into(), volume_id: Some(1), ref_id, time: Some(time), category: "Program execution".into(), source: source.into(), name: name.into(), detail: "Source: BAM; Run count: 3".into() }
    }

    #[test]
    fn every_kind_of_row_can_be_bookmarked_once_per_folder_and_removed() {
        let (mut case, _) = case();
        let marks = vec![mark("artifact", 1, 1_000, "Program execution", "notepad.exe"), mark("event", 2, 1_001, "Security 4624", "alice logged on"), mark("journal", 3, 1_002, "Journal", "Users/a.txt"), mark("file", 7, 200, "Modified", "Users/a.txt")];
        assert_eq!(case.bookmark_timeline(&marks, "Timeline", "found it").unwrap(), 4);
        // The same rows in the same folder are not added twice; another folder gets its own bookmarks.
        assert_eq!(case.bookmark_timeline(&marks, "Timeline", "again").unwrap(), 0);
        assert_eq!(case.bookmark_timeline(&marks[..1], "Second", "also").unwrap(), 1);
        // The same file at another time (Created) is a different row.
        assert_eq!(case.bookmark_timeline(&[mark("file", 7, 100, "Created", "Users/a.txt")], "Timeline", "made").unwrap(), 1);

        let all = case.bookmarks().unwrap();
        assert_eq!(all.len(), 6);
        let art = all.iter().find(|b| b.item.as_ref().is_some_and(|i| i.kind == "artifact") && b.folder == "Timeline").unwrap();
        let item = art.item.as_ref().unwrap();
        assert_eq!((item.time, item.name.as_str(), item.source.as_str(), item.detail.as_str()), (Some(1_000), "notepad.exe", "Program execution", "Source: BAM; Run count: 3"));
        assert_eq!((art.comment.as_str(), art.evidence.as_deref(), art.path.as_deref()), ("found it", Some("Laptop"), None));
        // A file time is also an ordinary file bookmark: it has the file's path.
        let file = all.iter().find(|b| b.item.as_ref().is_some_and(|i| i.kind == "file" && i.source == "Modified")).unwrap();
        assert_eq!(file.path.as_deref(), Some("Users/a.txt"));
        assert!(case.recent_log(10).unwrap().iter().any(|l| l.action == "bookmark-timeline" && l.detail.contains("4 timeline row(s) bookmarked in \"Timeline\"")));

        // Removing finds the rows by what they are, in every folder, and leaves the others.
        assert_eq!(case.unbookmark_timeline(&marks[..1]).unwrap(), 2);
        assert_eq!(case.bookmarks().unwrap().len(), 4);
        assert_eq!(case.unbookmark_timeline(&marks[..1]).unwrap(), 0);
    }

    #[test]
    fn bad_kinds_are_refused_and_vanished_files_still_bookmark() {
        let (mut case, _) = case();
        assert!(case.bookmark_timeline(&[mark("nonsense", 1, 1, "x", "y")], "F", "c").is_err());
        assert_eq!(case.bookmarks().unwrap().len(), 0);
        // A file row that is no longer in the listing keeps the bookmark with the snapshot and no file.
        assert_eq!(case.bookmark_timeline(&[mark("file", 999, 5, "Modified", "gone/x.txt")], "F", "c").unwrap(), 1);
        let b = &case.bookmarks().unwrap()[0];
        assert!(b.path.is_none() && b.item.as_ref().unwrap().name == "gone/x.txt");
        // Deleting a bookmark takes its snapshot with it.
        case.conn.execute("DELETE FROM bookmarks", []).unwrap();
        let n: i64 = case.conn.query_row("SELECT COUNT(*) FROM bookmark_items", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
    }
}
