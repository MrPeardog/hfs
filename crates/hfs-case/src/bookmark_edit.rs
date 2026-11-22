//! Looking after bookmarks once they exist: rename a folder (or merge it into another), delete a folder, move bookmarks
//! to another folder, change their comments and delete them. A folder exists as long as a bookmark is in it.
//!
//! A bookmark that is already in the folder it is moved to (the same file, or the same timeline row) is not added a
//! second time: when moving it stays where it is, when a folder is renamed or merged the duplicate is dropped.

use rusqlite::{params, Transaction};

use crate::{other, Case, Result};

/// Is there a bookmark in folder ?2 that says the same as bookmark ?1 (the same timeline row, or the same file with the
/// same comment)?
const TWIN: &str = "SELECT 1 FROM bookmarks a
    JOIN bookmarks b ON b.folder = ?2 AND b.id <> a.id
    LEFT JOIN bookmark_items ai ON ai.bookmark_id = a.id
    LEFT JOIN bookmark_items bi ON bi.bookmark_id = b.id
    WHERE a.id = ?1 AND (
        (ai.bookmark_id IS NOT NULL AND bi.bookmark_id IS NOT NULL AND ai.kind = bi.kind AND IFNULL(ai.volume_id, 0) = IFNULL(bi.volume_id, 0)
            AND ai.time IS bi.time AND ai.source = bi.source AND ai.name = bi.name)
        OR (ai.bookmark_id IS NULL AND bi.bookmark_id IS NULL AND a.file_id IS NOT NULL AND a.file_id = b.file_id AND a.comment = b.comment))
    LIMIT 1";

/// Move these bookmarks into `folder`; returns (moved, twins). A twin is left in place, or deleted when `drop_twins`.
fn move_into(tx: &Transaction, ids: &[i64], folder: &str, drop_twins: bool) -> Result<(usize, usize)> {
    let (mut moved, mut twins) = (0, 0);
    let mut twin = tx.prepare(TWIN)?;
    let mut mv = tx.prepare("UPDATE bookmarks SET folder = ?2 WHERE id = ?1 AND folder <> ?2")?;
    let mut del = tx.prepare("DELETE FROM bookmarks WHERE id = ?1")?;
    for &id in ids {
        if twin.exists(params![id, folder])? {
            twins += 1;
            if drop_twins {
                del.execute([id])?;
            }
        } else {
            moved += mv.execute(params![id, folder])?;
        }
    }
    Ok((moved, twins))
}

fn clean_folder(name: &str) -> Result<&str> {
    let n = name.trim();
    if n.is_empty() {
        return other("a bookmark folder needs a name");
    }
    Ok(n)
}

impl Case {
    /// Give the bookmarks of folder `from` the folder name `to`. When `to` already exists the two are merged and a
    /// bookmark that would then be there twice is dropped. Returns how many bookmarks moved.
    pub fn rename_bookmark_folder(&mut self, from: &str, to: &str) -> Result<usize> {
        let to = clean_folder(to)?;
        if from == to {
            return Ok(0);
        }
        let tx = self.conn.transaction()?;
        let ids: Vec<i64> = tx.prepare("SELECT id FROM bookmarks WHERE folder = ? ORDER BY id")?.query_map([from], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        if ids.is_empty() {
            return other(format!("there is no bookmark folder \"{from}\""));
        }
        let (moved, twins) = move_into(&tx, &ids, to, true)?;
        tx.commit()?;
        self.log("bookmark-folder-rename", &format!("folder \"{from}\" is now \"{to}\" ({moved} bookmark(s) moved, {twins} duplicate(s) dropped)"))?;
        Ok(moved)
    }

    /// Delete a bookmark folder with every bookmark in it. Returns how many bookmarks were deleted.
    pub fn delete_bookmark_folder(&mut self, folder: &str) -> Result<usize> {
        let n = self.conn.execute("DELETE FROM bookmarks WHERE folder = ?", [folder])?;
        self.log("bookmark-folder-delete", &format!("folder \"{folder}\" deleted with {n} bookmark(s)"))?;
        Ok(n)
    }

    /// Move bookmarks (by id) to a folder, which is created if it does not exist. Returns (moved, left where they were
    /// because the folder already holds the same bookmark).
    pub fn move_bookmarks(&mut self, ids: &[i64], folder: &str) -> Result<(usize, usize)> {
        let folder = clean_folder(folder)?;
        let tx = self.conn.transaction()?;
        let (moved, twins) = move_into(&tx, ids, folder, false)?;
        tx.commit()?;
        self.log("bookmark-move", &format!("{moved} bookmark(s) moved to \"{folder}\" ({twins} already there)"))?;
        Ok((moved, twins))
    }

    /// Replace the comment of these bookmarks. Returns how many were changed.
    pub fn set_bookmark_comment(&mut self, ids: &[i64], comment: &str) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let mut n = 0;
        {
            let mut st = tx.prepare("UPDATE bookmarks SET comment = ?2 WHERE id = ?1")?;
            for &id in ids {
                n += st.execute(params![id, comment])?;
            }
        }
        tx.commit()?;
        self.log("bookmark-comment", &format!("comment of {n} bookmark(s) set to: {comment}"))?;
        Ok(n)
    }

    /// Delete bookmarks (by id). Returns how many were deleted.
    /// Remove the plain file bookmarks (not timeline, artifact or event items) of these files, in every folder.
    pub fn unbookmark_files(&mut self, file_ids: &[i64]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let mut removed = 0;
        {
            let mut del = tx.prepare("DELETE FROM bookmarks WHERE file_id = ? AND id NOT IN (SELECT bookmark_id FROM bookmark_items)")?;
            for id in file_ids {
                removed += del.execute([id])?;
            }
        }
        tx.commit()?;
        self.log("unbookmark-files", &format!("{removed} file bookmark(s) removed"))?;
        Ok(removed)
    }

    pub fn delete_bookmarks(&mut self, ids: &[i64]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let mut n = 0;
        {
            let mut st = tx.prepare("DELETE FROM bookmarks WHERE id = ?")?;
            for &id in ids {
                n += st.execute([id])?;
            }
        }
        tx.commit()?;
        self.log("bookmark-delete", &format!("{n} bookmark(s) deleted"))?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timemarks::TimelineMark;

    fn case() -> Case {
        let dir = std::env::temp_dir().join(format!("hfs_bmedit_{}_{:?}", std::process::id(), std::thread::current().id()).replace(['(', ')', ' '], "_"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.hfscase");
        let _ = std::fs::remove_file(&path);
        let case = Case::create(&path, "t", "e").unwrap();
        case.conn
            .execute_batch(
                "INSERT INTO evidence(id,label,path,format,size_bytes,added_at) VALUES (1,'Laptop','x','E01',1,'t');
                 INSERT INTO volumes(id,evidence_id,idx,scheme,start_lba,sectors,fs) VALUES (1,1,3,'GPT',0,0,'NTFS');
                 INSERT INTO files(id,volume_id,record,seq,parent,name,path,is_dir,deleted,size,created,modified) VALUES (7,1,10,1,5,'a.txt','Users/a.txt',0,0,5,100,200), (8,1,11,1,5,'b.txt','Users/b.txt',0,0,5,100,200);
                 INSERT INTO event_logs(id,volume_id,path,name,size,events,problems,read_at) VALUES (1,1,'x','Security',1,1,0,'t');
                 INSERT INTO artifacts(id,volume_id,category,name,detail,time) VALUES (1,1,'Program execution','notepad.exe','Run count: 3',1000), (2,1,'Installed program','7-Zip','version 23',NULL), (3,1,'Local account','alice','',NULL);
                 INSERT INTO events(id,log_id,record_id,filetime,time,event_id,provider,summary,data) VALUES (1,1,1,1,1001,4624,'Security','alice logged on','user=alice');",
            )
            .unwrap();
        case
    }

    fn folders(case: &Case) -> Vec<(String, usize)> {
        let mut out: Vec<(String, usize)> = Vec::new();
        for b in case.bookmarks().unwrap() {
            match out.iter_mut().find(|(f, _)| *f == b.folder) {
                Some((_, n)) => *n += 1,
                None => out.push((b.folder, 1)),
            }
        }
        out
    }

    #[test]
    fn a_file_bookmark_can_be_ticked_and_unticked_without_touching_other_kinds() {
        let mut case = case();
        assert_eq!(case.bookmark_files(&[7, 8], "My Bookmarks", "marked").unwrap(), 2);
        assert_eq!(case.bookmark_files(&[7], "Other", "again").unwrap(), 1, "another folder is another bookmark");
        case.bookmark_artifacts(&[1], "Findings", "look").unwrap();
        assert_eq!(case.unbookmark_files(&[7]).unwrap(), 2, "every folder's bookmark of the file");
        assert_eq!(case.unbookmark_files(&[7]).unwrap(), 0);
        let left: Vec<(String, usize)> = folders(&case);
        assert!(left.contains(&("My Bookmarks".to_string(), 1)) && left.contains(&("Findings".to_string(), 1)), "{left:?}");
    }

    #[test]
    fn artifacts_and_events_are_bookmarked_like_timeline_rows_and_may_have_no_time() {
        let mut case = case();
        assert_eq!(case.bookmark_artifacts(&[1, 2, 3, 99], "Findings", "look").unwrap(), 3, "an id that is not there is skipped");
        assert_eq!(case.bookmark_artifacts(&[1, 2], "Findings", "again").unwrap(), 0, "once per folder");
        assert_eq!(case.bookmark_events(&[1], "Findings", "logon").unwrap(), 1);
        let all = case.bookmarks().unwrap();
        let art = all.iter().find(|b| b.item.as_ref().is_some_and(|i| i.name == "notepad.exe")).unwrap().item.clone().unwrap();
        assert_eq!((art.kind.as_str(), art.time, art.category.as_str(), art.source.as_str(), art.detail.as_str(), art.volume_id), ("artifact", Some(1000), "Program execution", "Program execution", "Run count: 3", Some(1)));
        let prog = all.iter().find(|b| b.item.as_ref().is_some_and(|i| i.name == "7-Zip")).unwrap().item.clone().unwrap();
        assert_eq!((prog.time, prog.category.as_str(), prog.source.as_str()), (None, "System", "Installed program"));
        let acct = all.iter().find(|b| b.item.as_ref().is_some_and(|i| i.name == "alice" && i.kind == "artifact")).unwrap().item.clone().unwrap();
        assert_eq!(acct.category, "Account");
        let ev = all.iter().find(|b| b.item.as_ref().is_some_and(|i| i.kind == "event")).unwrap().item.clone().unwrap();
        assert_eq!((ev.time, ev.category.as_str(), ev.source.as_str(), ev.name.as_str(), ev.detail.as_str()), (Some(1001), "Event log", "Security 4624", "alice logged on", "user=alice"));
        // The timeline finds the same row again by what it is: re-bookmarking from the timeline adds nothing.
        let mark = TimelineMark { kind: "artifact".into(), volume_id: Some(1), ref_id: 77, time: Some(1000), category: "Program execution".into(), source: "Program execution".into(), name: "notepad.exe".into(), detail: String::new() };
        assert_eq!(case.bookmark_timeline(&[mark.clone()], "Findings", "").unwrap(), 0);
        // A row without a time can be removed again through the same key.
        let none = TimelineMark { time: None, source: "Installed program".into(), name: "7-Zip".into(), ..mark };
        assert_eq!(case.unbookmark_timeline(&[none]).unwrap(), 1);
        assert_eq!(case.bookmarks().unwrap().len(), 3);
        assert!(case.recent_log(10).unwrap().iter().any(|l| l.action == "bookmark-events"));
    }

    #[test]
    fn folders_are_renamed_merged_and_deleted() {
        let mut case = case();
        case.bookmark_files(&[7, 8], "A", "x").unwrap();
        case.bookmark_artifacts(&[1], "A", "").unwrap();
        case.bookmark_files(&[7], "B", "x").unwrap();
        // A plain rename.
        assert_eq!(case.rename_bookmark_folder("A", "Evidence").unwrap(), 3);
        assert_eq!(folders(&case), [("B".to_string(), 1), ("Evidence".to_string(), 3)]);
        // Merging: file 7 with the same comment is already in B, so it is not there twice.
        assert_eq!(case.rename_bookmark_folder("Evidence", "B").unwrap(), 2);
        assert_eq!(folders(&case), [("B".to_string(), 3)]);
        // No-op and error cases.
        assert_eq!(case.rename_bookmark_folder("B", "B").unwrap(), 0);
        assert!(case.rename_bookmark_folder("B", "  ").is_err());
        assert!(case.rename_bookmark_folder("Nowhere", "C").is_err());
        assert_eq!(case.rename_bookmark_folder("B", " C ").unwrap(), 3, "names are trimmed");
        assert_eq!(case.delete_bookmark_folder("C").unwrap(), 3);
        assert!(case.bookmarks().unwrap().is_empty());
        let n: i64 = case.conn.query_row("SELECT COUNT(*) FROM bookmark_items", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "the snapshots go with their bookmarks");
        assert!(case.recent_log(10).unwrap().iter().any(|l| l.action == "bookmark-folder-rename" && l.detail.contains("1 duplicate(s) dropped")));
    }

    #[test]
    fn bookmarks_are_moved_commented_and_deleted() {
        let mut case = case();
        case.bookmark_files(&[7, 8], "A", "first").unwrap();
        case.bookmark_artifacts(&[1, 2], "A", "second").unwrap();
        case.bookmark_artifacts(&[1], "B", "").unwrap();
        let ids = |case: &Case, folder: &str| -> Vec<i64> { case.bookmarks().unwrap().into_iter().filter(|b| b.folder == folder).map(|b| b.id).collect() };
        let a = ids(&case, "A");
        assert_eq!(a.len(), 4);
        // Moving into a folder that holds the same artifact leaves that one behind.
        assert_eq!(case.move_bookmarks(&a, "B").unwrap(), (3, 1));
        assert_eq!((ids(&case, "A").len(), ids(&case, "B").len()), (1, 4));
        // Moving to the folder a bookmark is already in does nothing; a new folder is created by moving into it.
        assert_eq!(case.move_bookmarks(&ids(&case, "B")[..1], "B").unwrap(), (0, 0));
        assert_eq!(case.move_bookmarks(&ids(&case, "B")[..2], " New ").unwrap(), (2, 0));
        assert!(folders(&case).iter().any(|(f, n)| f == "New" && *n == 2));
        assert!(case.move_bookmarks(&a, "").is_err());
        // Comments.
        let new = ids(&case, "New");
        assert_eq!(case.set_bookmark_comment(&new, "reviewed").unwrap(), 2);
        assert!(case.bookmarks().unwrap().iter().filter(|b| b.folder == "New").all(|b| b.comment == "reviewed"));
        assert_eq!(case.set_bookmark_comment(&new, "").unwrap(), 2);
        // Deleting.
        assert_eq!(case.delete_bookmarks(&new[..1]).unwrap(), 1);
        assert_eq!(case.delete_bookmarks(&new[..1]).unwrap(), 0);
        assert_eq!(case.bookmarks().unwrap().len(), 4);
    }

    #[test]
    fn a_version_12_case_keeps_its_timeline_bookmarks_when_the_time_becomes_optional() {
        let mut c = case();
        c.bookmark_artifacts(&[1], "Findings", "kept").unwrap();
        let path = c.path().to_path_buf();
        drop(c);
        let raw = rusqlite::Connection::open(&path).unwrap();
        // The version 12 table: the time is required.
        raw.execute_batch(
            "DROP VIEW av_findings; DROP TABLE av_runs; DROP TABLE av_results; ALTER TABLE evidence DROP COLUMN removed_by; ALTER TABLE evidence DROP COLUMN removed_reason; ALTER TABLE evidence DROP COLUMN removed_at; DROP TABLE bookmark_details; DROP VIEW mail_rows; DROP TABLE message_attachments; DROP TABLE message_raw; DROP TABLE messages; DROP TABLE mail_sources;
             ALTER TABLE bookmark_items RENAME TO keep; DROP INDEX bookmark_items_time;
             CREATE TABLE bookmark_items (bookmark_id INTEGER PRIMARY KEY REFERENCES bookmarks(id) ON DELETE CASCADE, kind TEXT NOT NULL, volume_id INTEGER REFERENCES volumes(id) ON DELETE SET NULL,
                 ref_id INTEGER, time INTEGER NOT NULL, category TEXT NOT NULL, source TEXT NOT NULL, name TEXT NOT NULL, detail TEXT);
             INSERT INTO bookmark_items SELECT * FROM keep; DROP TABLE keep; CREATE INDEX bookmark_items_time ON bookmark_items (time); PRAGMA user_version = 12;",
        )
        .unwrap();
        assert!(raw.execute("INSERT INTO bookmark_items(bookmark_id,kind,category,source,name,time) VALUES (1000,'artifact','System','x','y',NULL)", []).is_err());
        drop(raw);
        let mut c = Case::open(&path).unwrap();
        let b = c.bookmarks().unwrap();
        assert_eq!((b.len(), b[0].comment.as_str(), b[0].item.as_ref().unwrap().time), (1, "kept", Some(1000)));
        assert_eq!(c.bookmark_artifacts(&[2], "Findings", "").unwrap(), 1, "a row without a time can now be bookmarked");
    }
}
