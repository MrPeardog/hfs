//! Flags and details on bookmarks. A flag says why something was bookmarked (follow up, interesting, relevant, ...) and
//! gives it a colour wherever it is shown; the details row keeps what part of the item matters (the selected text or
//! bytes of a file, a picture's metadata, the hit and its context).
//!
//! Also here: bookmarks for things that are not a file row of the case: a carved file, a row of a tool's output, a
//! keyword search itself. They are stored like timeline rows (`bookmark_items`) with their own kinds.

use std::collections::HashMap;

use rusqlite::{params, OptionalExtension};

use crate::timemarks::TimelineMark;
use crate::{now_utc, other, Case, Result};

pub struct Flag {
    pub name: &'static str,
    pub about: &'static str,
    /// The colour shown for it.
    pub rgb: (u8, u8, u8),
}

/// The flags, in menu order. An empty flag means "bookmarked, not flagged".
pub const FLAGS: &[Flag] = &[
    Flag { name: "Follow up", about: "Come back to this", rgb: (230, 140, 40) },
    Flag { name: "Interesting", about: "Worth a closer look", rgb: (60, 130, 220) },
    Flag { name: "Relevant", about: "Relevant to the matter", rgb: (60, 170, 90) },
    Flag { name: "Exculpatory", about: "Points away from the suspect", rgb: (30, 160, 160) },
    Flag { name: "Not relevant", about: "Reviewed, not relevant", rgb: (140, 140, 140) },
    Flag { name: "Do not review", about: "Privileged or out of scope", rgb: (200, 70, 70) },
    Flag { name: MISMATCH_RED, about: "Signature analysis: an executable, or one known kind of file wearing the extension of another", rgb: (220, 40, 40) },
    Flag { name: MISMATCH_YELLOW, about: "Signature analysis: the content does not fit the extension (unrecognised content, or an unknown extension)", rgb: (235, 200, 30) },
];

/// Flags the signature analysis sets.
pub const MISMATCH_RED: &str = "Mismatch RED";
pub const MISMATCH_YELLOW: &str = "Mismatch YELLOW";

/// Content kinds that are programs: a program under any other extension is the serious case.
const PROGRAM_TYPES: &[&str] = &["Windows executable (PE)", "ELF executable", "Mach-O executable", "Java class", "Dalvik executable"];

/// RED or YELLOW for a file the signature analysis called a mismatch: `detected` is what its header says and
/// `expected` what its extension says. RED: a program, or a recognised kind of file whose extension names a different
/// kind. YELLOW: anything else (nothing recognised but the extension implies a type, or a recognised kind with an
/// extension that kind does not use and no other kind claims).
pub fn mismatch_colour(detected: &str, expected: Option<&str>) -> &'static str {
    let recognised = !detected.starts_with('(') && detected != "Text";
    if PROGRAM_TYPES.contains(&detected) || (recognised && expected.is_some()) {
        MISMATCH_RED
    } else {
        MISMATCH_YELLOW
    }
}

pub fn flag(name: &str) -> Option<&'static Flag> {
    FLAGS.iter().find(|f| f.name.eq_ignore_ascii_case(name))
}

/// The canonical spelling of a flag name; empty stays empty; anything else is an error.
fn canonical(name: &str) -> Result<&'static str> {
    if name.trim().is_empty() {
        return Ok("");
    }
    match flag(name.trim()) {
        Some(f) => Ok(f.name),
        None => other(format!("unknown flag \"{name}\" (known: {})", FLAGS.iter().map(|f| f.name).collect::<Vec<_>>().join(", "))),
    }
}

impl Case {
    /// Flag every file of a volume whose stored signature status is MISMATCH: RED or YELLOW (see [`mismatch_colour`]).
    /// A file you already flagged yourself keeps your flag. Returns (red, yellow) counts of files flagged.
    pub fn flag_signature_mismatches(&mut self, evidence_id: i64, part: usize) -> Result<(usize, usize)> {
        let rows: Vec<(i64, String, Option<String>)> = {
            let mut st = self.conn.prepare(
                "SELECT h.file_id, COALESCE(h.sig_type, ''), h.expected_type FROM hashes h \
                 JOIN files f ON f.id = h.file_id JOIN volumes v ON v.id = f.volume_id \
                 WHERE v.evidence_id = ?1 AND v.idx = ?2 AND h.status = 'MISMATCH' \
                 AND NOT EXISTS (SELECT 1 FROM bookmarks b JOIN bookmark_details d ON d.bookmark_id = b.id \
                                 WHERE b.file_id = h.file_id AND COALESCE(d.flag, '') NOT IN ('', ?3, ?4))",
            )?;
            let found = st.query_map(params![evidence_id, part as i64, MISMATCH_RED, MISMATCH_YELLOW], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
            found
        };
        let (mut red, mut yellow) = (Vec::new(), Vec::new());
        for (id, detected, expected) in rows {
            let list = if mismatch_colour(&detected, expected.as_deref()) == MISMATCH_RED { &mut red } else { &mut yellow };
            if !list.contains(&id) {
                list.push(id);
            }
        }
        if !red.is_empty() {
            self.flag_files(&red, MISMATCH_RED)?;
        }
        if !yellow.is_empty() {
            self.flag_files(&yellow, MISMATCH_YELLOW)?;
        }
        self.log("flag-signature-mismatches", &format!("evidence {evidence_id} partition {part}: {} RED, {} YELLOW", red.len(), yellow.len()))?;
        Ok((red.len(), yellow.len()))
    }

    /// Take the signature scan's RED/YELLOW flags out of the Bookmarks: bookmarks the scan made itself (a plain file
    /// bookmark with the comment "flagged Mismatch ...") are deleted; a bookmark you made that the scan then flagged
    /// keeps existing and only loses the mismatch flag. The MISMATCH status stays in the file list. Returns (deleted, flags cleared).
    pub fn remove_signature_mismatch_bookmarks(&mut self) -> Result<(usize, usize)> {
        let tx = self.conn.transaction()?;
        let deleted = tx.execute(
            "DELETE FROM bookmarks WHERE id IN (SELECT b.id FROM bookmarks b JOIN bookmark_details d ON d.bookmark_id = b.id \
             WHERE d.flag IN (?1, ?2) AND b.comment IN ('flagged Mismatch RED', 'flagged Mismatch YELLOW') \
             AND COALESCE(d.what, '') = '' AND b.id NOT IN (SELECT bookmark_id FROM bookmark_items))",
            params![MISMATCH_RED, MISMATCH_YELLOW],
        )?;
        let cleared = tx.execute("UPDATE bookmark_details SET flag = '' WHERE flag IN (?1, ?2)", params![MISMATCH_RED, MISMATCH_YELLOW])?;
        tx.commit()?;
        self.log("remove-signature-mismatch-bookmarks", &format!("{deleted} bookmark(s) made by the signature scan deleted, {cleared} other mismatch flag(s) cleared"))?;
        Ok((deleted, cleared))
    }

    /// Set (or, with an empty name, clear) the flag of these bookmarks.
    pub fn set_flag(&mut self, bookmark_ids: &[i64], flag_name: &str) -> Result<usize> {
        let flag = canonical(flag_name)?;
        let tx = self.conn.transaction()?;
        let mut n = 0;
        {
            let mut up = tx.prepare("INSERT INTO bookmark_details(bookmark_id, flag) SELECT id, ? FROM bookmarks WHERE id = ? ON CONFLICT(bookmark_id) DO UPDATE SET flag = excluded.flag")?;
            for id in bookmark_ids {
                n += up.execute(params![flag, id])?;
            }
        }
        tx.commit()?;
        self.log("flag", &format!("{n} bookmark(s) flagged \"{flag}\""))?;
        Ok(n)
    }

    /// Flag files. A file with no bookmark gets one (folder "My Bookmarks"); a file with bookmarks has all of them
    /// flagged. An empty flag clears the flag and keeps the bookmarks.
    pub fn flag_files(&mut self, file_ids: &[i64], flag_name: &str) -> Result<usize> {
        let flag = canonical(flag_name)?;
        let at = now_utc();
        let tx = self.conn.transaction()?;
        let mut n = 0;
        {
            let mut have = tx.prepare("SELECT id FROM bookmarks WHERE file_id = ? AND id NOT IN (SELECT bookmark_id FROM bookmark_items)")?;
            let mut add = tx.prepare("INSERT INTO bookmarks(file_id, folder, path, comment, created_at) SELECT id, 'My Bookmarks', path, ?, ? FROM files WHERE id = ?")?;
            let mut up = tx.prepare("INSERT INTO bookmark_details(bookmark_id, flag) VALUES (?, ?) ON CONFLICT(bookmark_id) DO UPDATE SET flag = excluded.flag")?;
            for fid in file_ids {
                let mut ids: Vec<i64> = have.query_map([fid], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
                if ids.is_empty() && !flag.is_empty() {
                    if add.execute(params![format!("flagged {flag}"), at, fid])? == 1 {
                        ids.push(tx.last_insert_rowid());
                    }
                }
                for id in ids {
                    n += up.execute(params![id, flag])?;
                }
            }
        }
        tx.commit()?;
        self.log("flag-files", &format!("{n} file bookmark(s) flagged \"{flag}\""))?;
        Ok(n)
    }

    /// Bookmark a part of a file: the selected text or bytes (`what` = `selection`), the metadata of a picture
    /// (`metadata`), a keyword hit with its context (`keyword`). Returns the new bookmark's id.
    pub fn bookmark_file_excerpt(&mut self, file_id: i64, what: &str, excerpt: &str, offset: Option<i64>, length: Option<i64>, folder: &str, comment: &str, flag_name: &str) -> Result<i64> {
        let flag = canonical(flag_name)?;
        let tx = self.conn.transaction()?;
        let path: Option<String> = tx.query_row("SELECT path FROM files WHERE id = ?", [file_id], |r| r.get(0)).optional()?;
        let Some(path) = path else { return other(format!("file {file_id} is not in the case")) };
        tx.execute("INSERT INTO bookmarks(file_id, folder, path, comment, created_at) VALUES (?, ?, ?, ?, ?)", params![file_id, folder, path, comment, now_utc()])?;
        let id = tx.last_insert_rowid();
        tx.execute("INSERT INTO bookmark_details(bookmark_id, flag, what, excerpt, offset, length) VALUES (?, ?, ?, ?, ?, ?)", params![id, flag, what, excerpt, offset, length])?;
        tx.commit()?;
        self.log("bookmark-excerpt", &format!("{what} of {path} bookmarked in \"{folder}\""))?;
        Ok(id)
    }

    /// Bookmark things that are not rows of the file table (carved files, rows of a tool's output, a keyword search);
    /// each is a `TimelineMark` of kind `carved`, `tool-result`, `keyword-search` or `keyword-hit`. Flagged when `flag_name` is not empty.
    pub fn bookmark_snapshots(&mut self, marks: &[TimelineMark], folder: &str, comment: &str, flag_name: &str) -> Result<usize> {
        let flag = canonical(flag_name)?;
        let added = self.add_snapshot_marks(marks, folder, comment)?;
        if !flag.is_empty() && !added.is_empty() {
            self.set_flag(&added, flag)?;
        }
        self.log("bookmark-snapshots", &format!("{} item(s) bookmarked in \"{folder}\": {comment}", added.len()))?;
        Ok(added.len())
    }

    /// The rows (0-based, as bookmarked) of one tool-output file that carry a bookmark; `source` is the bookmark's source
    /// text, `<tool> - <file> (<run time>)`.
    pub fn tool_result_marks(&self, source: &str) -> Result<std::collections::HashSet<i64>> {
        let mut st = self.conn.prepare("SELECT ref_id FROM bookmark_items WHERE kind = 'tool-result' AND source = ? AND ref_id IS NOT NULL")?;
        let rows = st.query_map(params![source], |r| r.get::<_, i64>(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The file ids of these paths on a volume (a path that is not in the case is skipped).
    pub fn file_ids_by_path(&self, volume_id: i64, paths: &[String]) -> Result<Vec<i64>> {
        let mut st = self.conn.prepare("SELECT id FROM files WHERE volume_id = ? AND path = ?")?;
        let mut out = Vec::new();
        for p in paths {
            if let Some(id) = st.query_row(params![volume_id, p], |r| r.get::<_, i64>(0)).optional()? {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// Flag every file the entropy test judged "encrypted" (volume-wide tests have no file and are skipped).
    pub fn flag_encrypted_files(&mut self, flag_name: &str) -> Result<usize> {
        let ids: Vec<i64> = {
            let mut st = self.conn.prepare("SELECT DISTINCT f.id FROM entropy_tests t JOIN files f ON f.id = t.file_id WHERE t.verdict = 'encrypted'")?;
            let rows = st.query_map([], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        self.flag_files(&ids, flag_name)
    }

    /// Every file that carries a bookmark, with its flag (empty when it is bookmarked but not flagged).
    pub fn file_flags(&self) -> Result<HashMap<i64, String>> {
        let mut st = self.conn.prepare("SELECT b.file_id, COALESCE(MAX(d.flag), '') FROM bookmarks b LEFT JOIN bookmark_details d ON d.bookmark_id = b.id WHERE b.file_id IS NOT NULL GROUP BY b.file_id")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case() -> Case {
        let dir = std::env::temp_dir().join(format!("hfs_flags_{}_{:?}", std::process::id(), std::thread::current().id()).replace(['(', ')', ' '], "_"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.hfscase");
        let _ = std::fs::remove_file(&path);
        let case = Case::create(&path, "t", "e").unwrap();
        case.conn
            .execute_batch(
                "INSERT INTO evidence(id,label,path,format,size_bytes,added_at) VALUES (1,'Laptop','x','E01',1,'t');
                 INSERT INTO volumes(id,evidence_id,idx,scheme,start_lba,sectors,fs) VALUES (1,1,3,'GPT',0,0,'NTFS');
                 INSERT INTO files(id,volume_id,record,seq,parent,name,path,is_dir,deleted,size,created,modified) VALUES (7,1,10,1,5,'a.txt','Users/a.txt',0,0,5,100,200), (8,1,11,1,5,'b.txt','Users/b.txt',0,0,5,100,200);",
            )
            .unwrap();
        case
    }

    #[test]
    fn mismatches_are_coloured_red_or_yellow_and_your_own_flags_survive() {
        assert_eq!(mismatch_colour("Windows executable (PE)", None), MISMATCH_RED, "a program under an unknown extension");
        assert_eq!(mismatch_colour("JPEG image", Some("Windows executable (PE)")), MISMATCH_RED, "one known kind under another's extension");
        assert_eq!(mismatch_colour("(unrecognized)", Some("JPEG image")), MISMATCH_YELLOW, "nothing recognised");
        assert_eq!(mismatch_colour("Text", Some("PNG image")), MISMATCH_YELLOW);
        assert_eq!(mismatch_colour("PDF document", None), MISMATCH_YELLOW, "a known kind under an extension nobody claims");

        let mut c = case();
        c.conn
            .execute_batch(
                "INSERT INTO files(id,volume_id,record,seq,parent,name,path,is_dir,deleted,size,created,modified) VALUES (9,1,12,1,5,'c.jpg','Users/c.jpg',0,0,5,100,200), (10,1,13,1,5,'d.dat','Users/d.dat',0,0,5,100,200);
                 INSERT INTO hashes(file_id,stream,status,sig_type,expected_type,hashed_at) VALUES (7,'','MISMATCH','Windows executable (PE)','JPEG image','t'), (8,'','MISMATCH','(unrecognized)','JPEG image','t'), (9,'','Match','JPEG image',NULL,'t'), (10,'','MISMATCH','PDF document',NULL,'t');",
            )
            .unwrap();
        c.flag_files(&[10], "Interesting").unwrap(); // the examiner's own flag
        assert_eq!(c.flag_signature_mismatches(1, 3).unwrap(), (1, 1), "file 10 is left to the examiner's flag");
        let f = c.file_flags().unwrap();
        assert_eq!((f[&7].as_str(), f[&8].as_str(), f[&10].as_str()), (MISMATCH_RED, MISMATCH_YELLOW, "Interesting"));
        assert!(!f.contains_key(&9), "a matching file is not flagged");
        assert_eq!(c.flag_signature_mismatches(1, 3).unwrap(), (1, 1), "running it again changes nothing and makes no second bookmark");
        assert_eq!(c.bookmarks().unwrap().len(), 3);
    }

    #[test]
    fn scan_made_mismatch_bookmarks_can_be_removed_and_yours_stay() {
        let mut c = case();
        c.conn
            .execute_batch("INSERT INTO hashes(file_id,stream,status,sig_type,expected_type,hashed_at) VALUES (7,'','MISMATCH','Windows executable (PE)','JPEG image','t'), (8,'','MISMATCH','(unrecognized)','JPEG image','t');")
            .unwrap();
        c.bookmark_files(&[8], "My Bookmarks", "mine").unwrap(); // the examiner bookmarked file 8 first
        c.flag_signature_mismatches(1, 3).unwrap();
        assert_eq!(c.bookmarks().unwrap().len(), 2);
        assert_eq!(c.remove_signature_mismatch_bookmarks().unwrap(), (1, 1), "file 7's scan bookmark goes; file 8 keeps its own bookmark and loses only the flag");
        let left = c.bookmarks().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(c.file_flags().unwrap()[&8], "");
        assert_eq!(c.remove_signature_mismatch_bookmarks().unwrap(), (0, 0));
        // The MISMATCH status itself is untouched.
        let n: i64 = c.conn.query_row("SELECT COUNT(*) FROM hashes WHERE status = 'MISMATCH'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2);
    }

    #[test]
    fn flags_are_set_cleared_and_validated() {
        let mut c = case();
        assert_eq!(c.flag_files(&[7, 8], "follow up").unwrap(), 2, "a file with no bookmark gets one");
        let f = c.file_flags().unwrap();
        assert_eq!((f[&7].as_str(), f[&8].as_str()), ("Follow up", "Follow up"), "names are stored in their canonical spelling");
        assert_eq!(c.flag_files(&[7], "Relevant").unwrap(), 1, "the same bookmark, new flag");
        assert_eq!(c.file_flags().unwrap()[&7], "Relevant");
        assert_eq!(c.bookmarks().unwrap().len(), 2, "flagging twice did not make a second bookmark");
        assert_eq!(c.flag_files(&[8], "").unwrap(), 1, "clearing keeps the bookmark");
        assert_eq!((c.file_flags().unwrap()[&8].as_str(), c.bookmarks().unwrap().len()), ("", 2));
        assert_eq!(c.flag_files(&[99], "Interesting").unwrap(), 0, "a file that is not there is skipped");
        assert!(c.flag_files(&[7], "Spicy").is_err());
        // Flagging an existing plain bookmark in another folder
        c.bookmark_files(&[7], "Other", "x").unwrap();
        assert_eq!(c.flag_files(&[7], "Exculpatory").unwrap(), 2, "every bookmark of the file");
        let ids: Vec<i64> = c.bookmarks().unwrap().iter().map(|b| b.id).collect();
        assert_eq!(c.set_flag(&ids, "Do not review").unwrap(), 3);
    }

    #[test]
    fn a_selection_and_other_things_can_be_bookmarked_with_their_details() {
        let mut c = case();
        let id = c.bookmark_file_excerpt(7, "selection", "the secret plan", Some(12), Some(15), "Findings", "in the note", "Interesting").unwrap();
        let b = c.bookmarks().unwrap().into_iter().find(|b| b.id == id).unwrap();
        assert_eq!((b.flag.as_str(), b.what.as_str(), b.excerpt.as_deref(), b.offset, b.length), ("Interesting", "selection", Some("the secret plan"), Some(12), Some(15)));
        assert!(c.bookmark_file_excerpt(99, "selection", "x", None, None, "F", "", "").is_err());
        let marks = vec![
            TimelineMark { kind: "carved".into(), volume_id: Some(1), ref_id: 5, time: None, category: "Carved file".into(), source: "jpg".into(), name: "carved at 0x1000".into(), detail: "SHA-256 abc".into() },
            TimelineMark { kind: "tool-result".into(), volume_id: None, ref_id: 0, time: Some(5), category: "Tool result".into(), source: "PECmd".into(), name: "CMD.EXE".into(), detail: "Run count: 3".into() },
            TimelineMark { kind: "keyword-search".into(), volume_id: None, ref_id: 0, time: None, category: "Keyword search".into(), source: "case".into(), name: "terms: alpha, beta".into(), detail: "12 hits".into() },
        ];
        assert_eq!(c.bookmark_snapshots(&marks, "Findings", "from tools", "Follow up").unwrap(), 3);
        assert_eq!(c.bookmark_snapshots(&marks, "Findings", "again", "").unwrap(), 0, "once per folder");
        let all = c.bookmarks().unwrap();
        assert_eq!(all.iter().filter(|b| b.flag == "Follow up").count(), 3);
        assert!(all.iter().any(|b| b.item.as_ref().is_some_and(|i| i.kind == "tool-result" && i.source == "PECmd")));
        assert!(c.bookmark_snapshots(&[TimelineMark { kind: "bogus".into(), ..marks[0].clone() }], "F", "", "").is_err());
    }

    #[test]
    fn paths_resolve_and_encrypted_files_are_flagged_and_reported() {
        let mut c = case();
        assert_eq!(c.file_ids_by_path(1, &["Users/b.txt".to_string(), "nope".to_string()]).unwrap(), vec![8]);
        c.conn.execute("INSERT INTO entropy_tests(volume_id,file_id,bytes,total_bytes,entropy,chi_p,serial,blocks,random_blocks,verdict,confidence,notes,profile,tested_at) VALUES (1,7,5,5,7.99,0.5,0.0,1,1,'encrypted','high','','','t')", []).unwrap();
        assert_eq!(c.flag_encrypted_files("Follow up").unwrap(), 1);
        assert_eq!(c.file_flags().unwrap()[&7], "Follow up");
        let id = c.bookmark_file_excerpt(8, "selection", "secret <b>text</b>", Some(4), Some(18), "Text selections", "bytes 4-22", "Relevant").unwrap();
        let out = c.path().with_file_name("flagged-report.html");
        let _ = std::fs::remove_file(&out);
        crate::report::quick_report(&c, &out, &crate::report::ReportOptions::default()).unwrap();
        let html = std::fs::read_to_string(&out).unwrap();
        assert!(html.contains(">Relevant</span>") && html.contains("secret &lt;b&gt;text&lt;/b&gt;"), "flag badge and escaped excerpt (bookmark {id})");
    }
}
