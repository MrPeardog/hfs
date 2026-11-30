//! Case notes: free text the examiner keeps with the case. The notes are saved as a text file next to the case file
//! (`<case>.notes.txt`) and every saved version is also recorded in the case (`case_notes`) with the SHA-256 of its
//! text. The newest record is the hash of record. Opening or closing the notes compares the file on disk with it
//! and says whether they agree; each save, open and close is also written to the hash-chained audit log.

use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::PathBuf;

use crate::{now_utc, Case, Result};

pub fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// One saved version of the notes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotesVersion {
    pub id: i64,
    pub saved_at: String,
    pub sha256: String,
    pub bytes: i64,
}

/// What the notes file on disk says against the hash of record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotesCheck {
    /// No notes yet: nothing recorded and no file.
    Empty,
    /// The file's hash is the hash of record.
    Verified { sha256: String, version: i64 },
    /// A record exists but the notes file is gone.
    Missing { recorded: String },
    /// The file's hash is not the hash of record: it was changed outside HFS.
    Changed { recorded: String, actual: String },
    /// A notes file exists but nothing was ever recorded for it.
    Unrecorded { actual: String },
}

impl NotesCheck {
    /// Is this a state that needs the examiner's attention?
    pub fn is_problem(&self) -> bool {
        matches!(self, NotesCheck::Missing { .. } | NotesCheck::Changed { .. } | NotesCheck::Unrecorded { .. })
    }

    /// One line for the window and the audit log.
    pub fn describe(&self) -> String {
        match self {
            NotesCheck::Empty => "no notes yet".into(),
            NotesCheck::Verified { sha256, version } => format!("hash verified: the notes file matches the hash of record (version {version}, SHA-256 {sha256})"),
            NotesCheck::Missing { recorded } => format!("NOTES FILE MISSING: the hash of record is {recorded}"),
            NotesCheck::Changed { recorded, actual } => format!("HASH MISMATCH: the notes file was changed outside HFS (record {recorded}, file {actual})"),
            NotesCheck::Unrecorded { actual } => format!("NOT RECORDED: a notes file exists with no hash of record (file {actual})"),
        }
    }
}

impl Case {
    /// Where the notes file lives: next to the case file, `<case name>.notes.txt`.
    pub fn notes_path(&self) -> PathBuf {
        self.path().with_extension("notes.txt")
    }

    /// Where pasted pictures live: a folder next to the case file, `<case name>.notes-images`.
    pub fn notes_images_dir(&self) -> PathBuf {
        self.path().with_extension("notes-images")
    }

    /// Keep a picture (PNG bytes, e.g. a screenshot pasted from the clipboard) with the notes: write it to the pictures
    /// folder under a name made from the time and its hash, log it, and return the line to put in the notes. The line
    /// carries the picture's SHA-256, so the notes' own hash vouches for the picture too.
    pub fn notes_add_image(&self, png: &[u8]) -> Result<String> {
        let hash = sha256_hex(png);
        let at = now_utc();
        let stamp: String = at.chars().filter(char::is_ascii_digit).collect();
        let name = format!("shot-{stamp}-{}.png", &hash[..8]);
        let dir = self.notes_images_dir();
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(&name);
        if !path.exists() {
            let mut f = std::fs::File::create(&path)?;
            f.write_all(png)?;
            f.sync_all()?;
        }
        self.log("notes-picture", &format!("picture added to the case notes: {name}, {} bytes, SHA-256 {hash}", png.len()))?;
        Ok(format!("[Picture: {name} | pasted {at} UTC | SHA-256 {hash}]"))
    }

    /// The newest saved version (the hash of record), if any.
    pub fn notes_latest(&self) -> Result<Option<NotesVersion>> {
        Ok(self
            .conn
            .query_row("SELECT id, saved_at, sha256, bytes FROM case_notes ORDER BY id DESC LIMIT 1", [], |r| Ok(NotesVersion { id: r.get(0)?, saved_at: r.get(1)?, sha256: r.get(2)?, bytes: r.get(3)? }))
            .optional()?)
    }

    /// Every saved version, oldest first.
    pub fn notes_history(&self) -> Result<Vec<NotesVersion>> {
        let mut st = self.conn.prepare("SELECT id, saved_at, sha256, bytes FROM case_notes ORDER BY id")?;
        let v = st.query_map([], |r| Ok(NotesVersion { id: r.get(0)?, saved_at: r.get(1)?, sha256: r.get(2)?, bytes: r.get(3)? }))?.collect::<rusqlite::Result<_>>()?;
        Ok(v)
    }

    /// The text of the newest saved version, as the case holds it.
    pub fn notes_recorded_text(&self) -> Result<Option<String>> {
        Ok(self.conn.query_row("SELECT content FROM case_notes ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).optional()?)
    }

    /// Compare the notes file with the hash of record, without logging. Also returns the file's text (empty when
    /// there is no file).
    pub fn notes_check(&self) -> Result<(NotesCheck, String)> {
        let latest = self.notes_latest()?;
        let bytes = match std::fs::read(self.notes_path()) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let text = bytes.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
        let check = match (latest, bytes) {
            (None, None) => NotesCheck::Empty,
            (None, Some(b)) => NotesCheck::Unrecorded { actual: sha256_hex(&b) },
            (Some(l), None) => NotesCheck::Missing { recorded: l.sha256 },
            (Some(l), Some(b)) => {
                let actual = sha256_hex(&b);
                if actual == l.sha256 {
                    NotesCheck::Verified { sha256: actual, version: l.id }
                } else {
                    NotesCheck::Changed { recorded: l.sha256, actual }
                }
            }
        };
        Ok((check, text))
    }

    /// The notes are being opened: check the file against the hash of record and log the result.
    pub fn notes_open(&self) -> Result<(NotesCheck, String)> {
        let (check, text) = self.notes_check()?;
        self.log("notes-open", &check.describe())?;
        Ok((check, text))
    }

    /// Save the notes: write the file (whole, then renamed into place) and record a new version with its hash.
    /// Nothing is written when the text is the one on record and the file still matches. Returns the hash of record.
    pub fn notes_save(&self, text: &str) -> Result<String> {
        let hash = sha256_hex(text.as_bytes());
        let (check, _) = self.notes_check()?;
        if matches!(&check, NotesCheck::Verified { sha256, .. } if *sha256 == hash) {
            return Ok(hash);
        }
        let path = self.notes_path();
        let tmp = path.with_extension("txt.tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &path)?;
        self.conn.execute("INSERT INTO case_notes(saved_at, sha256, bytes, content) VALUES (?, ?, ?, ?)", params![now_utc(), hash, text.len() as i64, text])?;
        let version: i64 = self.conn.query_row("SELECT MAX(id) FROM case_notes", [], |r| r.get(0))?;
        let was = if check.is_problem() { format!("; before this save: {}", check.describe()) } else { String::new() };
        self.log("notes-save", &format!("case notes saved as version {version}, {} bytes, SHA-256 {hash}{was}", text.len()))?;
        Ok(hash)
    }

    /// The notes are being closed: save them if they changed, then read the file back and check it against the
    /// hash of record, and log the result.
    pub fn notes_close(&self, text: &str) -> Result<NotesCheck> {
        self.notes_save(text)?;
        let (check, _) = self.notes_check()?;
        self.log("notes-close", &check.describe())?;
        Ok(check)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_case() -> (Case, std::path::PathBuf) {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("hfs-notes-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("n.hfscase");
        let case = Case::create(&path, "Notes", "Pat").unwrap();
        (case, path)
    }

    #[test]
    fn a_pasted_picture_is_kept_hashed_and_logged() {
        let (case, _path) = new_case();
        let png = b"\x89PNG not really a picture, bytes are bytes";
        let line = case.notes_add_image(png).unwrap();
        let hash = sha256_hex(png);
        assert!(line.starts_with("[Picture: shot-") && line.contains(&hash) && line.ends_with(']'), "{line}");
        let name = line.trim_start_matches("[Picture: ").split(" | ").next().unwrap().to_string();
        let file = case.notes_images_dir().join(&name);
        assert_eq!(std::fs::read(&file).unwrap(), png);
        assert!(case.notes_images_dir().ends_with("n.notes-images"));
        assert!(case.recent_log(10).unwrap().iter().any(|l| l.action == "notes-picture" && l.detail.contains(&hash)));
    }

    #[test]
    fn notes_are_hashed_checked_and_logged() {
        let (case, path) = new_case();
        assert_eq!(case.notes_check().unwrap().0, NotesCheck::Empty);
        assert_eq!(case.notes_open().unwrap().0, NotesCheck::Empty);

        let h = case.notes_save("first thought\nsecond line").unwrap();
        assert_eq!(h, sha256_hex(b"first thought\nsecond line"));
        assert!(case.notes_path().ends_with("n.notes.txt"));
        assert_eq!(std::fs::read_to_string(case.notes_path()).unwrap(), "first thought\nsecond line");
        let (check, text) = case.notes_open().unwrap();
        assert!(matches!(&check, NotesCheck::Verified { sha256, version: 1 } if *sha256 == h), "{check:?}");
        assert_eq!(text, "first thought\nsecond line");

        // Saving the same text again records nothing new.
        case.notes_save("first thought\nsecond line").unwrap();
        assert_eq!(case.notes_history().unwrap().len(), 1);
        case.notes_save("first thought\nsecond line\nthird").unwrap();
        assert_eq!(case.notes_history().unwrap().len(), 2);
        assert_eq!(case.notes_recorded_text().unwrap().as_deref(), Some("first thought\nsecond line\nthird"));

        // Someone edits the file outside HFS.
        std::fs::write(case.notes_path(), "edited elsewhere").unwrap();
        let (check, text) = case.notes_open().unwrap();
        assert!(matches!(check, NotesCheck::Changed { .. }), "{check:?}");
        assert!(check.is_problem() && check.describe().contains("MISMATCH"));
        assert_eq!(text, "edited elsewhere", "the file as found is what is shown; the record still holds the other text");
        // Saving over it records that the file had been changed.
        case.notes_save("kept going").unwrap();
        let log = case.recent_log(20).unwrap();
        assert!(log.iter().any(|l| l.action == "notes-save" && l.detail.contains("before this save: HASH MISMATCH")));
        assert!(matches!(case.notes_close("kept going").unwrap(), NotesCheck::Verified { .. }));

        // The file is deleted.
        std::fs::remove_file(case.notes_path()).unwrap();
        assert!(matches!(case.notes_check().unwrap().0, NotesCheck::Missing { .. }));
        // Closing re-writes it from the text in the window and the record agrees again.
        assert!(matches!(case.notes_close("kept going").unwrap(), NotesCheck::Verified { .. }));
        assert!(case.notes_path().exists());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn the_report_can_carry_the_notes_with_their_hash() {
        let (case, path) = new_case();
        let dir = path.parent().unwrap().to_path_buf();
        let h = case.notes_save("saw the <laptop> at 9").unwrap();
        let opts = crate::report::ReportOptions { case_notes: true, csv: false, log_rows: 0, ..Default::default() };
        let r = crate::report::quick_report(&case, &dir.join("with.html"), &opts).unwrap();
        let html = std::fs::read_to_string(&r.html).unwrap();
        assert!(html.contains("Case notes") && html.contains("saw the &lt;laptop&gt; at 9") && html.contains(&h) && html.contains("Hash verified"));
        // A changed file: the report shows the text on record and says so.
        std::fs::write(case.notes_path(), "tampered").unwrap();
        let r = crate::report::quick_report(&case, &dir.join("changed.html"), &opts).unwrap();
        let html = std::fs::read_to_string(&r.html).unwrap();
        assert!(html.contains("HASH MISMATCH") && html.contains("saw the &lt;laptop&gt; at 9") && !html.contains("tampered"));
        // Off by default.
        let r = crate::report::quick_report(&case, &dir.join("plain.html"), &crate::report::ReportOptions { csv: false, log_rows: 0, ..Default::default() }).unwrap();
        assert!(!std::fs::read_to_string(&r.html).unwrap().contains("saw the"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_notes_file_with_no_record_is_flagged_and_the_audit_chain_stays_sound() {
        let (case, path) = new_case();
        std::fs::write(case.notes_path(), "slipped in").unwrap();
        let (check, _) = case.notes_open().unwrap();
        assert!(matches!(check, NotesCheck::Unrecorded { .. }));
        case.notes_close("slipped in").unwrap();
        assert!(case.recent_log(20).unwrap().iter().any(|l| l.action == "notes-close"));
        assert!(case.verify_log().unwrap().broken_at.is_none());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
