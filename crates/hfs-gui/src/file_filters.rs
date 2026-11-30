//! Built-in file filters with live counts (GUI plan, Phase 3): Deleted, Duplicates, Encrypted, Flagged, Bookmarked,
//! known-good / known-bad hash matches, signature mismatches, virus hits, sizes, recent changes, pictures, documents,
//! Recycle Bin and Windows programs. One query counts every filter; choosing one lists its files.
//!
//! Each filter is an SQL condition over `files f`, `hashes h` (the main stream) and `av_results a`, so the list a filter
//! gives is exactly what the same condition gives by hand (the tests below check that against a made-up case).

use std::path::Path;

use hfs_case::SqlValue;

use crate::data::{self, FileRow, Result};

pub struct FilterDef {
    pub id: &'static str,
    pub group: &'static str,
    pub label: &'static str,
    pub tip: &'static str,
    /// SQL condition on `f`, `h`, `a`.
    pub cond: String,
    /// The filter is about deleted files itself, so "show deleted" does not hide them.
    pub deleted_ok: bool,
}

/// The text after the last dot of a file name, lower case (empty when there is none).
pub(crate) const EXT: &str = "CASE WHEN instr(f.name,'.')>0 THEN lower(substr(f.name, length(rtrim(f.name, replace(f.name,'.','')))+1)) ELSE '' END";

fn ext_in(exts: &[&str]) -> String {
    format!("{EXT} IN ({})", exts.iter().map(|e| format!("'{e}'")).collect::<Vec<_>>().join(","))
}

fn hit_of_kind(kind: &str) -> String {
    format!("EXISTS (SELECT 1 FROM hash_hits x JOIN hashsets s ON s.id=x.set_id WHERE x.file_id=f.id AND x.stream='' AND s.kind='{kind}')")
}

/// The filters, in menu order. `newest` is the newest modified time (Unix seconds) among the files being filtered, which
/// the "changed recently" filters count back from (the evidence's own clock, not today's date).
pub fn defs(newest: i64) -> Vec<FilterDef> {
    let user = |i: usize| data::USER_GROUPS[i].1;
    let recent = |days: i64| format!("f.modified IS NOT NULL AND f.modified >= {}", newest - days * 86_400);
    let d = |id, group, label, tip, cond: String, deleted_ok| FilterDef { id, group, label, tip, cond, deleted_ok };
    vec![
        d("deleted", "Status", "Deleted", "Files whose directory entry is marked deleted", "f.deleted=1".into(), true),
        d("bookmarked", "Status", "Bookmarked", "Files with a bookmark", "f.id IN (SELECT file_id FROM bookmarks WHERE file_id IS NOT NULL)".into(), false),
        d("flagged", "Status", "Flagged", "Files whose bookmark carries a flag colour", "f.id IN (SELECT b.file_id FROM bookmarks b JOIN bookmark_details d ON d.bookmark_id=b.id WHERE d.flag<>'' AND b.file_id IS NOT NULL)".into(), false),
        d("duplicates", "Content", "Duplicates", "Non-empty files whose SHA-256 is shared with another file (needs a hash scan)", "f.size>0 AND h.sha256 IS NOT NULL AND h.sha256 IN (SELECT sha256 FROM hashes WHERE sha256 IS NOT NULL AND stream='' GROUP BY sha256 HAVING count(*)>1)".into(), false),
        d("encrypted", "Content", "Encrypted (entropy test)", "Files the entropy test judged encrypted (Advanced > Encryption)", "f.id IN (SELECT file_id FROM entropy_tests WHERE verdict='encrypted' AND file_id IS NOT NULL)".into(), false),
        d("high-entropy", "Content", "High entropy (7.5 bits or more)", "Compressed, encrypted or random-looking data, from the hash scan. Compressed files and archives are included.", "h.entropy IS NOT NULL AND h.entropy>=7.5".into(), false),
        d("sig-mismatch", "Content", "Signature mismatch", "Content does not fit the extension: renamed or disguised files (needs a hash scan)", "h.status='MISMATCH'".into(), false),
        d("hash-good", "Hash sets", "Known good (hash set)", "Files matching a hash set of kind good", hit_of_kind("good"), false),
        d("hash-bad", "Hash sets", "Known bad (hash set)", "Files matching a hash set of kind bad", hit_of_kind("bad"), false),
        d("hash-notable", "Hash sets", "Notable (hash set)", "Files matching a hash set of kind notable", hit_of_kind("notable"), false),
        d("av-infected", "Hash sets", "Virus found", "Files the antivirus scan flagged", "a.verdict='Infected'".into(), false),
        d("size-empty", "Size", "Empty (0 bytes)", "Files of size 0", "f.size=0".into(), false),
        d("size-small", "Size", "Under 1 MiB", "More than 0 bytes and under 1 MiB", "f.size>0 AND f.size<1048576".into(), false),
        d("size-medium", "Size", "1 to 100 MiB", "From 1 MiB up to 100 MiB", "f.size>=1048576 AND f.size<104857600".into(), false),
        d("size-large", "Size", "Over 100 MiB", "100 MiB and larger", "f.size>=104857600".into(), false),
        d("mod-1", "Changed (before the newest file)", "Modified in the last day", "Modified within 24 hours of the newest modified time in the evidence", recent(1), false),
        d("mod-7", "Changed (before the newest file)", "Modified in the last 7 days", "Counted back from the newest modified time in the evidence", recent(7), false),
        d("mod-30", "Changed (before the newest file)", "Modified in the last 30 days", "Counted back from the newest modified time in the evidence", recent(30), false),
        d("mod-365", "Changed (before the newest file)", "Modified in the last year", "Counted back from the newest modified time in the evidence", recent(365), false),
        d("photos", "Kinds", "Pictures", "By extension: jpg, png, heic, raw formats and more", ext_in(user(0)), false),
        d("documents", "Kinds", "Documents", "By extension: Office, PDF, text and more", ext_in(user(3)), false),
        d("recycle", "Kinds", "Recycle Bin", "Anything under $Recycle.Bin", "f.path LIKE '$Recycle.Bin/%' COLLATE NOCASE".into(), false),
        d("programs", "Kinds", "Windows programs", "By extension: exe, dll, sys, scr, msi, bat, cmd, com, ps1, vbs", ext_in(&["exe", "dll", "sys", "scr", "msi", "bat", "cmd", "com", "ps1", "vbs"]), false),
    ]
}

pub(crate) const FROM: &str = "FROM files f LEFT JOIN hashes h ON h.file_id=f.id AND h.stream='' LEFT JOIN av_results a ON a.file_id=f.id AND a.stream=''";

/// The newest modified time among the files in scope (0 when none).
fn newest_modified(case: &Path, volume: Option<i64>) -> i64 {
    let (sql, params) = match volume {
        Some(v) => ("SELECT COALESCE(MAX(modified),0) FROM files WHERE volume_id=?1 AND is_dir=0", vec![SqlValue::Integer(v)]),
        None => ("SELECT COALESCE(MAX(modified),0) FROM files WHERE is_dir=0", Vec::new()),
    };
    data::run(case, sql, &params).ok().and_then(|r| r.first().map(|r| data::int(&r[0]))).unwrap_or(0)
}

/// Narrow a query to one folder and everything below it (`scope` is the folder's path; empty means the whole volume).
/// Needs the volume as `?1`; the folder bounds are added as the next two parameters.
pub(crate) fn add_scope(sql: &mut String, params: &mut Vec<SqlValue>, scope: &str) {
    if scope.is_empty() || params.is_empty() {
        return;
    }
    // Everything below the folder sorts between "folder/" and "folder0" ('0' follows '/').
    sql.push_str(&format!(" AND f.path >= ?{} COLLATE NOCASE AND f.path < ?{} COLLATE NOCASE", params.len() + 1, params.len() + 2));
    params.push(SqlValue::Text(format!("{scope}/")));
    params.push(SqlValue::Text(format!("{scope}0")));
}

/// The number of files each filter finds in one volume (or all), as (id, count), in the order of `defs`.
/// `scope` limits it to one folder and its subfolders (empty: the whole volume; ignored for all volumes).
pub fn counts(case: &Path, volume: Option<i64>, scope: &str, show_deleted: bool) -> Result<Vec<(&'static str, i64)>> {
    let defs = defs(newest_modified(case, volume));
    let sums: Vec<String> = defs.iter().map(|d| format!("COALESCE(SUM(CASE WHEN ({}){} THEN 1 ELSE 0 END),0)", d.cond, if d.deleted_ok || show_deleted { "" } else { " AND f.deleted=0" })).collect();
    let mut sql = format!("SELECT {} {FROM} WHERE f.is_dir=0", sums.join(", "));
    let mut params = Vec::new();
    if let Some(v) = volume {
        params.push(SqlValue::Integer(v));
        sql.push_str(" AND f.volume_id=?1");
    }
    add_scope(&mut sql, &mut params, scope);
    let rows = data::run(case, &sql, &params)?;
    let row = rows.first().ok_or_else(|| "no counts".to_string())?;
    Ok(defs.iter().enumerate().map(|(i, d)| (d.id, data::int(&row[i]))).collect())
}

/// The files one filter finds, by path, in one volume (or all).
pub fn files_query(case: &Path, volume: Option<i64>, scope: &str, id: &str, show_deleted: bool) -> Result<data::ListQuery> {
    let defs = defs(newest_modified(case, volume));
    let d = defs.iter().find(|d| d.id == id).ok_or_else(|| format!("unknown filter {id}"))?;
    let mut sql = format!("{FROM} WHERE f.is_dir=0 AND ({})", d.cond);
    let mut params = Vec::new();
    if let Some(v) = volume {
        params.push(SqlValue::Integer(v));
        sql.push_str(" AND f.volume_id=?1");
    }
    add_scope(&mut sql, &mut params, scope);
    if !d.deleted_ok && !show_deleted {
        sql.push_str(" AND f.deleted=0");
    }
    Ok(data::ListQuery { from_where: sql, params, order: "f.path COLLATE NOCASE" })
}

#[cfg(test)]
pub fn files(case: &Path, volume: Option<i64>, scope: &str, id: &str, show_deleted: bool, limit: usize) -> Result<Vec<FileRow>> {
    files_query(case, volume, scope, id, show_deleted)?.page(case, 0, limit)
}

/// The label of a filter (for the list heading).
pub fn label(id: &str) -> String {
    defs(0).into_iter().find(|d| d.id == id).map_or(id.to_string(), |d| d.label.to_string())
}

/// The cached counts for the picker, valid for one volume choice and "show deleted" setting.
#[derive(Default)]
pub struct Counts {
    key: Option<(Option<i64>, String, bool)>,
    pub values: Vec<(&'static str, i64)>,
    pub error: String,
}

impl Counts {
    /// Forget the numbers (a job finished, bookmarks changed...).
    pub fn invalidate(&mut self) {
        self.key = None;
    }

    /// Read the counts when the choice changed or they were forgotten.
    pub fn ensure(&mut self, case: &Path, volume: Option<i64>, scope: &str, show_deleted: bool) {
        if self.key.as_ref().is_some_and(|k| k.0 == volume && k.1 == scope && k.2 == show_deleted) {
            return;
        }
        match counts(case, volume, scope, show_deleted) {
            Ok(v) => {
                self.values = v;
                self.error.clear();
            }
            Err(e) => {
                self.values.clear();
                self.error = e;
            }
        }
        self.key = Some((volume, scope.to_string(), show_deleted));
    }

    pub fn of(&self, id: &str) -> i64 {
        self.values.iter().find(|(i, _)| *i == id).map_or(0, |(_, n)| *n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("hfs_filters_{}_{:?}", std::process::id(), std::thread::current().id()).replace(['(', ')', ' '], "_"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.hfscase");
        let _ = std::fs::remove_file(&path);
        drop(hfs_case::Case::create(&path, "t", "e").unwrap());
        let c = rusqlite::Connection::open(&path).unwrap();
        let day = 86_400i64;
        let newest = 1_700_000_000i64;
        c.execute_batch(&format!(
            "INSERT INTO evidence(id,label,path,format,size_bytes,added_at) VALUES (1,'L','x','E01',1,'t');
             INSERT INTO volumes(id,evidence_id,idx,scheme,start_lba,sectors,fs) VALUES (1,1,3,'GPT',0,0,'NTFS');
             INSERT INTO files(id,volume_id,record,seq,parent,name,path,is_dir,deleted,size,modified) VALUES
               (1,1,10,1,5,'a.jpg','Users/a.jpg',0,0,500,{newest}),
               (2,1,11,1,5,'copy.jpg','Users/copy.jpg',0,0,500,{newest}-{day}*3),
               (3,1,12,1,5,'gone.docx','Users/gone.docx',0,1,2000000,{newest}-{day}*40),
               (4,1,13,1,5,'run.exe','Users/run.exe',0,0,0,{newest}-{day}*400),
               (5,1,14,1,5,'x.txt','$Recycle.Bin/S-1/x.txt',0,0,200000000,NULL),
               (6,1,15,1,5,'Users','Users',1,0,0,NULL);
             INSERT INTO hashes(file_id,stream,status,sha256,entropy,known,hashed_at) VALUES
               (1,'','Match','aa',3.0,NULL,'t'), (2,'','Match','aa',3.0,NULL,'t'), (4,'','MISMATCH','bb',7.9,NULL,'t');
             INSERT INTO hashsets(id,name,kind,hashes,file_sha256,matched_at) VALUES (1,'s','bad',1,'z','t');
             INSERT INTO hash_hits(set_id,file_id,stream) VALUES (1,4,'');
             INSERT INTO bookmarks(file_id,folder,comment,created_at) VALUES (1,'f','c','t');"
        ))
        .unwrap();
        path
    }

    fn n(counts: &[(&str, i64)], id: &str) -> i64 {
        counts.iter().find(|(i, _)| *i == id).unwrap().1
    }

    fn paths(rows: Vec<FileRow>) -> Vec<String> {
        rows.into_iter().map(|r| r.path).collect()
    }

    #[test]
    fn a_list_query_pages_without_gaps_or_repeats_and_counts_the_whole_list() {
        let p = case();
        let q = data::folder_query(1, "", true, false, true, false);
        assert_eq!(q.count(&p).unwrap(), 6, "root, recursive, folders included, deleted shown");
        let all = paths(q.page(&p, 0, 100).unwrap());
        let mut stitched = Vec::new();
        for offset in (0..6).step_by(4) {
            stitched.extend(paths(q.page(&p, offset, 4).unwrap()));
        }
        assert_eq!(stitched, all, "pages of 4 put back together are the whole list, in order");
        assert!(q.page(&p, 6, 4).unwrap().is_empty(), "past the end is empty");
        let files_only = data::folder_query(1, "", true, false, true, true);
        assert_eq!(files_only.count(&p).unwrap(), 5, "files only leaves the Users folder out");
        let hidden = data::folder_query(1, "", false, false, true, true);
        assert_eq!(hidden.count(&p).unwrap(), 4, "deleted files hidden");
        let sub = data::folder_query(1, "Users", true, false, true, true);
        assert_eq!(sub.count(&p).unwrap(), 4);
        let f = files_query(&p, Some(1), "", "photos", false).unwrap();
        assert_eq!(f.count(&p).unwrap(), 2);
        assert_eq!(paths(f.page(&p, 1, 1).unwrap()), vec!["Users/copy.jpg".to_string()]);
    }

    #[test]
    fn each_filter_counts_and_lists_the_same_files_as_its_condition_by_hand() {
        let p = case();
        let c = counts(&p, Some(1), "", false).unwrap();
        // The deleted file is hidden by "show deleted" off except in the Deleted filter itself.
        assert_eq!(n(&c, "deleted"), 1);
        assert_eq!(n(&c, "documents"), 1, "x.txt only: the deleted .docx is hidden");
        assert_eq!(n(&c, "duplicates"), 2);
        assert_eq!(n(&c, "sig-mismatch"), 1);
        assert_eq!(n(&c, "hash-bad"), 1);
        assert_eq!(n(&c, "hash-good"), 0);
        assert_eq!(n(&c, "bookmarked"), 1);
        assert_eq!(n(&c, "flagged"), 0);
        assert_eq!(n(&c, "photos"), 2);
        assert_eq!(n(&c, "programs"), 1);
        assert_eq!(n(&c, "recycle"), 1);
        assert_eq!(n(&c, "size-empty"), 1);
        assert_eq!(n(&c, "size-small"), 2);
        assert_eq!(n(&c, "size-large"), 1);
        assert_eq!(n(&c, "mod-1"), 1);
        assert_eq!(n(&c, "mod-7"), 2);
        assert_eq!(n(&c, "mod-30"), 2);
        assert_eq!(n(&c, "mod-365"), 2);
        assert_eq!(n(&c, "high-entropy"), 1);
        // With deleted files shown, the document appears.
        let c2 = counts(&p, Some(1), "", true).unwrap();
        assert_eq!(n(&c2, "documents"), 2);
        assert_eq!(n(&c2, "mod-365"), 3, "the deleted file is 40 days old");
        assert_eq!(n(&c2, "mod-30"), 2);
        // Every count matches the list it opens.
        for d in defs(0) {
            let listed = files(&p, Some(1), "", d.id, false, 1000).unwrap().len() as i64;
            assert_eq!(listed, n(&c, d.id), "{}", d.id);
        }
        assert_eq!(paths(files(&p, Some(1), "", "duplicates", false, 10).unwrap()), vec!["Users/a.jpg", "Users/copy.jpg"]);
        assert_eq!(paths(files(&p, None, "", "deleted", false, 10).unwrap()), vec!["Users/gone.docx"]);
    }

    #[test]
    fn a_folder_scope_keeps_only_files_below_that_folder() {
        let p = case();
        let c = counts(&p, Some(1), "Users", false).unwrap();
        assert_eq!(n(&c, "photos"), 2);
        assert_eq!(n(&c, "recycle"), 0, "the Recycle Bin is outside Users");
        assert_eq!(n(&c, "size-large"), 0);
        let c = counts(&p, Some(1), "$Recycle.Bin", false).unwrap();
        assert_eq!(n(&c, "recycle"), 1);
        assert_eq!(n(&c, "photos"), 0);
        assert_eq!(paths(files(&p, Some(1), "Users", "photos", false, 10).unwrap()), vec!["Users/a.jpg", "Users/copy.jpg"]);
        assert!(files(&p, Some(1), "Nothing", "photos", false, 10).unwrap().is_empty());
        // All volumes ignores the scope.
        assert_eq!(files(&p, None, "Nothing", "photos", false, 10).unwrap().len(), 2);
    }

    #[test]
    fn ids_are_unique_and_every_filter_has_text() {
        let d = defs(0);
        let mut ids: Vec<&str> = d.iter().map(|f| f.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), d.len());
        assert!(d.iter().all(|f| !f.label.is_empty() && !f.tip.is_empty() && !f.group.is_empty()));
    }
}
