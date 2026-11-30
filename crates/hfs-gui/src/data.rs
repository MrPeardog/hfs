//! Reads from the case database for the views. Every query goes through a read-only connection.

use std::path::Path;

use hfs_case::{query_values, SqlValue};

pub type Result<T> = std::result::Result<T, String>;

pub(crate) fn run(case: &Path, sql: &str, params: &[SqlValue]) -> Result<Vec<Vec<SqlValue>>> {
    query_values(case, sql, params).map(|t| t.rows).map_err(|e| e.to_string())
}

pub fn int(v: &SqlValue) -> i64 {
    match v {
        SqlValue::Integer(i) => *i,
        SqlValue::Real(f) => *f as i64,
        _ => 0,
    }
}
pub fn opt_int(v: &SqlValue) -> Option<i64> {
    matches!(v, SqlValue::Integer(_) | SqlValue::Real(_)).then(|| int(v))
}
pub fn opt_real(v: &SqlValue) -> Option<f64> {
    match v {
        SqlValue::Real(f) => Some(*f),
        SqlValue::Integer(i) => Some(*i as f64),
        _ => None,
    }
}
pub fn text(v: &SqlValue) -> String {
    match v {
        SqlValue::Null => String::new(),
        SqlValue::Integer(i) => i.to_string(),
        SqlValue::Real(f) => f.to_string(),
        SqlValue::Text(t) => t.clone(),
        SqlValue::Blob(b) => format!("<{} bytes>", b.len()),
    }
}
pub fn opt_text(v: &SqlValue) -> Option<String> {
    matches!(v, SqlValue::Text(_)).then(|| text(v))
}

#[derive(Debug, Clone)]
pub struct EvidenceItem {
    pub id: i64,
    pub label: String,
    pub path: String,
    pub format: String,
    pub size: u64,
    pub stored_md5: Option<String>,
    pub computed_md5: Option<String>,
    pub verified: Option<bool>,
    pub added: String,
    /// IANA name of the evidence's time zone.
    pub tz: String,
    /// (when, reason, who) when the item was removed from the case.
    pub removed: Option<(String, String, String)>,
    /// Container details read from the image when it was added (or last refreshed), as (name, value).
    pub info: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct VolumeItem {
    pub id: i64,
    pub evidence_id: i64,
    pub idx: usize,
    pub start_lba: u64,
    pub sectors: u64,
    pub label: String,
    pub fs: String,
    pub files: Option<u64>,
    pub ingested: Option<String>,
    /// MBR type byte ("0x07") or GPT type GUID.
    pub kind: String,
}

impl VolumeItem {
    pub fn title(&self) -> String {
        let label = if self.label.is_empty() { String::new() } else { format!(" \"{}\"", self.label) };
        format!("Partition {} - {}{label}", self.idx, self.fs)
    }
}

/// SQL condition: the volume in column `col` belongs to evidence that is still in the case.
pub fn active(col: &str) -> String {
    format!("{col} NOT IN (SELECT v.id FROM volumes v JOIN evidence e ON e.id=v.evidence_id WHERE e.removed_at IS NOT NULL)")
}

pub fn evidence(case: &Path) -> Result<Vec<EvidenceItem>> {
    let rows = run(case, "SELECT id,label,path,format,size_bytes,stored_md5,computed_md5,hash_verified,added_at,tz,removed_at,removed_reason,removed_by,info FROM evidence ORDER BY id", &[])?;
    Ok(rows
        .iter()
        .map(|r| EvidenceItem {
            id: int(&r[0]),
            label: text(&r[1]),
            path: text(&r[2]),
            format: text(&r[3]),
            size: int(&r[4]) as u64,
            stored_md5: opt_text(&r[5]),
            computed_md5: opt_text(&r[6]),
            verified: opt_int(&r[7]).map(|v| v != 0),
            added: text(&r[8]),
            tz: text(&r[9]),
            removed: opt_text(&r[10]).map(|at| (at, opt_text(&r[11]).unwrap_or_default(), opt_text(&r[12]).unwrap_or_default())),
            info: text(&r[13]).lines().filter_map(|l| l.split_once(": ")).map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        })
        .collect())
}

pub fn volumes(case: &Path) -> Result<Vec<VolumeItem>> {
    let rows = run(case, "SELECT id,evidence_id,idx,start_lba,sectors,label,fs,file_count,ingested_at,kind FROM volumes WHERE evidence_id NOT IN (SELECT id FROM evidence WHERE removed_at IS NOT NULL) ORDER BY evidence_id,idx", &[])?;
    Ok(rows
        .iter()
        .map(|r| VolumeItem {
            id: int(&r[0]),
            evidence_id: int(&r[1]),
            idx: int(&r[2]) as usize,
            start_lba: int(&r[3]) as u64,
            sectors: int(&r[4]) as u64,
            label: text(&r[5]),
            fs: text(&r[6]),
            files: opt_int(&r[7]).map(|v| v as u64),
            ingested: opt_text(&r[8]),
            kind: text(&r[9]),
        })
        .collect())
}

#[derive(Debug, Clone, Default)]
pub struct Counts {
    pub files: i64,
    pub folders: i64,
    pub deleted: i64,
    pub hashed: i64,
    pub usn: i64,
    pub bookmarks: i64,
}

pub fn counts(case: &Path) -> Result<Counts> {
    let r = run(
        case,
        "SELECT (SELECT count(*) FROM files WHERE is_dir=0 AND volume_id NOT IN (SELECT v.id FROM volumes v JOIN evidence e ON e.id=v.evidence_id WHERE e.removed_at IS NOT NULL)),(SELECT count(*) FROM files WHERE is_dir=1 AND volume_id NOT IN (SELECT v.id FROM volumes v JOIN evidence e ON e.id=v.evidence_id WHERE e.removed_at IS NOT NULL)),\
         (SELECT count(*) FROM files WHERE deleted=1 AND volume_id NOT IN (SELECT v.id FROM volumes v JOIN evidence e ON e.id=v.evidence_id WHERE e.removed_at IS NOT NULL)),(SELECT count(*) FROM hashes),(SELECT count(*) FROM usn),(SELECT count(*) FROM bookmarks)",
        &[],
    )?;
    let r = &r[0];
    Ok(Counts { files: int(&r[0]), folders: int(&r[1]), deleted: int(&r[2]), hashed: int(&r[3]), usn: int(&r[4]), bookmarks: int(&r[5]) })
}

pub fn meta(case: &Path, key: &str) -> Option<String> {
    run(case, "SELECT value FROM meta WHERE key=?1", &[SqlValue::Text(key.into())]).ok()?.first().map(|r| text(&r[0]))
}

pub fn log(case: &Path, limit: i64) -> Result<Vec<(String, String, String)>> {
    let rows = run(case, "SELECT at,action,coalesce(detail,'') FROM log ORDER BY id DESC LIMIT ?1", &[SqlValue::Integer(limit)])?;
    Ok(rows.iter().map(|r| (text(&r[0]), text(&r[1]), text(&r[2]))).collect())
}

/// A file or folder with its scan result, if any.
#[derive(Debug, Clone)]
pub struct FileRow {
    pub id: i64,
    pub volume_id: i64,
    pub record: u64,
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub deleted: bool,
    pub size: u64,
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub accessed: Option<i64>,
    pub mft_modified: Option<i64>,
    pub status: Option<String>,
    pub sig_type: Option<String>,
    pub md5: Option<String>,
    pub sha256: Option<String>,
    pub entropy: Option<f64>,
    pub known: Option<bool>,
    /// ClamAV verdict (`Clean`, `Infected`, `Error`, `Skipped`); `None` = never scanned. `av_sig` is the signature name when Infected.
    pub av: Option<String>,
    pub av_sig: Option<String>,
    /// What the file's Zone.Identifier stream says, e.g. `Internet - https://...`; `None` = the file has none.
    pub zone: Option<String>,
    /// The file is an item in the Recycle Bin: where it was deleted from, and when (Unix seconds).
    pub recycled: Option<(String, Option<i64>)>,
}

pub(crate) const FILE_COLUMNS: &str = "f.id,f.volume_id,f.record,f.name,f.path,f.is_dir,f.deleted,f.size,f.created,f.modified,f.accessed,f.mft_modified,\
     h.status,h.sig_type,h.md5,h.sha256,h.entropy,h.known,a.verdict,a.signature,\
     (SELECT coalesce(z.zone,'') || char(1) || coalesce(z.host_url,'') || char(1) || coalesce(z.referrer,'') FROM zone_ids z WHERE z.file_id=f.id),     (SELECT o.orig_path || char(1) || coalesce(o.deleted_at,'') FROM recycle_origin o WHERE o.file_id=f.id)";
const FILE_FROM: &str = "FROM files f LEFT JOIN hashes h ON h.file_id=f.id AND h.stream='' LEFT JOIN av_results a ON a.file_id=f.id AND a.stream=''";

/// A file-list query without its SELECT list or LIMIT, so the same query can be paged, counted or exported.
pub struct ListQuery {
    pub from_where: String,
    pub params: Vec<SqlValue>,
    pub order: &'static str,
}

impl ListQuery {
    /// `limit` rows starting at row `offset`.
    pub fn page(&self, case: &Path, offset: usize, limit: usize) -> Result<Vec<FileRow>> {
        let sql = format!("SELECT {FILE_COLUMNS} {} ORDER BY {} LIMIT {limit} OFFSET {offset}", self.from_where, self.order);
        Ok(run(case, &sql, &self.params)?.iter().map(|r| file_row(r)).collect())
    }

    /// How many rows the whole query finds.
    pub fn count(&self, case: &Path) -> Result<u64> {
        let sql = format!("SELECT count(*) {}", self.from_where);
        Ok(run(case, &sql, &self.params)?.first().map_or(0, |r| int(&r[0]).max(0) as u64))
    }
}

pub(crate) fn file_row(r: &[SqlValue]) -> FileRow {
    FileRow {
        id: int(&r[0]),
        volume_id: int(&r[1]),
        record: int(&r[2]) as u64,
        name: text(&r[3]),
        path: text(&r[4]),
        is_dir: int(&r[5]) != 0,
        deleted: int(&r[6]) != 0,
        size: int(&r[7]) as u64,
        created: opt_int(&r[8]),
        modified: opt_int(&r[9]),
        accessed: opt_int(&r[10]),
        mft_modified: opt_int(&r[11]),
        status: opt_text(&r[12]),
        sig_type: opt_text(&r[13]),
        md5: opt_text(&r[14]),
        sha256: opt_text(&r[15]),
        entropy: opt_real(&r[16]),
        known: opt_int(&r[17]).map(|v| v != 0),
        av: opt_text(&r[18]),
        av_sig: opt_text(&r[19]),
        zone: opt_text(&r[20]).map(|z| {
            let mut p = z.split('\u{1}');
            let zone = p.next().and_then(|n| n.parse::<i64>().ok());
            let (host, referrer) = (p.next().filter(|x| !x.is_empty()), p.next().filter(|x| !x.is_empty()));
            hfs_case::zone::summary(zone, referrer, host)
        }),
        recycled: opt_text(&r[21]).map(|z| {
            let (path, when) = z.split_once('\u{1}').unwrap_or((z.as_str(), ""));
            (path.to_string(), when.parse().ok())
        }),
    }
}

/// What a folder holds, found by path. `folder` has no trailing slash; the volume root is `""`.
/// (Paths, not parent record numbers, because a deleted file's parent record may have been reused.)
pub fn folder_query(volume_id: i64, folder: &str, show_deleted: bool, dirs_only: bool, recursive: bool, files_only: bool) -> ListQuery {
    let mut sql = format!("{FILE_FROM} WHERE f.volume_id=?1");
    let mut params = vec![SqlValue::Integer(volume_id)];
    // Items in the Recycle Bin also belong to the folder they were deleted from (see `recycle_origin`).
    let mut from_bin: Option<String> = None;
    if folder.is_empty() {
        // Recursive from the root is the whole volume.
        if !recursive {
            sql.push_str(" AND (instr(f.path,'/')=0");
            from_bin = Some("orig_dir = ''".to_string());
        } else {
            sql.push_str(" AND (1");
        }
    } else {
        let prefix = format!("{folder}/");
        // Everything below the folder sorts between "folder/" and "folder0" ('0' follows '/').
        let upper = format!("{folder}0");
        if recursive {
            sql.push_str(" AND (f.path >= ?2 COLLATE NOCASE AND f.path < ?3 COLLATE NOCASE");
            from_bin = Some("(orig_dir >= ?2 COLLATE NOCASE AND orig_dir < ?3 COLLATE NOCASE) OR orig_dir = ?5 COLLATE NOCASE".to_string());
            params.push(SqlValue::Text(prefix));
            params.push(SqlValue::Text(upper));
        } else {
            sql.push_str(" AND (f.path >= ?2 COLLATE NOCASE AND f.path < ?3 COLLATE NOCASE AND instr(substr(f.path,?4+1),'/')=0");
            from_bin = Some("orig_dir = ?5 COLLATE NOCASE".to_string());
            params.push(SqlValue::Text(prefix.clone()));
            params.push(SqlValue::Text(upper));
            params.push(SqlValue::Integer(prefix.chars().count() as i64));
        }
        if from_bin.as_deref().is_some_and(|c| c.contains("?5")) {
            // ?4 is only used by the non-recursive path test; keep the numbering fixed by filling it.
            if params.len() == 3 {
                params.push(SqlValue::Integer(0));
            }
            params.push(SqlValue::Text(folder.to_string()));
        }
    }
    match from_bin {
        Some(c) if !dirs_only => sql.push_str(&format!(" OR f.id IN (SELECT file_id FROM recycle_origin WHERE {c}))")),
        _ => sql.push(')'),
    }
    // The root directory lists itself on NTFS; it is the tree's root, not an item in it.
    sql.push_str(" AND f.record <> f.parent");
    if !show_deleted {
        sql.push_str(" AND f.deleted=0");
    }
    if dirs_only {
        sql.push_str(" AND f.is_dir=1");
    } else if recursive && files_only {
        sql.push_str(" AND f.is_dir=0");
    }
    ListQuery { from_where: sql, params, order: if recursive { "f.path COLLATE NOCASE" } else { "f.name COLLATE NOCASE" } }
}

pub fn list_folder(case: &Path, volume_id: i64, folder: &str, show_deleted: bool, dirs_only: bool, recursive: bool, files_only: bool, limit: usize) -> Result<Vec<FileRow>> {
    folder_query(volume_id, folder, show_deleted, dirs_only, recursive, files_only).page(case, 0, if recursive { limit } else { usize::MAX >> 1 })
}

/// Whether the volume has deleted files whose folder is gone (shown under `<orphan>`).
pub fn has_orphans(case: &Path, volume_id: i64) -> bool {
    run(case, "SELECT 1 FROM files WHERE volume_id=?1 AND path >= '<orphan>/' AND path < '<orphan>0' LIMIT 1", &[SqlValue::Integer(volume_id)])
        .map(|r| !r.is_empty())
        .unwrap_or(false)
}

pub fn find_by_path(case: &Path, volume_id: i64, path: &str) -> Result<Option<FileRow>> {
    let sql = format!("SELECT {FILE_COLUMNS} {FILE_FROM} WHERE f.volume_id=?1 AND f.path=?2 COLLATE NOCASE LIMIT 1");
    Ok(run(case, &sql, &[SqlValue::Integer(volume_id), SqlValue::Text(path.into())])?.first().map(|r| file_row(r)))
}

/// The SQL LIKE patterns for a file-name search: `a|b` are alternatives; a word without `*` or `?` finds names that
/// contain it; with them (`*.docx`, `report*2019*`, `IMG_????.jpg`) the whole name must match.
pub fn name_patterns(term: &str) -> Vec<String> {
    term.split('|')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| {
            let esc = |s: &str| s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
            if p.contains(['*', '?']) {
                p.chars().map(|c| match c { '*' => "%".to_string(), '?' => "_".to_string(), c => esc(&c.to_string()) }).collect::<String>()
            } else {
                format!("%{}%", esc(p))
            }
        })
        .collect()
}

/// Files whose name matches `term` (see `name_patterns`), in one volume or all of them.
pub fn search_query(volume_id: Option<i64>, term: &str, show_deleted: bool) -> ListQuery {
    let patterns = name_patterns(term);
    let likes: Vec<String> = (0..patterns.len().max(1)).map(|i| format!("f.name LIKE ?{} ESCAPE '\\'", i + 1)).collect();
    let mut sql = format!("{FILE_FROM} WHERE ({})", likes.join(" OR "));
    let mut params: Vec<SqlValue> = patterns.iter().map(|p| SqlValue::Text(p.clone())).collect();
    if params.is_empty() {
        params.push(SqlValue::Text("%".into()));
    }
    if let Some(v) = volume_id {
        params.push(SqlValue::Integer(v));
        sql.push_str(&format!(" AND f.volume_id=?{}", params.len()));
    }
    if !show_deleted {
        sql.push_str(" AND f.deleted=0");
    }
    ListQuery { from_where: sql, params, order: "f.path COLLATE NOCASE" }
}

pub fn search_names(case: &Path, volume_id: Option<i64>, term: &str, show_deleted: bool, limit: usize) -> Result<Vec<FileRow>> {
    search_query(volume_id, term, show_deleted).page(case, 0, limit)
}

/// The kinds of file people make or save themselves, for the Files tab's "User files" view: (group, extensions).
pub const USER_GROUPS: [(&str, &[&str]); 6] = [
    ("Pictures", &["jpg", "jpeg", "jpe", "png", "gif", "bmp", "tif", "tiff", "heic", "heif", "webp", "psd", "ai", "svg", "cr2", "cr3", "nef", "arw", "dng", "orf", "rw2", "raw"]),
    ("Video", &["mp4", "m4v", "mov", "avi", "mkv", "wmv", "flv", "webm", "mpg", "mpeg", "3gp", "mts", "m2ts", "vob"]),
    ("Audio", &["mp3", "wav", "m4a", "flac", "aac", "ogg", "wma", "aiff", "aif", "opus", "amr"]),
    ("Documents", &["doc", "docx", "docm", "dot", "dotx", "xls", "xlsx", "xlsm", "xlsb", "csv", "ppt", "pptx", "pptm", "pps", "ppsx", "pdf", "rtf", "txt", "odt", "ods", "odp", "wpd", "pages", "numbers", "key", "md", "tex", "epub", "one", "vsd", "vsdx", "pub", "mpp", "xps"]),
    ("Email", &["eml", "msg", "pst", "mbox", "emlx"]),
    ("Archives", &["zip", "7z", "rar", "tar", "gz", "iso"]),
];

/// Folders that hold the system, programs and per-program data rather than a person's own files (lower case, matched
/// against the start of the path, or `users/*/appdata/`).
const SYSTEM_FOLDERS: [&str; 7] = ["windows/%", "program files/%", "program files (x86)/%", "programdata/%", "system volume information/%", "windows.old/windows/%", "$windows.~bt/%"];

/// User-created files: those with a user-file extension from the ticked groups, leaving out the system, program and
/// AppData folders unless `include_system` is set. In one volume or all, newest path order.
pub fn user_files_query(volume_id: Option<i64>, groups: &[bool], include_system: bool, show_deleted: bool) -> Option<ListQuery> {
    let exts: Vec<String> = USER_GROUPS.iter().enumerate().filter(|(i, _)| groups.get(*i).copied().unwrap_or(false)).flat_map(|(_, g)| g.1.iter().map(|e| format!("'{e}'"))).collect();
    if exts.is_empty() {
        return None;
    }
    // The text after the last dot of the name (empty when there is none).
    let ext = "CASE WHEN instr(f.name,'.')>0 THEN lower(substr(f.name, length(rtrim(f.name, replace(f.name,'.','')))+1)) ELSE '' END";
    let mut sql = format!("{FILE_FROM} WHERE f.is_dir=0 AND {ext} IN ({})", exts.join(","));
    let mut params: Vec<SqlValue> = Vec::new();
    if let Some(v) = volume_id {
        params.push(SqlValue::Integer(v));
        sql.push_str(&format!(" AND f.volume_id=?{}", params.len()));
    }
    if !show_deleted {
        sql.push_str(" AND f.deleted=0");
    }
    if !include_system {
        for pat in SYSTEM_FOLDERS {
            sql.push_str(&format!(" AND f.path NOT LIKE '{pat}'"));
        }
        sql.push_str(" AND f.path NOT LIKE 'users/%/appdata/%'");
    }
    Some(ListQuery { from_where: sql, params, order: "f.path COLLATE NOCASE" })
}

#[cfg(test)]
pub fn user_files(case: &Path, volume_id: Option<i64>, groups: &[bool], include_system: bool, show_deleted: bool, limit: usize) -> Result<Vec<FileRow>> {
    user_files_query(volume_id, groups, include_system, show_deleted).map_or(Ok(Vec::new()), |q| q.page(case, 0, limit))
}

/// Files whose signature analysis gave `status` (MISMATCH, NoExt, Unknown, AllZero, ERROR), in one volume or all.
pub fn signature_query(volume_id: Option<i64>, status: &str, show_deleted: bool) -> ListQuery {
    let mut sql = format!("{FILE_FROM} WHERE h.status=?1 AND f.is_dir=0");
    let mut params = vec![SqlValue::Text(status.to_string())];
    if let Some(v) = volume_id {
        params.push(SqlValue::Integer(v));
        sql.push_str(&format!(" AND f.volume_id=?{}", params.len()));
    }
    if !show_deleted {
        sql.push_str(" AND f.deleted=0");
    }
    ListQuery { from_where: sql, params, order: "f.path COLLATE NOCASE" }
}

/// Ids of the files that carry a file bookmark (any folder).
/// (volume id, path) of every flagged file, with the flag.
pub fn flagged_paths(case: &Path) -> std::collections::HashMap<(i64, String), String> {
    let sql = "SELECT f.volume_id, f.path, MAX(d.flag) FROM bookmarks b JOIN bookmark_details d ON d.bookmark_id = b.id JOIN files f ON f.id = b.file_id WHERE d.flag <> '' GROUP BY f.id";
    run(case, sql, &[]).map(|rows| rows.iter().map(|r| ((int(&r[0]), text(&r[1])), text(&r[2]))).collect()).unwrap_or_default()
}

/// Every bookmarked file with its flag name (empty when bookmarked but not flagged).
pub fn bookmarked_files(case: &Path) -> Result<std::collections::HashMap<i64, String>> {
    Ok(run(case, "SELECT b.file_id, COALESCE(MAX(d.flag), '') FROM bookmarks b LEFT JOIN bookmark_details d ON d.bookmark_id = b.id WHERE b.file_id IS NOT NULL GROUP BY b.file_id", &[])?.iter().map(|r| (int(&r[0]), text(&r[1]))).collect())
}

/// Every bookmarked carved file as (volume id, offset) with its flag name (empty when bookmarked but not flagged).
pub fn bookmarked_carved(case: &Path) -> std::collections::HashMap<(i64, i64), String> {
    let sql = "SELECT i.volume_id, i.ref_id, COALESCE(MAX(d.flag), '') FROM bookmark_items i LEFT JOIN bookmark_details d ON d.bookmark_id = i.bookmark_id WHERE i.kind = 'carved' AND i.volume_id IS NOT NULL AND i.ref_id IS NOT NULL GROUP BY i.volume_id, i.ref_id";
    run(case, sql, &[]).map(|rows| rows.iter().map(|r| ((int(&r[0]), int(&r[1])), text(&r[2]))).collect()).unwrap_or_default()
}

/// Alternate data streams and every hash result (one per stream) of a file.
pub fn streams(case: &Path, file_id: i64) -> Result<Vec<(String, u64)>> {
    let rows = run(case, "SELECT name,size FROM streams WHERE file_id=?1 ORDER BY name", &[SqlValue::Integer(file_id)])?;
    Ok(rows.iter().map(|r| (text(&r[0]), int(&r[1]) as u64)).collect())
}

pub fn stream_hashes(case: &Path, file_id: i64) -> Result<Vec<(String, String, String, String)>> {
    let rows = run(case, "SELECT stream,status,coalesce(sig_type,''),coalesce(md5,'') FROM hashes WHERE file_id=?1 ORDER BY stream", &[SqlValue::Integer(file_id)])?;
    Ok(rows.iter().map(|r| (text(&r[0]), text(&r[1]), text(&r[2]), text(&r[3]))).collect())
}

#[derive(Debug, Clone)]
pub struct JournalRow {
    pub time: Option<i64>,
    pub reasons: String,
    pub name: String,
    pub parent_path: String,
}

pub fn journal(case: &Path, volume_id: i64, name: &str, reason: &str, limit: usize) -> Result<Vec<JournalRow>> {
    let like = |s: &str| format!("%{}%", s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
    let sql = format!(
        "SELECT time,reasons,name,parent_path FROM usn WHERE volume_id=?1 AND name LIKE ?2 ESCAPE '\\' \
         AND reasons LIKE ?3 ESCAPE '\\' ORDER BY usn LIMIT {limit}"
    );
    let params = [SqlValue::Integer(volume_id), SqlValue::Text(like(name)), SqlValue::Text(like(reason))];
    Ok(run(case, &sql, &params)?
        .iter()
        .map(|r| JournalRow { time: opt_int(&r[0]), reasons: text(&r[1]), name: text(&r[2]), parent_path: text(&r[3]) })
        .collect())
}

/// The timeline's event sources, in the order of `TimelineQuery::kinds`.
#[derive(Debug, Clone)]
pub struct BookmarkItem {
    pub id: i64,
    pub folder: String,
    pub comment: String,
    pub path: Option<String>,
    pub volume_id: Option<i64>,
    pub evidence: Option<String>,
    /// Set for a bookmarked timeline row: its time (Unix seconds, UTC), category, source and what it said.
    pub kind: String,
    pub time: Option<i64>,
    pub category: String,
    pub source: String,
    pub name: String,
    pub detail: String,
    /// The flag name (`Follow up`, ...), empty when only bookmarked.
    pub flag: String,
    /// `selection`, `metadata`, `keyword` or empty (the whole item), with the part that matters.
    pub what: String,
    pub excerpt: String,
}

pub fn bookmarks(case: &Path) -> Result<Vec<BookmarkItem>> {
    let rows = run(
        case,
        "SELECT b.folder,b.comment,b.path,COALESCE(f.volume_id,i.volume_id),e.label || CASE WHEN e.removed_at IS NOT NULL THEN ' [REMOVED FROM CASE]' ELSE '' END,i.time,i.category,i.source,i.name,i.detail,i.kind,b.id,COALESCE(d.flag,''),COALESCE(d.what,''),COALESCE(d.excerpt,'') FROM bookmarks b \
         LEFT JOIN bookmark_items i ON i.bookmark_id=b.id \
         LEFT JOIN bookmark_details d ON d.bookmark_id=b.id \
         LEFT JOIN files f ON f.id=b.file_id LEFT JOIN volumes v ON v.id=COALESCE(f.volume_id,i.volume_id) LEFT JOIN evidence e ON e.id=v.evidence_id \
         ORDER BY b.folder,b.id",
        &[],
    )?;
    Ok(rows
        .iter()
        .map(|r| BookmarkItem { id: int(&r[11]), folder: text(&r[0]), comment: text(&r[1]), path: opt_text(&r[2]), volume_id: opt_int(&r[3]), evidence: opt_text(&r[4]), time: opt_int(&r[5]), category: text(&r[6]), source: text(&r[7]), name: text(&r[8]), detail: text(&r[9]), kind: text(&r[10]), flag: text(&r[12]), what: text(&r[13]), excerpt: text(&r[14]) })
        .collect())
}

/// Run user SQL for the SQL view; at most `limit` rows come back.
pub fn sql(case: &Path, query: &str, limit: usize) -> Result<(Vec<String>, Vec<Vec<String>>)> {
    let q = query.trim().trim_end_matches(';');
    let head = q.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
    let wrapped = if head == "select" || head == "with" { format!("SELECT * FROM ({q}) LIMIT {limit}") } else { q.to_string() };
    let t = query_values(case, &wrapped, &[]).map_err(|e| e.to_string())?;
    let rows = t.rows.iter().take(limit).map(|r| r.iter().map(text).collect()).collect();
    Ok((t.columns, rows))
}

/// Volumes that have change-journal records loaded.
pub fn journal_volumes(case: &Path) -> Vec<i64> {
    run(case, "SELECT DISTINCT volume_id FROM usn ORDER BY volume_id", &[]).map(|r| r.iter().map(|r| int(&r[0])).collect()).unwrap_or_default()
}

/// A file found by carving a volume's unallocated space.
#[derive(Debug, Clone)]
pub struct CarvedItem {
    pub volume_id: i64,
    /// Label of the evidence item the file was carved from.
    pub evidence: String,
    /// Partition index and file system of the volume.
    pub volume: String,
    pub offset: u64,
    pub length: u64,
    pub ext: String,
    pub kind: String,
    pub md5: String,
    pub sha256: String,
    pub entropy: f64,
    pub known: Option<bool>,
}

/// Carved files of every volume of the evidence still in the case (or of one evidence item when `evidence_id` is given).
pub fn carved(case: &Path, evidence_id: Option<i64>) -> Result<Vec<CarvedItem>> {
    let sql = format!(
        "SELECT c.volume_id,v.evidence_id,e.label,v.idx,v.fs,c.offset,c.length,c.ext,c.kind,c.md5,c.sha256,c.entropy,c.known \
         FROM carved c JOIN volumes v ON v.id=c.volume_id JOIN evidence e ON e.id=v.evidence_id \
         WHERE e.removed_at IS NULL AND (?1 IS NULL OR e.id=?1) ORDER BY e.id,v.idx,c.offset"
    );
    let arg = match evidence_id {
        Some(id) => SqlValue::Integer(id),
        None => SqlValue::Null,
    };
    let rows = run(case, &sql, &[arg])?;
    Ok(rows
        .iter()
        .map(|r| CarvedItem {
            volume_id: int(&r[0]),
            evidence: text(&r[2]),
            volume: format!("{} {}", int(&r[3]), text(&r[4])).trim().to_string(),
            offset: int(&r[5]) as u64,
            length: int(&r[6]) as u64,
            ext: text(&r[7]),
            kind: text(&r[8]),
            md5: text(&r[9]),
            sha256: text(&r[10]),
            entropy: opt_real(&r[11]).unwrap_or(0.0),
            known: opt_int(&r[12]).map(|v| v != 0),
        })
        .collect())
}

/// One entropy-test result with what is known about the file.
#[derive(Debug, Clone)]
pub struct EntropyItem {
    pub volume_id: i64,
    /// `None` for the whole-volume test.
    pub path: Option<String>,
    pub name: String,
    pub size: u64,
    pub bytes: u64,
    pub verdict: String,
    pub confidence: String,
    pub entropy: f64,
    pub chi_p: f64,
    pub serial: f64,
    pub blocks: u64,
    pub random_blocks: u64,
    /// Result of the extension check from the hash scan (MISMATCH, Match, ...), if the volume was scanned.
    pub ext_check: String,
    pub format: String,
    pub profile: Vec<f32>,
    pub notes: String,
}

impl EntropyItem {
    pub fn verdict_label(&self) -> &'static str {
        hfs_analyze::entropy::Verdict::from_key(&self.verdict).map_or("?", |v| v.label())
    }
}

/// The volume's entropy results, the most suspicious first (the order the case stores them in).
pub fn entropy(case: &Path, volume_id: i64) -> Result<Vec<EntropyItem>> {
    let rows = run(
        case,
        "SELECT e.volume_id, f.path, f.name, e.total_bytes, e.bytes, e.verdict, e.confidence, e.entropy, e.chi_p, e.serial, e.pi_error, e.blocks, e.random_blocks, COALESCE(h.status, ''), COALESCE(e.format, ''), COALESCE(e.profile, ''), COALESCE(e.notes, '')
         FROM entropy_tests e LEFT JOIN files f ON f.id = e.file_id LEFT JOIN hashes h ON h.file_id = f.id AND h.stream = ''
         WHERE e.volume_id = ?1
         ORDER BY CASE e.verdict WHEN 'encrypted' THEN 0 WHEN 'not-uniform' THEN 1 WHEN 'known-format' THEN 2 ELSE 3 END,
                  CASE e.confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, (h.status = 'MISMATCH') DESC, e.entropy DESC",
        &[SqlValue::Integer(volume_id)],
    )?;
    Ok(rows
        .iter()
        .map(|r| EntropyItem {
            volume_id: int(&r[0]),
            path: opt_text(&r[1]),
            name: opt_text(&r[2]).unwrap_or_else(|| "(whole volume)".into()),
            size: int(&r[3]) as u64,
            bytes: int(&r[4]) as u64,
            verdict: text(&r[5]),
            confidence: text(&r[6]),
            entropy: opt_real(&r[7]).unwrap_or(0.0),
            chi_p: opt_real(&r[8]).unwrap_or(0.0),
            serial: opt_real(&r[9]).unwrap_or(0.0),
            blocks: int(&r[11]) as u64,
            random_blocks: int(&r[12]) as u64,
            ext_check: text(&r[13]),
            format: text(&r[14]),
            profile: text(&r[15]).split(',').filter_map(|v| v.parse().ok()).collect(),
            notes: text(&r[16]),
        })
        .collect())
}

/// Volumes that have entropy results stored.
pub fn entropy_volumes(case: &Path) -> Vec<i64> {
    run(case, "SELECT DISTINCT volume_id FROM entropy_tests ORDER BY volume_id", &[]).map(|r| r.iter().map(|r| int(&r[0])).collect()).unwrap_or_default()
}

#[cfg(test)]
mod name_tests {
    use super::*;

    #[test]
    fn name_patterns_follow_wildcards() {
        assert_eq!(name_patterns("report"), vec!["%report%"]);
        assert_eq!(name_patterns("*.docx"), vec!["%.docx"]);
        assert_eq!(name_patterns("IMG_????.jpg"), vec!["IMG\\_____.jpg"], "a literal underscore is escaped, ? becomes _");
        assert_eq!(name_patterns("*.jpg | *.png"), vec!["%.jpg", "%.png"]);
        assert_eq!(name_patterns("50%_off"), vec!["%50\\%\\_off%"]);
        assert!(name_patterns("  |  ").is_empty());
    }
}
