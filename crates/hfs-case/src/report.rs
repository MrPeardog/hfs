//! Quick Report: a self-contained HTML file, the same report as a Word document (DOCX) and as a PDF (printed
//! by the installed browser), and a CSV of the bookmarks. It states what the case holds and, above all, what the examiner bookmarked and why:
//! evidence and its verification, case totals, bookmarks by folder (picture thumbnails from the
//! Gallery cache when there is one, hashes, times in the evidence's zone, metadata), hash set
//! matches, keyword searches, encryption findings, carved files and the audit log with the result
//! of its hash-chain check. The report's own SHA-256 goes into the audit log. Nothing is overwritten.

use std::path::{Path, PathBuf};

use rusqlite::{params, OpenFlags};
use sha2::{Digest, Sha256};

use crate::case_notes::NotesCheck;
use crate::report_doc::{self, good, mono, plain, warn, Block, Doc, Item, Span};
use crate::{now_utc, other, Case, Result};

/// Makes a thumbnail of a bookmarked picture straight from the evidence when the Gallery has none. Mounted volumes
/// are kept between pictures.
#[derive(Default)]
struct ThumbMaker {
    mounts: std::collections::HashMap<(i64, usize), Option<(hfs_process::Evidence, Box<dyn hfs_fs::FileSystem>)>>,
}

/// Stops a read at a size limit.
struct Limited(Vec<u8>);

impl std::io::Write for Limited {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.0.len() + b.len() > (48 << 20) {
            return Err(std::io::Error::other("picture larger than the limit"));
        }
        self.0.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl ThumbMaker {
    /// `(width, height, JPEG bytes)` of a picture no larger than 160 pixels on a side; `None` when the file is not a
    /// picture this build can decode (JPEG, PNG, GIF, BMP) or cannot be read.
    fn make(&mut self, case: &Case, file_id: i64, path: &str) -> Option<(i64, i64, Vec<u8>)> {
        let ext = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
        if !matches!(ext.as_str(), "jpg" | "jpeg" | "jpe" | "jfif" | "png" | "gif" | "bmp") {
            return None;
        }
        let (record, name, evidence_id, part): (i64, String, i64, i64) = case
            .conn
            .query_row("SELECT f.record, f.name, v.evidence_id, v.idx FROM files f JOIN volumes v ON v.id = f.volume_id WHERE f.id = ?", [file_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .ok()?;
        let slot = self.mounts.entry((evidence_id, part as usize)).or_insert_with(|| {
            let ev = crate::ops::open_image(&case.evidence_by_id(evidence_id).ok()?).ok()?;
            let fs = ev.mount(ev.partition(part as usize)?).ok()?;
            Some((ev, fs))
        });
        let (_ev, fs) = slot.as_ref()?;
        let mut data = Limited(Vec::new());
        fs.copy_stream_to(record as u64, "", &mut data).ok()?;
        let img = image::load_from_memory(&data.0).ok()?;
        let orientation = hfs_analyze::metadata::read(&name, &data.0[..data.0.len().min(4 << 20)]).iter().find(|i| i.key == "Orientation").and_then(|i| i.value.parse::<u32>().ok()).unwrap_or(1);
        let img = match orientation {
            3 => img.rotate180(),
            6 => img.rotate90(),
            8 => img.rotate270(),
            2 => img.fliph(),
            4 => img.flipv(),
            5 => img.rotate90().fliph(),
            7 => img.rotate270().fliph(),
            _ => img,
        };
        let small = img.thumbnail(160, 160).to_rgb8();
        let mut out = Vec::new();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 84).encode_image(&small).ok()?;
        Some((small.width() as i64, small.height() as i64, out))
    }
}

#[derive(Debug, Clone)]
pub struct ReportOptions {
    /// Report title (default: the case name).
    pub title: Option<String>,
    /// Free text from the examiner, shown under the title.
    pub notes: String,
    /// Only these bookmark folders (None = all).
    pub folders: Option<Vec<String>>,
    /// Only these bookmarks (by id; None = all of the chosen folders). Narrows `folders` further.
    pub bookmarks: Option<Vec<i64>>,
    pub thumbnails: bool,
    pub metadata: bool,
    pub hash_hits: bool,
    pub keywords: bool,
    pub encryption: bool,
    pub carved: bool,
    /// Add the case notes (the Case Notes window's text) with their hash of record and whether the file still matches it.
    pub case_notes: bool,
    /// Newest audit log rows to list (0 = none; the chain check is always stated).
    pub log_rows: usize,
    /// Also write `<name>-bookmarks.csv` beside the report.
    pub csv: bool,
    /// Which files to write: the name given is used with `.html`, `.docx` and `.pdf` (the PDF needs Edge or Chrome).
    pub html: bool,
    pub docx: bool,
    pub pdf: bool,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self { title: None, notes: String::new(), folders: None, bookmarks: None, thumbnails: true, metadata: true, hash_hits: true, keywords: true, encryption: true, carved: true, case_notes: false, log_rows: 100, csv: true, html: true, docx: false, pdf: false }
    }
}

#[derive(Debug, Clone)]
pub struct ReportResult {
    /// The first file written (HTML, else DOCX, else PDF).
    pub html: PathBuf,
    pub docx: Option<PathBuf>,
    pub pdf: Option<PathBuf>,
    pub csv: Option<PathBuf>,
    pub bookmarks: usize,
    pub thumbnails: usize,
    pub bytes: u64,
    pub sha256: String,
    /// False if the audit log's hash chain is broken (the report says so too).
    pub log_intact: bool,
}

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c if (c as u32) < 32 && c != '\n' && c != '\t' => o.push(' '),
            c => o.push(c),
        }
    }
    o
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn size_text(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let (mut v, mut i) = (n as f64, 0);
    while v >= 1024.0 && i < 4 {
        v /= 1024.0;
        i += 1;
    }
    let digits: String = n.to_string().as_bytes().rchunks(3).rev().map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(",");
    if i == 0 {
        format!("{digits} bytes")
    } else {
        format!("{v:.1} {} ({digits} bytes)", U[i])
    }
}

struct Mark {
    id: i64,
    folder: String,
    path: Option<String>,
    comment: String,
    at: String,
    file_id: Option<i64>,
    evidence: Option<String>,
    part: Option<i64>,
    tz: Option<String>,
    size: Option<i64>,
    deleted: bool,
    is_dir: bool,
    created: Option<String>,
    modified: Option<String>,
    accessed: Option<String>,
    md5: Option<String>,
    sha1: Option<String>,
    sha256: Option<String>,
    status: Option<String>,
    sig: Option<String>,
    /// Set for a bookmarked timeline row: kind, time in the evidence zone, time (UTC), category, source, name, detail.
    item_kind: Option<String>,
    item_time: Option<String>,
    item_utc: Option<i64>,
    item_category: Option<String>,
    item_source: Option<String>,
    item_name: Option<String>,
    item_detail: Option<String>,
    flag: String,
    what: String,
    excerpt: String,
}

fn excerpt_label(what: &str) -> String {
    match what {
        "selection" => "Selected part of the file".to_string(),
        "metadata" => "Metadata of the file".to_string(),
        "keyword" => "Keyword hit with its context".to_string(),
        other => other.to_string(),
    }
}

pub fn quick_report(case: &Case, dest: &Path, opts: &ReportOptions) -> Result<ReportResult> {
    if !(opts.html || opts.docx || opts.pdf) {
        return other("choose at least one report format".to_string());
    }
    // `dest` names the report; its extension is replaced for each format asked for.
    // A report name with its own dots ("case 4.2") keeps them; a known report extension is replaced.
    let base = if dest.extension().is_some_and(|e| ["html", "htm", "docx", "pdf"].iter().any(|x| e.eq_ignore_ascii_case(x))) { dest.with_extension("") } else { dest.to_path_buf() };
    let with_ext = |ext: &str| {
        let mut n = base.as_os_str().to_os_string();
        n.push(".");
        n.push(ext);
        PathBuf::from(n)
    };
    let (html_path, docx_path, pdf_path) = (with_ext("html"), with_ext("docx"), with_ext("pdf"));
    let wanted: Vec<&PathBuf> = [(opts.html, &html_path), (opts.docx, &docx_path), (opts.pdf, &pdf_path)].into_iter().filter(|w| w.0).map(|w| w.1).collect();
    for w in &wanted {
        if w.exists() {
            return other(format!("{} already exists; the report does not overwrite files", w.display()));
        }
    }
    let csv_path = opts.csv.then(|| {
        let stem = base.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "report".to_string());
        base.with_file_name(format!("{stem}-bookmarks.csv"))
    });
    if let Some(c) = &csv_path {
        if c.exists() {
            return other(format!("{} already exists; the report does not overwrite files", c.display()));
        }
    }
    let conn = &case.conn;
    let meta = |k: &str| case.meta(k).ok().flatten().unwrap_or_default();
    let name = meta("name");
    let examiner = meta("examiner");
    let title = opts.title.clone().filter(|t| !t.trim().is_empty()).unwrap_or_else(|| if name.is_empty() { "Case report".to_string() } else { name.clone() });
    let case_file = case.path().file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
    let sum = case.summary()?;
    let log = case.verify_log()?;

    let mut doc = Doc { title: title.clone(), blocks: Vec::new() };
    let b = &mut doc.blocks;
    b.push(Block::Title(title.clone()));
    b.push(Block::Meta(vec![plain(format!(
        "Examiner: {} \u{b7} Case file: {} \u{b7} Report made {} UTC \u{b7} hfs {}",
        if examiner.is_empty() { "(not recorded)" } else { &examiner },
        case_file,
        now_utc(),
        env!("CARGO_PKG_VERSION")
    ))]));
    if !opts.notes.trim().is_empty() {
        b.push(Block::Notes(opts.notes.trim().to_string()));
    }

    // ---- evidence
    b.push(Block::H2("Evidence".into()));
    let evidence = case.evidence()?;
    if evidence.is_empty() {
        b.push(Block::Para(vec![plain("No evidence has been added to this case.")]));
    }
    for ev in evidence.iter().filter(|e| e.removed.is_none()) {
        let verdict = match ev.hash_verified {
            Some(true) => good("stored hashes verified"),
            Some(false) => warn("HASH MISMATCH: the image does not match its stored hash"),
            None => plain("not verified"),
        };
        b.push(Block::H3(ev.label.clone(), String::new()));
        let mut kv: Vec<(String, Vec<Span>)> = vec![("File".into(), vec![plain(ev.path.clone())]), ("Format".into(), vec![plain(ev.format.clone())]), ("Size".into(), vec![plain(size_text(ev.size_bytes))])];
        for (k, v) in [("Stored MD5", &ev.stored_md5), ("Stored SHA-1", &ev.stored_sha1), ("Computed MD5", &ev.computed_md5), ("Computed SHA-1", &ev.computed_sha1)] {
            if let Some(m) = v {
                kv.push((k.into(), vec![mono(m.clone())]));
            }
        }
        kv.push(("Verification".into(), vec![verdict]));
        kv.push(("Time zone".into(), vec![plain(ev.tz.clone())]));
        kv.push(("Added to case".into(), vec![plain(ev.added_at.clone())]));
        b.push(Block::Facts(kv));
        let vols = case.volumes(ev.id)?;
        let rows: Vec<Vec<String>> = vols
            .iter()
            .map(|v| vec![v.idx.to_string(), v.fs.clone(), v.scheme.clone(), v.start_lba.to_string(), v.sectors.to_string(), v.label.clone(), v.file_count.map_or("not loaded".into(), |n| n.to_string())])
            .collect();
        b.push(Block::Table(["#", "File system", "Scheme", "Start LBA", "Sectors", "Label", "Entries"].iter().map(|s| s.to_string()).collect(), rows));
    }

    let removed: Vec<_> = evidence.iter().filter(|e| e.removed.is_some()).collect();
    if !removed.is_empty() {
        b.push(Block::H2("Evidence removed from the case".into()));
        b.push(Block::Para(vec![plain("These items were removed from the case's views and reports. Nothing was deleted from the case file; bookmarks that point into them are marked [REMOVED FROM CASE].")]));
        let rows: Vec<Vec<String>> = removed.iter().filter_map(|e| e.removed.as_ref().map(|r| vec![e.label.clone(), e.path.clone(), r.at.clone(), r.by.clone(), r.reason.clone()])).collect();
        b.push(Block::Table(["Label", "Image", "Removed", "By", "Reason"].iter().map(|s| s.to_string()).collect(), rows));
    }

    // ---- totals
    b.push(Block::H2("Case totals".into()));
    b.push(Block::Table(
        ["Files", "Folders", "Deleted", "Streams", "Hashed", "Hash errors", "Known (hash set)", "Bookmarks"].iter().map(|s| s.to_string()).collect(),
        vec![vec![sum.files, sum.folders, sum.deleted, sum.streams, sum.hashed, sum.hash_errors, sum.known, sum.bookmarks].iter().map(|n| n.to_string()).collect()],
    ));

    // ---- bookmarks
    let mut st = conn.prepare(
        "SELECT b.folder, b.path, b.comment, b.created_at, b.file_id, e.label || CASE WHEN e.removed_at IS NOT NULL THEN ' [REMOVED FROM CASE]' ELSE '' END, v.idx, e.tz, f.size, f.deleted, f.is_dir,
                hfs_local_time(f.created, e.tz), hfs_local_time(f.modified, e.tz), hfs_local_time(f.accessed, e.tz),
                x.md5, x.sha1, x.sha256, x.status, x.sig_type,
                i.kind, hfs_local_time(i.time, e.tz), i.time, i.category, i.source, i.name, i.detail,
                COALESCE(d.flag, ''), COALESCE(d.what, ''), COALESCE(d.excerpt, ''), b.id
         FROM bookmarks b
         LEFT JOIN bookmark_items i ON i.bookmark_id = b.id
         LEFT JOIN bookmark_details d ON d.bookmark_id = b.id
         LEFT JOIN files f ON f.id = b.file_id LEFT JOIN volumes v ON v.id = COALESCE(f.volume_id, i.volume_id) LEFT JOIN evidence e ON e.id = v.evidence_id
         LEFT JOIN hashes x ON x.file_id = f.id AND x.stream = ''
         ORDER BY b.folder, b.id",
    )?;
    let marks: Vec<Mark> = st
        .query_map([], |r| {
            Ok(Mark {
                folder: r.get(0)?,
                path: r.get(1)?,
                comment: r.get(2)?,
                at: r.get(3)?,
                file_id: r.get(4)?,
                evidence: r.get(5)?,
                part: r.get(6)?,
                tz: r.get(7)?,
                size: r.get(8)?,
                deleted: r.get::<_, Option<i64>>(9)?.unwrap_or(0) != 0,
                is_dir: r.get::<_, Option<i64>>(10)?.unwrap_or(0) != 0,
                created: r.get(11)?,
                modified: r.get(12)?,
                accessed: r.get(13)?,
                md5: r.get(14)?,
                sha1: r.get(15)?,
                sha256: r.get(16)?,
                status: r.get(17)?,
                sig: r.get(18)?,
                item_kind: r.get(19)?,
                item_time: r.get(20)?,
                item_utc: r.get(21)?,
                item_category: r.get(22)?,
                item_source: r.get(23)?,
                item_name: r.get(24)?,
                item_detail: r.get(25)?,
                flag: r.get(26)?,
                what: r.get(27)?,
                excerpt: r.get(28)?,
                id: r.get(29)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    let marks: Vec<Mark> = marks.into_iter().filter(|m| opts.folders.as_ref().is_none_or(|f| f.iter().any(|x| x.eq_ignore_ascii_case(&m.folder))))
        .filter(|m| opts.bookmarks.as_ref().is_none_or(|ids| ids.contains(&m.id)))
        .collect();

    let mut maker = ThumbMaker::default();
    let thumbs = if opts.thumbnails {
        // Opened for writing so thumbnails made here are kept for the Gallery too; falls back to read-only.
        let p = case.path().with_extension("hfsthumbs");
        rusqlite::Connection::open(&p)
            .ok()
            .and_then(|c| c.execute_batch("CREATE TABLE IF NOT EXISTS thumbs (carved INTEGER NOT NULL, id INTEGER NOT NULL, dim INTEGER NOT NULL, w INTEGER NOT NULL, h INTEGER NOT NULL, jpeg BLOB NOT NULL, PRIMARY KEY (carved, id, dim));").ok().map(|_| c))
            .or_else(|| rusqlite::Connection::open_with_flags(&p, OpenFlags::SQLITE_OPEN_READ_ONLY).ok())
    } else {
        None
    };
    let mut meta_stmt = conn.prepare("SELECT grp, key, value FROM file_metadata WHERE file_id = ? ORDER BY grp, key LIMIT 80")?;
    let mut thumb_count = 0usize;
    b.push(Block::H2("Bookmarks".into()));
    if marks.is_empty() {
        b.push(Block::Para(vec![plain("Nothing is bookmarked.")]));
    }
    let mut last_folder: Option<&str> = None;
    for m in &marks {
        if last_folder != Some(m.folder.as_str()) {
            let n = marks.iter().filter(|x| x.folder == m.folder).count();
            b.push(Block::H3(m.folder.clone(), format!("({n})")));
            last_folder = Some(&m.folder);
        }
        let mut it = Item::default();
        if let (Some(db), Some(fid)) = (&thumbs, m.file_id) {
            let mut jpeg: Option<Vec<u8>> = db.query_row("SELECT jpeg FROM thumbs WHERE carved = 0 AND id = ? ORDER BY ABS(dim - 160) LIMIT 1", [fid], |r| r.get(0)).ok();
            // A bookmarked picture is shown in the report even if the Gallery never made a thumbnail of it.
            if jpeg.is_none() && !m.is_dir {
                if let Some((w, h, bytes)) = maker.make(case, fid, m.path.as_deref().unwrap_or("")) {
                    let _ = db.execute("INSERT OR REPLACE INTO thumbs(carved, id, dim, w, h, jpeg) VALUES (0, ?, 160, ?, ?, ?)", params![fid, w, h, bytes]);
                    jpeg = Some(bytes);
                }
            }
            if jpeg.is_some() {
                thumb_count += 1;
            }
            it.jpeg = jpeg;
        }
        it.flag = crate::flags::flag(&m.flag).map(|f| (f.name.to_string(), f.rgb));
        it.path = m.path.as_deref().or(m.item_name.as_deref()).unwrap_or(if m.file_id.is_none() { "(case note)" } else { "(file no longer in the case)" }).to_string();
        it.deleted = m.deleted;
        it.comment = m.comment.clone();
        if !m.excerpt.is_empty() {
            it.excerpt = Some((excerpt_label(&m.what), m.excerpt.clone()));
        }
        let mut kv = |k: &str, v: Option<&str>, mono: bool| {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                it.facts.push((k.to_string(), v.to_string(), mono));
            }
        };
        if let Some(e) = &m.evidence {
            kv("Evidence", Some(&format!("{e}, partition {}", m.part.unwrap_or(0))), false);
        }
        let zone = m.tz.as_deref().unwrap_or("UTC");
        // A bookmarked timeline row: what it was, and the time it stands for.
        if m.item_kind.is_some() {
            kv("Timeline row", m.item_category.as_ref().zip(m.item_source.as_ref()).map(|(c, s)| format!("{c}: {s}")).as_deref(), false);
            kv("Timeline time", m.item_time.as_ref().map(|t| format!("{t} ({zone})")).as_deref(), false);
            kv("Timeline time (UTC)", m.item_utc.map(|u| format!("{} UTC", utc_text(u))).as_deref(), false);
            kv("What it said", m.item_detail.as_deref(), false);
        }
        if !m.is_dir && m.file_id.is_some() {
            kv("Size", m.size.map(|s| size_text(s as u64)).as_deref(), false);
        }
        kv("Created", m.created.as_ref().map(|t| format!("{t} ({zone})")).as_deref(), false);
        kv("Modified", m.modified.as_ref().map(|t| format!("{t} ({zone})")).as_deref(), false);
        kv("Accessed", m.accessed.as_ref().map(|t| format!("{t} ({zone})")).as_deref(), false);
        kv("MD5", m.md5.as_deref(), true);
        kv("SHA-1", m.sha1.as_deref(), true);
        kv("SHA-256", m.sha256.as_deref(), true);
        let sig = match (&m.status, &m.sig) {
            (Some(s), Some(t)) => Some(format!("{s}: {t}")),
            (Some(s), None) => Some(s.clone()),
            _ => None,
        };
        kv("Signature", sig.as_deref(), false);
        kv("Bookmarked", Some(&m.at), false);
        if opts.metadata {
            if let Some(fid) = m.file_id {
                it.metadata = meta_stmt.query_map([fid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
            }
        }
        b.push(Block::Item(it));
    }

    // ---- hash set matches
    if opts.hash_hits {
        let sets: Vec<(i64, String, String, i64, String, String)> = conn
            .prepare("SELECT id, name, kind, hashes, file_sha256, matched_at FROM hashsets ORDER BY name")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?
            .collect::<rusqlite::Result<_>>()?;
        if !sets.is_empty() {
            b.push(Block::H2("Hash set matches".into()));
            let mut rows = Vec::new();
            for (id, n, kind, hashes, sha, at) in &sets {
                let files: i64 = conn.query_row("SELECT COUNT(*) FROM hash_hits WHERE set_id = ?", [id], |r| r.get(0))?;
                let carved: i64 = conn.query_row("SELECT COUNT(*) FROM carved_hits WHERE set_id = ?", [id], |r| r.get(0))?;
                rows.push(vec![n.clone(), kind.clone(), hashes.to_string(), files.to_string(), carved.to_string(), at.clone(), sha.clone()]);
            }
            b.push(Block::Table(["Set", "Kind", "Hashes", "Files matched", "Carved matched", "Matched at", "Set file SHA-256"].iter().map(|s| s.to_string()).collect(), rows));
            for (id, n, kind, ..) in sets.iter().filter(|s| s.2 != "good") {
                let hits: Vec<Vec<String>> = conn
                    .prepare("SELECT evidence, partition, path, size, deleted FROM hash_hit_files WHERE hash_set = ? AND kind = ? AND file_id IN (SELECT f.id FROM files f WHERE f.volume_id NOT IN (SELECT v.id FROM volumes v JOIN evidence e ON e.id = v.evidence_id WHERE e.removed_at IS NOT NULL)) ORDER BY evidence, path LIMIT 200")?
                    .query_map(params![n, kind], |r| {
                        Ok(vec![r.get::<_, String>(0)?, r.get::<_, i64>(1)?.to_string(), r.get::<_, String>(2)?, r.get::<_, i64>(3)?.to_string(), if r.get::<_, i64>(4)? != 0 { "deleted".into() } else { String::new() }])
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                let total: i64 = conn.query_row("SELECT COUNT(*) FROM hash_hits WHERE set_id = ?", [id], |r| r.get(0))?;
                if !hits.is_empty() {
                    b.push(Block::H3(format!("{n} ({kind})"), format!("{}{}", if total > 200 { "first 200 of " } else { "" }, total)));
                    b.push(Block::Table(["Evidence", "Part", "Path", "Size", ""].iter().map(|s| s.to_string()).collect(), hits));
                }
            }
        }
    }

    // ---- keyword searches
    if opts.keywords {
        let searches: Vec<(i64, String, String, String, String, i64, i64)> = conn
            .prepare("SELECT id, name, terms, scope, created_at, files, hits FROM keyword_searches ORDER BY id")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?
            .collect::<rusqlite::Result<_>>()?;
        if !searches.is_empty() {
            b.push(Block::H2("Keyword searches".into()));
            for (id, n, terms, scope, at, files, hits) in &searches {
                b.push(Block::H3(n.clone(), String::new()));
                b.push(Block::Meta(vec![plain(format!("{at} \u{b7} {scope} \u{b7} {files} files searched \u{b7} {hits} hits"))]));
                let per: Vec<Vec<String>> = conn
                    .prepare("SELECT term, COUNT(*), COUNT(DISTINCT file_id) FROM keyword_hits WHERE search_id = ? GROUP BY term ORDER BY 2 DESC")?
                    .query_map([id], |r| Ok(vec![r.get::<_, String>(0)?, r.get::<_, i64>(1)?.to_string(), r.get::<_, i64>(2)?.to_string()]))?
                    .collect::<rusqlite::Result<_>>()?;
                if per.is_empty() {
                    b.push(Block::Para(vec![plain(format!("No hits for: {}", terms.replace('\n', ", ")))]));
                } else {
                    b.push(Block::Table(["Keyword", "Hits", "Files"].iter().map(|s| s.to_string()).collect(), per));
                }
            }
        }
    }

    // ---- encryption findings
    if opts.encryption {
        let rows: Vec<Vec<String>> = conn
            .prepare(
                "SELECT COALESCE(f.path, '(whole volume ' || v.idx || ')'), e.label, t.entropy, t.confidence, COALESCE(t.format, ''), t.bytes
                 FROM entropy_tests t JOIN volumes v ON v.id = t.volume_id JOIN evidence e ON e.id = v.evidence_id LEFT JOIN files f ON f.id = t.file_id
                 WHERE t.verdict = 'encrypted' AND e.removed_at IS NULL ORDER BY CASE t.confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, t.entropy DESC LIMIT 100",
            )?
            .query_map([], |r| Ok(vec![r.get::<_, String>(0)?, r.get::<_, String>(1)?, format!("{:.3}", r.get::<_, f64>(2)?), r.get::<_, String>(3)?, r.get::<_, String>(4)?, size_text(r.get::<_, i64>(5)? as u64)]))?
            .collect::<rusqlite::Result<_>>()?;
        if !rows.is_empty() {
            b.push(Block::H2("Data that looks encrypted".into()));
            b.push(Block::Meta(vec![plain("A statistical finding only: well-compressed data without a header looks the same. Confidence says how much data it rests on.")]));
            b.push(Block::Table(["Path", "Evidence", "Bits per byte", "Confidence", "Format", "Examined"].iter().map(|s| s.to_string()).collect(), rows));
        }
    }

    // ---- carved
    if opts.carved {
        let rows: Vec<Vec<String>> = conn
            .prepare("SELECT kind, COUNT(*), SUM(length) FROM carved GROUP BY kind ORDER BY 2 DESC")?
            .query_map([], |r| Ok(vec![r.get::<_, String>(0)?, r.get::<_, i64>(1)?.to_string(), size_text(r.get::<_, i64>(2)? as u64)]))?
            .collect::<rusqlite::Result<_>>()?;
        if !rows.is_empty() {
            b.push(Block::H2("Carved files".into()));
            b.push(Block::Table(["Type", "Files", "Total size"].iter().map(|s| s.to_string()).collect(), rows));
        }
    }

    // ---- audit log
    if opts.case_notes {
        b.push(Block::H2("Case notes".into()));
        let (check, file_text) = case.notes_check()?;
        let recorded = case.notes_recorded_text()?;
        let latest = case.notes_latest()?;
        // The text shown is the hashed one: the file when it matches (or has no record), else what the case recorded.
        let (shown, hash) = match (&check, recorded) {
            (NotesCheck::Verified { sha256, .. }, _) => (Some(file_text), Some(sha256.clone())),
            (NotesCheck::Unrecorded { actual }, _) => (Some(file_text), Some(actual.clone())),
            (NotesCheck::Changed { recorded: h, .. } | NotesCheck::Missing { recorded: h }, Some(t)) => (Some(t), Some(h.clone())),
            _ => (None, None),
        };
        match &check {
            NotesCheck::Empty => b.push(Block::Para(vec![plain("No case notes were written.")])),
            NotesCheck::Verified { version, .. } => b.push(Block::Para(vec![good(format!("Hash verified: the notes file matches the hash of record (version {version}).")) ])),
            NotesCheck::Changed { actual, .. } => b.push(Block::Para(vec![warn(format!("HASH MISMATCH: the notes file was changed outside HFS (file SHA-256 {actual}). The text below is the version on record."))])),
            NotesCheck::Missing { .. } => b.push(Block::Para(vec![warn("The notes file is missing. The text below is the version on record.")])),
            NotesCheck::Unrecorded { .. } => b.push(Block::Para(vec![warn("A notes file exists but HFS has no hash of record for it. The hash below is the file's own.")])),
        }
        if let (Some(text), Some(hash)) = (shown, hash) {
            let mut facts = vec![("File".to_string(), vec![plain(case.notes_path().display().to_string())]), ("SHA-256".to_string(), vec![mono(hash)])];
            if let Some(l) = latest {
                facts.push(("Last saved".to_string(), vec![plain(format!("{} UTC (version {}, {} saved in all)", l.saved_at, l.id, case.notes_history()?.len()))]));
            }
            b.push(Block::Facts(facts));
            if text.trim().is_empty() {
                b.push(Block::Para(vec![plain("(the notes are empty)")]));
            } else {
                b.push(Block::Notes(text.trim_end().to_string()));
            }
        }
    }

    b.push(Block::H2("Audit log".into()));
    if let Some((id, why)) = &log.broken_at {
        b.push(Block::Para(vec![warn(format!("The audit log's hash chain is BROKEN at row {id}: {why}. Rows before it ({}) are intact.", log.rows))]));
    } else {
        b.push(Block::Para(vec![good("Hash chain intact"), plain(format!(": {} rows. Head hash ", log.rows)), mono(log.head.clone()), plain(" (note it outside the case file to detect later tampering).")]));
    }
    if opts.log_rows > 0 {
        let rows: Vec<Vec<String>> = case.recent_log(opts.log_rows)?.into_iter().rev().map(|l| vec![l.at, l.action, l.detail]).collect();
        b.push(Block::Meta(vec![plain(format!("Newest {} rows, oldest first.", rows.len()))]));
        b.push(Block::Table(["Time (UTC)", "Action", "Detail"].iter().map(|s| s.to_string()).collect(), rows));
    }
    b.push(Block::Footer(format!("Made by hfs {} from {}. The report file's SHA-256 is recorded in the case's audit log.", env!("CARGO_PKG_VERSION"), case_file)));

    // ---- write (never over an existing file), hash, log
    if let Some(dir) = dest.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let create = |path: &Path, bytes: &[u8]| std::fs::OpenOptions::new().write(true).create_new(true).open(path).and_then(|mut f| std::io::Write::write_all(&mut f, bytes));
    let hex = |d: &[u8]| -> String { Sha256::digest(d).iter().map(|b| format!("{b:02x}")).collect() };
    let html = report_doc::render_html(&doc);
    let mut written: Vec<(&'static str, PathBuf, String)> = Vec::new();
    let mut total_bytes = 0u64;
    if opts.html {
        create(&html_path, html.as_bytes())?;
        written.push(("HTML", html_path.clone(), hex(html.as_bytes())));
        total_bytes += html.len() as u64;
    }
    if opts.docx {
        let d = report_doc::render_docx(&doc);
        create(&docx_path, &d)?;
        written.push(("DOCX", docx_path.clone(), hex(&d)));
        total_bytes += d.len() as u64;
    }
    if opts.pdf {
        // The browser prints the HTML; a temporary copy is used when no HTML report was asked for.
        // That copy goes in a TMP folder beside the case file, and is removed (with the folder, if empty) afterwards.
        let tmp_dir = case.path().parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new(".")).join("TMP");
        let (src, temp) = if opts.html { (html_path.clone(), false) } else { (tmp_dir.join(format!("print-{}.html", std::process::id())), true) };
        if temp {
            std::fs::create_dir_all(&tmp_dir)?;
            std::fs::write(&src, html.as_bytes())?;
        }
        let r = report_doc::html_to_pdf(&src, &pdf_path);
        if temp {
            let _ = std::fs::remove_file(&src);
            let _ = std::fs::remove_dir(&tmp_dir); // only succeeds when empty
        }
        r?;
        let bytes = std::fs::read(&pdf_path)?;
        written.push(("PDF", pdf_path.clone(), hex(&bytes)));
        total_bytes += bytes.len() as u64;
    }
    let sha256 = written.first().map(|w| w.2.clone()).unwrap_or_default();
    if let Some(cp) = &csv_path {
        let mut c = String::from("Folder,Comment,Evidence,Partition,Path,Deleted,Size,Created,Modified,Accessed,MD5,SHA-1,SHA-256,Signature,Bookmarked,Item kind,Item time (evidence zone),Item time (UTC),Item category,Item source,Item name,Item detail,Flag,Part,Excerpt\r\n");
        for m in &marks {
            let sig = match (&m.status, &m.sig) {
                (Some(s), Some(t)) => format!("{s}: {t}"),
                (Some(s), None) => s.clone(),
                _ => String::new(),
            };
            let f = [
                m.folder.clone(),
                m.comment.clone(),
                m.evidence.clone().unwrap_or_default(),
                m.part.map(|p| p.to_string()).unwrap_or_default(),
                m.path.clone().unwrap_or_default(),
                if m.deleted { "yes".into() } else { String::new() },
                m.size.map(|s| s.to_string()).unwrap_or_default(),
                m.created.clone().unwrap_or_default(),
                m.modified.clone().unwrap_or_default(),
                m.accessed.clone().unwrap_or_default(),
                m.md5.clone().unwrap_or_default(),
                m.sha1.clone().unwrap_or_default(),
                m.sha256.clone().unwrap_or_default(),
                sig,
                m.at.clone(),
                m.item_kind.clone().unwrap_or_default(),
                m.item_time.clone().unwrap_or_default(),
                m.item_utc.map(utc_text).unwrap_or_default(),
                m.item_category.clone().unwrap_or_default(),
                m.item_source.clone().unwrap_or_default(),
                m.item_name.clone().unwrap_or_default(),
                m.item_detail.clone().unwrap_or_default(),
                m.flag.clone(),
                m.what.clone(),
                m.excerpt.clone(),
            ];
            c.push_str(&f.iter().map(|s| csv_field(s)).collect::<Vec<_>>().join(","));
            c.push_str("\r\n");
        }
        std::fs::OpenOptions::new().write(true).create_new(true).open(cp).and_then(|mut f| std::io::Write::write_all(&mut f, c.as_bytes()))?;
    }
    let files: Vec<String> = written.iter().map(|(k, p, h)| format!("{k} {} SHA-256 {h}", p.display())).collect();
    case.log("report", &format!("quick report ({} bookmark(s), {} thumbnail(s)): {}", marks.len(), thumb_count, files.join("; ")))?;
    let pick = |k: &str| written.iter().find(|w| w.0 == k).map(|w| w.1.clone());
    Ok(ReportResult { html: written.first().map(|w| w.1.clone()).unwrap_or_else(|| dest.to_path_buf()), docx: pick("DOCX"), pdf: pick("PDF"), csv: csv_path, bookmarks: marks.len(), thumbnails: thumb_count, bytes: total_bytes, sha256, log_intact: log.broken_at.is_none() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_and_base64() {
        assert_eq!(esc("<a href=\"x\">&'"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;");
        assert_eq!(report_doc::base64(b""), "");
        assert_eq!(report_doc::base64(b"f"), "Zg==");
        assert_eq!(report_doc::base64(b"fo"), "Zm8=");
        assert_eq!(report_doc::base64(b"foo"), "Zm9v");
        assert_eq!(report_doc::base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(size_text(1536), "1.5 KB (1,536 bytes)");
        assert_eq!(size_text(12), "12 bytes");
    }
}

/// `YYYY-MM-DD HH:MM:SS` for Unix seconds (UTC).
pub(crate) fn utc_text(t: i64) -> String {
    let (days, sec) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", sec / 3600, sec % 3600 / 60, sec % 60)
}
