//! Data for the Timeline: every timestamped thing in the case in one list (file times, change-journal records,
//! Windows artifacts and event-log events), grouped into a few categories, plus the counts per time bucket that the
//! graph draws. All times are Unix seconds (UTC); the view shows them in each evidence item's zone.

use std::path::Path;

use hfs_case::SqlValue;

use crate::data::{int, run, text, Result};

/// The categories a timeline row can have (the index is stored in the rows and picks the colour).
pub const GROUPS: [&str; NG] = [
    "File system",
    "Program execution",
    "File/folder opening",
    "Deleted file",
    "Device",
    "Network",
    "Account",
    "System",
    "Event log",
    "Web activity",
    "Email",
    "Carved file",
    "Keyword hit",
    "Imported (tool CSV)",
];

/// How many categories there are (the length of `GROUPS`).
pub const NG: usize = 14;

/// The groups an artifact row can fall in (web history is an artifact category too).
const ARTIFACT_GROUPS: [usize; 8] = [1, 2, 3, 4, 5, 6, 7, 9];

/// SQL: which group an artifact category belongs to.
const ARTIFACT_GROUP: &str = "CASE WHEN category LIKE 'Web %' THEN 9 ELSE CASE category \
    WHEN 'Program execution' THEN 1 WHEN 'ShimCache' THEN 1 WHEN 'Autorun' THEN 1 \
    WHEN 'Jump List' THEN 2 WHEN 'LNK file' THEN 2 WHEN 'MRU list' THEN 2 WHEN 'Shellbag' THEN 2 WHEN 'Windows Timeline' THEN 2 \
    WHEN 'Recycle Bin' THEN 3 \
    WHEN 'USB device' THEN 4 WHEN 'Mounted device' THEN 4 \
    WHEN 'Network' THEN 5 WHEN 'Network interface' THEN 5 \
    WHEN 'Local account' THEN 6 \
    ELSE 7 END END";

#[derive(Debug, Clone)]
pub struct Filter {
    pub volume: Option<i64>,
    /// Inclusive bounds, Unix seconds.
    pub from: Option<i64>,
    pub to: Option<i64>,
    /// Name or path contains this text (empty = everything).
    pub text: String,
    pub groups: [bool; NG],
    /// Which file times make timeline rows: created, modified, accessed, MFT changed.
    pub file_times: [bool; 4],
    /// Change-journal records make rows.
    pub journal: bool,
    /// Artifact categories left out (everything else is in).
    pub artifacts_off: Vec<String>,
    /// Event-log events make rows.
    pub events: bool,
    /// Email messages (their Date header, or the mbox From-line date) make rows.
    pub email: bool,
    /// Keyword search hits make rows, placed at the hit file's modified time (off by default: there can be very many).
    pub keywords: bool,
    /// Carved files make rows, placed at the moment HFS carved them (off by default: that is analysis time, not evidence time).
    pub carved: bool,
    /// Imported tool CSVs (by import id) left out; the others are in.
    pub imports_off: Vec<i64>,
}

impl Default for Filter {
    /// Created and modified times, the journal, the artifacts, the events and email. Accessed and MFT-changed times are off:
    /// there are very many of them and they say little on their own (Windows may not update access times at all).
    fn default() -> Self {
        Self {
            volume: None,
            from: None,
            to: None,
            text: String::new(),
            groups: [true; NG],
            file_times: [true, true, false, false],
            journal: true,
            artifacts_off: Vec::new(),
            events: true,
            email: true,
            keywords: false,
            carved: false,
            imports_off: Vec::new(),
        }
    }
}

/// How many rows each source would add, for the "Build the timeline from" choices.
#[derive(Debug, Clone, Default)]
pub struct Sources {
    pub files: [i64; 4],
    pub journal: i64,
    pub artifacts: Vec<(String, i64)>,
    pub events: i64,
    pub email: i64,
    pub keywords: i64,
    pub carved: i64,
    /// Imported tool CSVs: (import id, name, rows). They belong to no volume, so a volume choice does not count them.
    pub imports: Vec<(i64, String, i64)>,
}

pub fn sources(case: &Path, volume: Option<i64>) -> Result<Sources> {
    let (vf, p) = match volume {
        Some(v) => (" AND volume_id=?1", vec![SqlValue::Integer(v)]),
        None => ("", Vec::new()),
    };
    let one = |sql: &str| -> Result<Vec<Vec<SqlValue>>> { run(case, sql, &p) };
    let f = one(&format!("SELECT COUNT(created),COUNT(modified),COUNT(accessed),COUNT(mft_modified) FROM files WHERE {}{vf}", crate::data::active("volume_id")))?;
    let mut s = Sources::default();
    if let Some(r) = f.first() {
        s.files = [int(&r[0]), int(&r[1]), int(&r[2]), int(&r[3])];
    }
    s.journal = one(&format!("SELECT COUNT(*) FROM usn WHERE time IS NOT NULL{vf} AND {}", crate::data::active("volume_id")))?.first().map_or(0, |r| int(&r[0]));
    s.artifacts = one(&format!("SELECT category,COUNT(*) FROM artifacts WHERE time IS NOT NULL{vf} AND {} GROUP BY category ORDER BY category", crate::data::active("volume_id")))?.iter().map(|r| (text(&r[0]), int(&r[1]))).collect();
    let ev = if volume.is_some() { " AND l.volume_id=?1" } else { "" };
    s.events = one(&format!("SELECT COUNT(*) FROM events e JOIN event_logs l ON l.id=e.log_id WHERE e.time IS NOT NULL{ev} AND {}", crate::data::active("l.volume_id")))?.first().map_or(0, |r| int(&r[0]));
    let on = |col: &str| if volume.is_some() { format!(" AND {col}=?1") } else { String::new() };
    s.email = one(&format!("SELECT COUNT(*) FROM messages m JOIN mail_sources s ON s.id=m.source_id WHERE COALESCE(m.date,m.envelope_date) IS NOT NULL{} AND {}", on("s.volume_id"), crate::data::active("s.volume_id")))?.first().map_or(0, |r| int(&r[0]));
    s.keywords = one(&format!("SELECT COUNT(*) FROM keyword_hits k JOIN files f ON f.id=k.file_id WHERE f.modified IS NOT NULL{} AND {}", on("f.volume_id"), crate::data::active("f.volume_id")))?.first().map_or(0, |r| int(&r[0]));
    s.carved = one(&format!("SELECT COUNT(*) FROM carved WHERE carved_at IS NOT NULL{} AND {}", on("volume_id"), crate::data::active("volume_id")))?.first().map_or(0, |r| int(&r[0]));
    // Imported CSVs belong to no volume: with a volume chosen they are not part of the timeline.
    if volume.is_none() {
        s.imports = run(case, "SELECT id,name,rows FROM timeline_imports ORDER BY id", &[])?.iter().map(|r| (int(&r[0]), text(&r[1]), int(&r[2]))).collect();
    }
    Ok(s)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bucket {
    Year,
    Month,
    Week,
    Day,
    Hour,
    Minute,
}

impl Bucket {
    pub const ALL: [Bucket; 6] = [Bucket::Year, Bucket::Month, Bucket::Week, Bucket::Day, Bucket::Hour, Bucket::Minute];

    pub fn label(self) -> &'static str {
        match self {
            Bucket::Year => "YEARS",
            Bucket::Month => "MONTHS",
            Bucket::Week => "WEEKS",
            Bucket::Day => "DAYS",
            Bucket::Hour => "HOURS",
            Bucket::Minute => "MINUTES",
        }
    }

    /// A typical length in seconds (axis spacing, page size).
    pub fn seconds(self) -> i64 {
        match self {
            Bucket::Year => 365 * 86_400,
            Bucket::Month => 30 * 86_400,
            Bucket::Week => 7 * 86_400,
            Bucket::Day => 86_400,
            Bucket::Hour => 3_600,
            Bucket::Minute => 60,
        }
    }

    /// SQL for the start (Unix seconds, UTC) of the bucket that time column `t` falls in.
    fn sql(self, t: &str) -> String {
        match self {
            Bucket::Year => format!("CAST(strftime('%s', strftime('%Y-01-01', {t}, 'unixepoch')) AS INTEGER)"),
            Bucket::Month => format!("CAST(strftime('%s', strftime('%Y-%m-01', {t}, 'unixepoch')) AS INTEGER)"),
            // Weeks start on Monday (the epoch was a Thursday, so shift by three days).
            Bucket::Week => format!("(({t} + 259200) / 604800) * 604800 - 259200"),
            Bucket::Day => format!("({t} / 86400) * 86400"),
            Bucket::Hour => format!("({t} / 3600) * 3600"),
            Bucket::Minute => format!("({t} / 60) * 60"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Row {
    pub time: i64,
    pub group: usize,
    /// Where it comes from: Created / Modified / Accessed / MFT changed / Journal, an artifact category, or the event's provider and id.
    pub source: String,
    pub name: String,
    pub detail: String,
    pub volume_id: i64,
    pub deleted: bool,
    pub is_dir: bool,
    /// `f` file time, `j` change journal, `a` artifact, `e` event, `m` email, `c` carved file, `k` keyword hit, `i` imported CSV row.
    pub origin: char,
    pub ref_id: i64,
}

/// The sources' SELECTs joined by UNION ALL. `full` selects every column of a `Row`; otherwise only `(t, grp)`.
/// `ranged` applies the from/to bounds (the graph and the span ignore them).
fn union(f: &Filter, full: bool, ranged: bool, params: &mut Vec<SqlValue>) -> Option<String> {
    let mut arg = |v: SqlValue| {
        params.push(v);
        format!("?{}", params.len())
    };
    let like = (!f.text.is_empty()).then(|| arg(SqlValue::Text(format!("%{}%", f.text.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")))));
    let volume = f.volume.map(|v| arg(SqlValue::Integer(v)));
    let from = f.from.filter(|_| ranged).map(|v| arg(SqlValue::Integer(v)));
    let to = f.to.filter(|_| ranged).map(|v| arg(SqlValue::Integer(v)));
    let wher = |t: &str, name: &str, vol: &str| {
        let mut w = format!("{t} IS NOT NULL AND {}", crate::data::active(vol));
        if let Some(p) = &volume {
            w.push_str(&format!(" AND {vol}={p}"));
        }
        if let Some(p) = &from {
            w.push_str(&format!(" AND {t}>={p}"));
        }
        if let Some(p) = &to {
            w.push_str(&format!(" AND {t}<={p}"));
        }
        if let Some(p) = &like {
            w.push_str(&format!(" AND ({name}) LIKE {p} ESCAPE '\\'"));
        }
        w
    };
    let select = |t: &str, grp: &str, src: &str, name: &str, detail: &str, vol: &str, del: &str, dir: &str, origin: &str, rid: &str, table: &str, w: String| {
        if full {
            format!("SELECT {t} AS t,{grp} AS g,{src} AS s,{name} AS n,{detail} AS d,{vol} AS v,{del} AS del,{dir} AS dir,'{origin}' AS o,{rid} AS r FROM {table} WHERE {w}")
        } else {
            format!("SELECT {t} AS t,{grp} AS g FROM {table} WHERE {w}")
        }
    };
    let mut parts = Vec::new();
    if f.groups[0] {
        for (i, (col, label)) in [("created", "Created"), ("modified", "Modified"), ("accessed", "Accessed"), ("mft_modified", "MFT changed")].into_iter().enumerate() {
            if !f.file_times[i] {
                continue;
            }
            parts.push(select(col, "0", &format!("'{label}'"), "path", "''", "volume_id", "deleted", "is_dir", "f", "id", "files", wher(col, "path", "volume_id")));
        }
        if f.journal {
            let name = "CASE WHEN parent_path='' THEN name ELSE parent_path||'/'||name END";
            parts.push(select("time", "0", "'Journal'", name, "reasons", "volume_id", "0", "0", "j", "rowid", "usn", wher("time", name, "volume_id")));
        }
    }
    let wanted: Vec<String> = ARTIFACT_GROUPS.iter().filter(|&&g| f.groups[g]).map(|g| g.to_string()).collect();
    if !wanted.is_empty() {
        let mut w = format!("{} AND ({ARTIFACT_GROUP}) IN ({})", wher("time", "name", "volume_id"), wanted.join(","));
        if !f.artifacts_off.is_empty() {
            let marks: Vec<String> = f.artifacts_off.iter().map(|c| arg(SqlValue::Text(c.clone()))).collect();
            w.push_str(&format!(" AND category NOT IN ({})", marks.join(",")));
        }
        parts.push(select("time", ARTIFACT_GROUP, "category", "name", "detail", "volume_id", "0", "0", "a", "id", "artifacts", w));
    }
    if f.groups[8] && f.events {
        let w = wher("e.time", "COALESCE(e.summary,'')", "l.volume_id");
        let (src, name, detail) = ("e.provider||' '||e.event_id", "COALESCE(e.summary,'')", "COALESCE(e.data,'')");
        parts.push(if full {
            format!("SELECT e.time AS t,8 AS g,{src} AS s,{name} AS n,{detail} AS d,l.volume_id AS v,0 AS del,0 AS dir,'e' AS o,e.id AS r FROM events e JOIN event_logs l ON l.id=e.log_id WHERE {w}")
        } else {
            format!("SELECT e.time AS t,8 AS g FROM events e JOIN event_logs l ON l.id=e.log_id WHERE {w}")
        });
    }
    if f.groups[10] && f.email {
        let t = "COALESCE(m.date,m.envelope_date)";
        let w = wher(t, "COALESCE(m.subject,'')||' '||COALESCE(m.sender,'')", "ms.volume_id");
        parts.push(if full {
            format!("SELECT {t} AS t,10 AS g,'Email' AS s,COALESCE(NULLIF(m.subject,''),'(no subject)') AS n,'From: '||COALESCE(m.sender,'')||'; To: '||COALESCE(m.recipients,'') AS d,ms.volume_id AS v,ms.deleted AS del,0 AS dir,'m' AS o,m.id AS r FROM messages m JOIN mail_sources ms ON ms.id=m.source_id WHERE {w}")
        } else {
            format!("SELECT {t} AS t,10 AS g FROM messages m JOIN mail_sources ms ON ms.id=m.source_id WHERE {w}")
        });
    }
    if f.groups[11] && f.carved {
        let t = "CAST(strftime('%s', c.carved_at) AS INTEGER)";
        let w = wher(t, "c.kind||' '||c.ext", "c.volume_id");
        parts.push(if full {
            format!("SELECT {t} AS t,11 AS g,'Carved by HFS' AS s,c.kind||' (.'||c.ext||') at offset '||c.offset AS n,'length '||c.length||'; sha256 '||c.sha256 AS d,c.volume_id AS v,0 AS del,0 AS dir,'c' AS o,c.id AS r FROM carved c WHERE {w}")
        } else {
            format!("SELECT {t} AS t,11 AS g FROM carved c WHERE {w}")
        });
    }
    if f.groups[12] && f.keywords {
        let w = wher("f.modified", "f.path", "f.volume_id");
        parts.push(if full {
            format!("SELECT f.modified AS t,12 AS g,'Keyword: '||ks.name AS s,f.path AS n,k.term||': '||COALESCE(k.before,'')||k.matched||COALESCE(k.after,'') AS d,f.volume_id AS v,f.deleted AS del,0 AS dir,'k' AS o,k.id AS r FROM keyword_hits k JOIN keyword_searches ks ON ks.id=k.search_id JOIN files f ON f.id=k.file_id WHERE {w}")
        } else {
            format!("SELECT f.modified AS t,12 AS g FROM keyword_hits k JOIN files f ON f.id=k.file_id WHERE {w}")
        });
    }
    // Imported tool CSVs belong to no volume, so choosing a volume leaves them out.
    if f.groups[13] && f.volume.is_none() {
        let mut w = String::from("i.time IS NOT NULL");
        if let Some(p) = &from {
            w.push_str(&format!(" AND i.time>={p}"));
        }
        if let Some(p) = &to {
            w.push_str(&format!(" AND i.time<={p}"));
        }
        if let Some(p) = &like {
            w.push_str(&format!(" AND (i.name||' '||i.source) LIKE {p} ESCAPE '\\'"));
        }
        if !f.imports_off.is_empty() {
            let ids: Vec<String> = f.imports_off.iter().map(|i| i.to_string()).collect();
            w.push_str(&format!(" AND i.import_id NOT IN ({})", ids.join(",")));
        }
        parts.push(if full {
            format!("SELECT i.time AS t,13 AS g,i.source AS s,i.name AS n,COALESCE(i.detail,'') AS d,0 AS v,0 AS del,0 AS dir,'i' AS o,i.id AS r FROM timeline_import_rows i WHERE {w}")
        } else {
            format!("SELECT i.time AS t,13 AS g FROM timeline_import_rows i WHERE {w}")
        });
    }
    (!parts.is_empty()).then(|| parts.join(" UNION ALL "))
}

/// The earliest `limit` rows of the filtered timeline.
pub fn rows(case: &Path, f: &Filter, limit: usize) -> Result<Vec<Row>> {
    let mut params = Vec::new();
    let Some(u) = union(f, true, true, &mut params) else { return Ok(Vec::new()) };
    let sql = format!("SELECT t,g,s,n,d,v,del,dir,o,r FROM ({u}) ORDER BY t,g,n LIMIT {limit}");
    Ok(run(case, &sql, &params)?
        .iter()
        .map(|r| Row {
            time: int(&r[0]),
            group: (int(&r[1]).max(0) as usize).min(GROUPS.len() - 1),
            source: text(&r[2]),
            name: text(&r[3]),
            detail: text(&r[4]),
            volume_id: int(&r[5]),
            deleted: int(&r[6]) != 0,
            is_dir: int(&r[7]) != 0,
            origin: text(&r[8]).chars().next().unwrap_or('f'),
            ref_id: int(&r[9]),
        })
        .collect())
}

/// Counts per bucket and group of the filtered timeline between the filter's from and to bounds.
pub fn histogram(case: &Path, f: &Filter, bucket: Bucket) -> Result<Vec<(i64, [i64; NG])>> {
    let mut params = Vec::new();
    let Some(u) = union(f, false, true, &mut params) else { return Ok(Vec::new()) };
    let sql = format!("SELECT {} AS b,g,COUNT(*) FROM ({u}) GROUP BY b,g ORDER BY b", bucket.sql("t"));
    let mut out: Vec<(i64, [i64; NG])> = Vec::new();
    for r in run(case, &sql, &params)? {
        let (b, g, n) = (int(&r[0]), (int(&r[1]).max(0) as usize).min(NG - 1), int(&r[2]));
        match out.last_mut() {
            Some((lb, c)) if *lb == b => c[g] += n,
            _ => {
                let mut c = [0; NG];
                c[g] = n;
                out.push((b, c));
            }
        }
    }
    Ok(out)
}

/// Earliest time, latest time and number of rows of the filtered timeline, ignoring the from/to bounds.
pub fn span(case: &Path, f: &Filter) -> Result<Option<(i64, i64, i64)>> {
    let mut params = Vec::new();
    let Some(u) = union(f, false, false, &mut params) else { return Ok(None) };
    let r = run(case, &format!("SELECT MIN(t),MAX(t),COUNT(*) FROM ({u})"), &params)?;
    Ok(r.first().filter(|r| int(&r[2]) > 0).map(|r| (int(&r[0]), int(&r[1]), int(&r[2]))))
}

impl Row {
    /// `file`, `journal`, `artifact`, `event`, `email`, `carved`, `keyword` or `import`.
    pub fn kind(&self) -> &'static str {
        match self.origin {
            'f' => "file",
            'j' => "journal",
            'a' => "artifact",
            'm' => "email",
            'c' => "carved",
            'k' => "keyword",
            'i' => "import",
            _ => "event",
        }
    }

    /// The key that says "this is the same row" for bookmarks: what it is, not where it sits in a list.
    pub fn key(&self) -> String {
        mark_key(self.kind(), self.volume_id, self.time, &self.source, &self.name)
    }

    /// The row as a bookmark of it is stored.
    pub fn mark(&self) -> hfs_case::timemarks::TimelineMark {
        hfs_case::timemarks::TimelineMark { kind: self.kind().to_string(), volume_id: Some(self.volume_id).filter(|v| *v != 0), ref_id: self.ref_id, time: Some(self.time), category: GROUPS[self.group].to_string(), source: self.source.clone(), name: self.name.clone(), detail: self.detail.clone() }
    }
}

pub fn mark_key(kind: &str, volume: i64, time: i64, source: &str, name: &str) -> String {
    format!("{kind}|{volume}|{time}|{source}|{name}")
}

/// What is bookmarked, for the stars in the list and the markers on the graph.
#[derive(Debug, Clone, Default)]
pub struct Marks {
    /// Keys (`Row::key`) of bookmarked timeline rows.
    pub items: std::collections::HashSet<String>,
    /// `volume|path` of files bookmarked as files (from the file system views): every time row of such a file is starred.
    pub files: std::collections::HashSet<String>,
    /// (time, name) of every bookmarked timeline row, for the graph.
    pub points: Vec<(i64, String)>,
    /// Bookmark folders that exist.
    pub folders: Vec<String>,
}

pub fn marks(case: &Path) -> Result<Marks> {
    let mut m = Marks::default();
    for r in run(case, "SELECT i.kind,COALESCE(i.volume_id,0),i.time,i.source,i.name FROM bookmark_items i", &[])? {
        let (time, name) = (int(&r[2]), text(&r[4]));
        m.items.insert(mark_key(&text(&r[0]), int(&r[1]), time, &text(&r[3]), &name));
        // A row with no time has no place on the graph.
        if !matches!(r[2], SqlValue::Null) {
            m.points.push((time, name));
        }
    }
    for r in run(case, "SELECT f.volume_id,f.path FROM bookmarks b JOIN files f ON f.id=b.file_id LEFT JOIN bookmark_items i ON i.bookmark_id=b.id WHERE i.bookmark_id IS NULL", &[])? {
        m.files.insert(format!("{}|{}", int(&r[0]), text(&r[1])));
    }
    m.folders = run(case, "SELECT DISTINCT folder FROM bookmarks ORDER BY folder", &[])?.iter().map(|r| text(&r[0])).collect();
    m.points.sort();
    Ok(m)
}

/// What the details pane shows for a row: titled sections of label / value pairs.
#[derive(Debug, Clone, Default)]
pub struct Detail {
    pub title: String,
    pub sections: Vec<(String, Vec<(String, String)>)>,
}

fn pairs(sql: &str, labels: &[&str], case: &Path, params: &[SqlValue]) -> Result<Vec<(String, String)>> {
    let r = run(case, sql, params)?;
    let Some(row) = r.first() else { return Ok(Vec::new()) };
    Ok(labels.iter().zip(row).map(|(l, v)| (l.to_string(), text(v))).filter(|(_, v)| !v.is_empty()).collect())
}

/// Details of one row, read from the table it came from.
pub fn detail(case: &Path, row: &Row) -> Result<Detail> {
    let id = [SqlValue::Integer(row.ref_id)];
    let mut d = Detail { title: row.name.rsplit('/').next().unwrap_or(&row.name).to_string(), ..Default::default() };
    match row.origin {
        'a' => {
            let r = run(case, "SELECT evidence,partition,category,name,detail,time,time_note,user,source FROM artifact_rows WHERE artifact_pk=?1", &id)?;
            if let Some(x) = r.first() {
                d.title = text(&x[3]);
                // The artifact's own fields were joined with "; " as `Label: value`.
                let mut art = vec![("Name".to_string(), text(&x[3])), ("Category".to_string(), text(&x[2])), ("Date/time".to_string(), text(&x[5])), ("Time is".to_string(), text(&x[6])), ("User".to_string(), text(&x[7]))];
                for part in text(&x[4]).split("; ") {
                    match part.split_once(": ") {
                        Some((k, v)) => art.push((k.to_string(), v.to_string())),
                        None => art.push(("Note".to_string(), part.to_string())),
                    }
                }
                art.retain(|(_, v)| !v.is_empty());
                d.sections.push(("ARTIFACT INFORMATION".into(), art));
                d.sections.push(("EVIDENCE INFORMATION".into(), vec![("Evidence".into(), format!("{} - partition {}", text(&x[0]), text(&x[1]))), ("Source".into(), text(&x[8]))]));
            }
        }
        'f' => {
            let info = pairs(
                "SELECT f.path,f.size,f.record,f.seq,datetime(f.created,'unixepoch'),datetime(f.modified,'unixepoch'),datetime(f.accessed,'unixepoch'),datetime(f.mft_modified,'unixepoch'),CASE f.deleted WHEN 1 THEN 'yes' ELSE '' END FROM files f WHERE f.id=?1",
                &["Full path", "Size", "MFT record", "Sequence", "Created (UTC)", "Modified (UTC)", "Accessed (UTC)", "MFT changed (UTC)", "Deleted"],
                case,
                &id,
            )?;
            d.sections.push(("FILE INFORMATION".into(), info));
            d.sections.push(("EVIDENCE INFORMATION".into(), pairs("SELECT e.label||' - partition '||v.idx,v.fs FROM files f JOIN volumes v ON v.id=f.volume_id JOIN evidence e ON e.id=v.evidence_id WHERE f.id=?1", &["Evidence", "File system"], case, &id)?));
        }
        'j' => {
            d.sections.push((
                "CHANGE JOURNAL RECORD".into(),
                pairs("SELECT name,usn,datetime(time,'unixepoch'),reasons,file_record,file_seq,parent_record,parent_seq FROM usn WHERE rowid=?1", &["Name", "USN", "Time (UTC)", "Reasons", "File record", "File sequence", "Parent record", "Parent sequence"], case, &id)?,
            ));
            d.sections.push(("EVIDENCE INFORMATION".into(), pairs("SELECT e.label||' - partition '||v.idx,v.fs FROM usn u JOIN volumes v ON v.id=u.volume_id JOIN evidence e ON e.id=v.evidence_id WHERE u.rowid=?1", &["Evidence", "File system"], case, &id)?));
        }
        'm' => {
            d.title = row.name.clone();
            d.sections.push((
                "EMAIL".into(),
                pairs(
                    "SELECT m.subject,m.sender,m.recipients,m.cc,datetime(m.date,'unixepoch'),datetime(m.envelope_date,'unixepoch'),m.message_id,m.in_reply_to,m.labels,m.size,m.attachments,ms.kind FROM messages m JOIN mail_sources ms ON ms.id=m.source_id WHERE m.id=?1",
                    &["Subject", "From", "To", "Cc", "Date header (UTC)", "Mbox From-line date (UTC)", "Message-ID", "In reply to", "Labels", "Size (bytes)", "Attachments", "Kind of mail file"],
                    case,
                    &id,
                )?,
            ));
            d.sections.push((
                "EVIDENCE INFORMATION".into(),
                pairs("SELECT e.label||' - partition '||v.idx,ms.path,CASE ms.deleted WHEN 1 THEN 'yes' ELSE '' END FROM messages m JOIN mail_sources ms ON ms.id=m.source_id JOIN volumes v ON v.id=ms.volume_id JOIN evidence e ON e.id=v.evidence_id WHERE m.id=?1", &["Evidence", "Mail file", "Mail file deleted"], case, &id)?,
            ));
        }
        'k' => {
            d.sections.push((
                "KEYWORD HIT".into(),
                pairs("SELECT ks.name,k.term,k.encoding,k.offset,k.part,k.before||k.matched||k.after FROM keyword_hits k JOIN keyword_searches ks ON ks.id=k.search_id WHERE k.id=?1", &["Search", "Keyword", "Encoding", "Offset in file", "Part", "Context"], case, &id)?,
            ));
            d.sections.push((
                "FILE INFORMATION".into(),
                pairs("SELECT f.path,f.size,datetime(f.created,'unixepoch'),datetime(f.modified,'unixepoch'),datetime(f.accessed,'unixepoch'),CASE f.deleted WHEN 1 THEN 'yes' ELSE '' END,e.label||' - partition '||v.idx FROM keyword_hits k JOIN files f ON f.id=k.file_id JOIN volumes v ON v.id=f.volume_id JOIN evidence e ON e.id=v.evidence_id WHERE k.id=?1", &["Full path", "Size", "Created (UTC)", "Modified (UTC)", "Accessed (UTC)", "Deleted", "Evidence"], case, &id)?,
            ));
        }
        'c' => {
            d.sections.push((
                "CARVED FILE".into(),
                pairs("SELECT c.kind,c.ext,c.offset,c.length,c.md5,c.sha1,c.sha256,c.entropy,c.carved_at,e.label||' - partition '||v.idx FROM carved c JOIN volumes v ON v.id=c.volume_id JOIN evidence e ON e.id=v.evidence_id WHERE c.id=?1", &["Format", "Extension", "Offset in volume", "Length", "MD5", "SHA-1", "SHA-256", "Entropy", "Carved at (UTC; HFS analysis time, not when the file was made)", "Evidence"], case, &id)?,
            ));
        }
        'i' => {
            let r = run(case, "SELECT i.name,i.source,i.detail,datetime(i.time,'unixepoch'),t.source_path,t.tool,t.time_column,t.zone,t.imported_at FROM timeline_import_rows i JOIN timeline_imports t ON t.id=i.import_id WHERE i.id=?1", &id)?;
            if let Some(x) = r.first() {
                d.title = text(&x[0]);
                // The CSV columns were joined with "; " as `Column: value`.
                let mut cols = vec![("Name".to_string(), text(&x[0])), ("Date/time (UTC)".to_string(), text(&x[3]))];
                for part in text(&x[2]).split("; ") {
                    match part.split_once(": ") {
                        Some((k, v)) => cols.push((k.to_string(), v.to_string())),
                        None if !part.is_empty() => cols.push(("Note".to_string(), part.to_string())),
                        None => {}
                    }
                }
                cols.retain(|(_, v)| !v.is_empty());
                d.sections.push(("IMPORTED TOOL ROW".into(), cols));
                let src = vec![("Import".to_string(), text(&x[1])), ("CSV file".to_string(), text(&x[4])), ("Tool".to_string(), text(&x[5])), ("Time column".to_string(), text(&x[6])), ("Zone-less times read as".to_string(), text(&x[7])), ("Imported at".to_string(), text(&x[8]))];
                d.sections.push(("SOURCE INFORMATION".into(), src.into_iter().filter(|(_, v)| !v.is_empty()).collect()));
            }
        }
        _ => {
            d.sections.push((
                "EVENT INFORMATION".into(),
                pairs("SELECT summary,event_id,provider,channel,computer,user_sid,time,log,record_id,data FROM event_rows WHERE event_pk=?1", &["Summary", "Event id", "Provider", "Channel", "Computer", "User SID", "Time", "Log file", "Record", "Data"], case, &id)?,
            ));
            d.sections.push(("EVIDENCE INFORMATION".into(), pairs("SELECT evidence||' - partition '||partition FROM event_rows WHERE event_pk=?1", &["Evidence"], case, &id)?));
        }
    }
    Ok(d)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::calendar::days_from_civil;
    use std::path::PathBuf;

    /// A case with one volume and one row of every kind of source, at known times.
    pub(crate) fn case_for_sources() -> (PathBuf, i64, i64) {
        case()
    }

    fn case() -> (PathBuf, i64, i64) {
        let dir = std::env::temp_dir().join(format!("hfs_tl_test_{}_{:?}", std::process::id(), std::thread::current().id()).replace(['(', ')', ' '], "_"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.hfscase");
        let _ = std::fs::remove_file(&path);
        drop(hfs_case::Case::create(&path, "t", "e").unwrap());
        let c = rusqlite::Connection::open(&path).unwrap();
        let day = |y, m, d| days_from_civil(y, m, d) * 86_400;
        let (t1, t2, t3) = (day(2019, 11, 5) + 22 * 3600 + 35 * 60 + 25, day(2019, 11, 6) + 3600, day(2020, 1, 15));
        c.execute_batch(&format!(
            "INSERT INTO evidence(id,label,path,format,size_bytes,added_at) VALUES (1,'Laptop','x','E01',1,'t');
             INSERT INTO volumes(id,evidence_id,idx,scheme,start_lba,sectors,fs) VALUES (1,1,3,'GPT',0,0,'NTFS');
             INSERT INTO files(volume_id,record,seq,parent,name,path,is_dir,deleted,size,created,modified,accessed,mft_modified) VALUES
               (1,10,1,5,'a.txt','Users/a.txt',0,0,5,{t1},{t2},NULL,NULL),
               (1,11,1,5,'gone.txt','Users/gone.txt',0,1,5,NULL,{t3},NULL,NULL);
             INSERT INTO usn(volume_id,usn,offset,filetime,time,reason,reasons,source_info,attributes,file_record,file_seq,parent_record,parent_seq,name,parent_path,path_complete)
               VALUES (1,1,0,0,{t2},0,'DATA_EXTEND',0,0,10,1,5,5,'a.txt','Users',1);
             INSERT INTO artifacts(volume_id,category,name,detail,time,floating,time_note,user,source) VALUES
               (1,'Program execution','notepad.exe','Source: BAM; Run count: 3',{t1},0,'last execution','alice','SYSTEM bam'),
               (1,'Jump List','C:\\x.txt','Application: Notepad',{t2},0,'last used','alice','Recent x'),
               (1,'Recycle Bin','C:\\gone.txt','State: In the Recycle Bin',{t3},0,'deleted','alice','$I1'),
               (1,'USB device','Kingston','Serial: 1',{t3},0,'last connected','','SYSTEM USBSTOR'),
               (1,'Network','Home wifi','',{t3},0,'','','SOFTWARE'),
               (1,'Local account','alice','RID: 1001',{t3},0,'','','SAM'),
               (1,'System','Operating system','Build: 1',{t3},0,'','','SOFTWARE'),
               (1,'Thumbnail cache','abcdef',NULL,NULL,0,'','alice','x');
             INSERT INTO event_logs(id,volume_id,path,name,size,events,problems,read_at) VALUES (1,1,'Windows/System32/winevt/Logs/Security.evtx','Security.evtx',1,1,0,'t');
             INSERT INTO events(log_id,record_id,filetime,time,event_id,provider,summary,data) VALUES (1,1,0,{t1},4624,'Microsoft-Windows-Security-Auditing','alice logged on','LogonType=2');"
        ))
        .unwrap();
        (path, t1, t3)
    }

    #[test]
    fn sources_merge_into_categories_and_filters() {
        let (path, t1, _) = case();
        let f = Filter::default();
        let all = rows(&path, &f, 100).unwrap();
        // 3 file times (created and modified of a.txt, modified of gone.txt), 1 journal row, 7 timed artifacts, 1 event.
        assert_eq!(all.len(), 3 + 1 + 7 + 1, "{all:#?}");
        assert!(all.windows(2).all(|w| w[0].time <= w[1].time), "in time order");
        let find = |name: &str| all.iter().find(|r| r.name == name).unwrap_or_else(|| panic!("no row {name}"));
        assert_eq!((find("notepad.exe").group, find("C:\\x.txt").group, find("C:\\gone.txt").group, find("Kingston").group), (1, 2, 3, 4));
        assert_eq!((find("Home wifi").group, find("alice").group, find("Operating system").group, find("alice logged on").group), (5, 6, 7, 8));
        assert!(find("Users/gone.txt").deleted);
        assert_eq!(find("alice logged on").source, "Microsoft-Windows-Security-Auditing 4624");
        assert_eq!(all.iter().filter(|r| r.group == 0).count(), 4, "the journal row is a file-system row too");
        assert_eq!(all.iter().find(|r| r.source == "Journal").unwrap().name, "Users/a.txt");
        // The untimed thumbnail row has no place on a timeline.
        assert!(all.iter().all(|r| r.name != "abcdef"));

        // Categories, text, volume and time bounds each narrow the list.
        let only = |g: usize| Filter { groups: std::array::from_fn(|i| i == g), ..Default::default() };
        assert_eq!(rows(&path, &only(1), 100).unwrap().len(), 1);
        assert_eq!(rows(&path, &only(0), 100).unwrap().len(), 4);
        assert_eq!(rows(&path, &Filter { groups: [false; NG], ..Default::default() }, 100).unwrap().len(), 0);
        assert_eq!(rows(&path, &Filter { text: "gone".into(), ..Default::default() }, 100).unwrap().len(), 2, "gone.txt file time and its Recycle Bin row");
        assert_eq!(rows(&path, &Filter { text: "50%".into(), ..Default::default() }, 100).unwrap().len(), 0, "% is not a wildcard");
        assert_eq!(rows(&path, &Filter { volume: Some(99), ..Default::default() }, 100).unwrap().len(), 0);
        let at_t1 = Filter { from: Some(t1), to: Some(t1), ..Default::default() };
        assert_eq!(rows(&path, &at_t1, 100).unwrap().len(), 3, "created a.txt, notepad.exe, the event");
        assert_eq!(rows(&path, &f, 5).unwrap().len(), 5, "the limit keeps the earliest rows");
    }

    #[test]
    fn counts_per_bucket_and_the_span() {
        let (path, t1, t3) = case();
        let f = Filter::default();
        assert_eq!(span(&path, &f).unwrap().unwrap(), (t1, t3, 12));
        let day = |y, m, d| days_from_civil(y, m, d) * 86_400;
        // 2019-11-05 holds created a.txt, notepad.exe and the event (groups 0, 1, 8).
        let h = histogram(&path, &f, Bucket::Day).unwrap();
        let d5 = h.iter().find(|(t, _)| *t == day(2019, 11, 5)).unwrap();
        assert_eq!((d5.1[0], d5.1[1], d5.1[8]), (1, 1, 1));
        // Months are calendar months and years are calendar years.
        let m = histogram(&path, &f, Bucket::Month).unwrap();
        assert_eq!(m.iter().map(|x| x.0).collect::<Vec<_>>(), vec![day(2019, 11, 1), day(2020, 1, 1)]);
        assert_eq!(m.iter().map(|x| x.1.iter().sum::<i64>()).sum::<i64>(), 12);
        let y = histogram(&path, &f, Bucket::Year).unwrap();
        assert_eq!(y.iter().map(|x| x.0).collect::<Vec<_>>(), vec![day(2019, 1, 1), day(2020, 1, 1)]);
        // Weeks start on Monday: 2019-11-05 was a Tuesday, so its week begins 2019-11-04.
        let w = histogram(&path, &f, Bucket::Week).unwrap();
        assert!(w.iter().any(|x| x.0 == day(2019, 11, 4)), "{:?}", w.iter().map(|x| x.0).collect::<Vec<_>>());
        let hr = histogram(&path, &f, Bucket::Hour).unwrap();
        assert!(hr.iter().any(|x| x.0 == day(2019, 11, 5) + 22 * 3600));
        let mi = histogram(&path, &f, Bucket::Minute).unwrap();
        assert!(mi.iter().any(|x| x.0 == day(2019, 11, 5) + 22 * 3600 + 35 * 60));
        // The bounds apply to the counts, and an empty selection gives nothing.
        let one_day = Filter { from: Some(day(2019, 11, 5)), to: Some(day(2019, 11, 5) + 86_399), ..Default::default() };
        assert_eq!(histogram(&path, &one_day, Bucket::Day).unwrap().len(), 1);
        assert!(histogram(&path, &Filter { groups: [false; NG], ..Default::default() }, Bucket::Day).unwrap().is_empty());
        assert_eq!(span(&path, &Filter { text: "nothing like this".into(), ..Default::default() }).unwrap(), None);
    }

    #[test]
    fn details_come_from_the_table_each_row_belongs_to() {
        let (path, _, _) = case();
        let all = rows(&path, &Filter::default(), 100).unwrap();
        let get = |name: &str| detail(&path, all.iter().find(|r| r.name == name).unwrap()).unwrap();
        let a = get("notepad.exe");
        let art = &a.sections[0];
        assert_eq!(art.0, "ARTIFACT INFORMATION");
        assert!(art.1.contains(&("Run count".to_string(), "3".to_string())) && art.1.contains(&("Source".to_string(), "BAM".to_string())) && art.1.contains(&("User".to_string(), "alice".to_string())), "{art:?}");
        assert_eq!(a.sections[1].1[0], ("Evidence".to_string(), "Laptop - partition 3".to_string()));
        assert_eq!(a.title, "notepad.exe");
        let f = detail(&path, all.iter().find(|r| r.origin == 'f' && r.name == "Users/a.txt").unwrap()).unwrap();
        assert!(f.sections[0].1.iter().any(|(k, v)| k == "Full path" && v == "Users/a.txt") && f.sections[1].1.iter().any(|(_, v)| v == "Laptop - partition 3"), "{f:?}");
        let j = detail(&path, all.iter().find(|r| r.origin == 'j').unwrap()).unwrap();
        assert!(j.sections[0].1.iter().any(|(k, v)| k == "Reasons" && v == "DATA_EXTEND"), "{j:?}");
        let e = get("alice logged on");
        assert!(e.sections[0].1.iter().any(|(k, v)| k == "Event id" && v == "4624") && e.sections[0].1.iter().any(|(k, v)| k == "Data" && v == "LogonType=2"), "{e:?}");
    }
}

#[cfg(test)]
mod source_tests {
    use super::*;

    // Reuse the case builder of the main tests through a copy: one volume, a.txt created t1 / modified t2, gone.txt modified t3.
    fn case_with_access_times() -> std::path::PathBuf {
        let (path, t1, _) = super::tests::case_for_sources();
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(&format!("UPDATE files SET accessed={} , mft_modified={} WHERE record=10;", t1 + 5, t1 + 9)).unwrap();
        path
    }

    #[test]
    fn each_time_type_the_journal_the_artifacts_and_the_events_can_be_chosen() {
        let path = case_with_access_times();
        let kinds = |f: &Filter| -> Vec<String> {
            let mut v: Vec<String> = rows(&path, f, 100).unwrap().iter().filter(|r| r.group == 0).map(|r| r.source.clone()).collect();
            v.sort();
            v
        };
        // Defaults: created and modified file times and the journal; accessed and MFT-changed are off.
        assert_eq!(kinds(&Filter::default()), ["Created", "Journal", "Modified", "Modified"]);
        let only = |i: usize, journal: bool| Filter { file_times: std::array::from_fn(|k| k == i), journal, ..Default::default() };
        assert_eq!(kinds(&only(0, false)), ["Created"]);
        assert_eq!(kinds(&only(1, false)), ["Modified", "Modified"]);
        assert_eq!(kinds(&only(2, false)), ["Accessed"]);
        assert_eq!(kinds(&only(3, false)), ["MFT changed"]);
        assert_eq!(kinds(&Filter { file_times: [false; 4], journal: true, ..Default::default() }), ["Journal"]);
        assert!(kinds(&Filter { file_times: [false; 4], journal: false, ..Default::default() }).is_empty());
        assert_eq!(kinds(&Filter { file_times: [true; 4], ..Default::default() }).len(), 6);
        // The graph counts follow the same choices.
        let all_on = Filter { file_times: [true; 4], ..Default::default() };
        let total = |f: &Filter| histogram(&path, f, Bucket::Year).unwrap().iter().map(|x| x.1.iter().sum::<i64>()).sum::<i64>();
        assert_eq!(total(&all_on) - total(&Filter::default()), 2, "accessed and MFT changed of a.txt");

        // Artifact categories can be left out one by one, and the events switched off.
        let names = |f: &Filter| -> Vec<String> { rows(&path, f, 100).unwrap().iter().filter(|r| r.group != 0).map(|r| r.name.clone()).collect() };
        let base = names(&Filter::default());
        assert!(base.contains(&"notepad.exe".to_string()) && base.contains(&"alice logged on".to_string()));
        let off = |cats: &[&str]| Filter { artifacts_off: cats.iter().map(|c| c.to_string()).collect(), ..Default::default() };
        assert!(!names(&off(&["Program execution"])).contains(&"notepad.exe".to_string()));
        assert_eq!(names(&off(&["Program execution", "Jump List"])).len(), base.len() - 2);
        assert!(names(&Filter { events: false, ..Default::default() }).iter().all(|n| n != "alice logged on"));
        // An apostrophe in a category name is a value, never SQL.
        assert_eq!(names(&off(&["x'); DROP TABLE artifacts; --"])).len(), base.len());
    }

    #[test]
    fn the_choices_show_how_many_rows_each_source_has() {
        let path = case_with_access_times();
        let s = sources(&path, None).unwrap();
        assert_eq!(s.files, [1, 2, 1, 1], "created, modified, accessed, MFT changed");
        assert_eq!(s.journal, 1);
        assert_eq!(s.events, 1);
        let get = |c: &str| s.artifacts.iter().find(|a| a.0 == c).map(|a| a.1);
        assert_eq!((get("Program execution"), get("Jump List"), get("Thumbnail cache")), (Some(1), Some(1), None), "rows without a time are not counted");
        assert_eq!(sources(&path, Some(99)).unwrap().files, [0, 0, 0, 0]);
        assert_eq!(sources(&path, Some(1)).unwrap().artifacts.len(), 7);
    }
}

#[cfg(test)]
mod mark_tests {
    use super::*;

    #[test]
    fn bookmarked_rows_are_found_again_by_what_they_are() {
        let (path, _, _) = super::tests::case_for_sources();
        let all = rows(&path, &Filter::default(), 100).unwrap();
        let notepad = all.iter().find(|r| r.name == "notepad.exe").unwrap();
        let modified = all.iter().find(|r| r.origin == 'f' && r.source == "Modified" && r.name == "Users/a.txt").unwrap();
        let created = all.iter().find(|r| r.origin == 'f' && r.source == "Created").unwrap();
        let mut case = hfs_case::Case::open(&path).unwrap();
        assert_eq!(case.bookmark_timeline(&[notepad.mark(), modified.mark()], "Timeline", "found").unwrap(), 2);
        // A file bookmarked as a file (from the file views) stars every time row of that file.
        case.add_bookmark(Some(1), Some("Users/gone.txt"), "Files", "as a file").unwrap();
        drop(case);

        let m = marks(&path).unwrap();
        assert!(m.items.contains(&notepad.key()) && m.items.contains(&modified.key()));
        assert!(!m.items.contains(&created.key()), "the same file at another time is another row");
        assert!(m.files.contains("1|Users/gone.txt") && !m.files.contains("1|Users/a.txt"), "a timeline bookmark of a file time is not a whole-file bookmark");
        assert_eq!(m.folders, ["Files", "Timeline"]);
        assert_eq!(m.points.len(), 2);
        assert_eq!((m.points[0].1.as_str(), m.points[1].1.as_str()), ("notepad.exe", "Users/a.txt"), "in time order");
        // The stored mark carries what the row said.
        let mk = notepad.mark();
        assert_eq!((mk.kind.as_str(), mk.category.as_str(), mk.source.as_str(), mk.detail.as_str()), ("artifact", "Program execution", "Program execution", "Source: BAM; Run count: 3"));
        assert_eq!(all.iter().find(|r| r.origin == 'j').unwrap().kind(), "journal");
        assert_eq!(all.iter().find(|r| r.origin == 'e').unwrap().kind(), "event");
    }

    #[test]
    fn rows_bookmarked_from_the_artifacts_and_events_tabs_are_the_timelines_rows() {
        let (path, _, _) = super::tests::case_for_sources();
        let all = rows(&path, &Filter::default(), 100).unwrap();
        let art = all.iter().find(|r| r.origin == 'a').unwrap();
        let ev = all.iter().find(|r| r.origin == 'e').unwrap();
        let mut case = hfs_case::Case::open(&path).unwrap();
        assert_eq!(case.bookmark_artifacts(&[art.ref_id], "Artifacts", "").unwrap(), 1);
        assert_eq!(case.bookmark_events(&[ev.ref_id], "Events", "").unwrap(), 1);
        drop(case);
        let m = marks(&path).unwrap();
        assert!(m.items.contains(&art.key()) && m.items.contains(&ev.key()), "the timeline stars them: {:?} {:?}", m.items, art.key());
        let b = hfs_case::Case::open(&path).unwrap().bookmarks().unwrap();
        let stored: Vec<_> = b.iter().filter_map(|x| x.item.as_ref()).map(|i| (i.category.clone(), i.source.clone(), i.name.clone(), i.detail.clone())).collect();
        for r in [art, ev] {
            let k = r.mark();
            assert!(stored.contains(&(k.category, k.source, k.name, k.detail)), "stored as the timeline stores it");
        }
    }

    #[test]
    fn the_case_and_the_timeline_group_artifact_categories_alike() {
        let (path, _, _) = super::tests::case_for_sources();
        for c in ["Program execution", "ShimCache", "Autorun", "Jump List", "LNK file", "MRU list", "Shellbag", "Windows Timeline", "Recycle Bin", "USB device", "Mounted device", "Network", "Network interface", "Local account", "Installed program", "Thumbnail cache", "System"] {
            let g = run(&path, &format!("SELECT {ARTIFACT_GROUP} FROM (SELECT ?1 AS category)"), &[SqlValue::Text(c.into())]).unwrap();
            assert_eq!(GROUPS[int(&g[0][0]) as usize], hfs_case::timemarks::timeline_category(c), "{c}");
        }
    }
}

#[cfg(test)]
mod more_source_tests {
    use super::*;

    /// The shared case plus an email, a web visit, a keyword hit, a carved file and an imported CSV, at known times.
    fn case_with_more() -> (std::path::PathBuf, i64) {
        let (path, t1, t3) = super::tests::case_for_sources();
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(&format!(
            "INSERT INTO artifacts(volume_id,category,name,detail,time,floating,time_note,user,source) VALUES
               (1,'Web history','http://example.test/a','Title: A',{t3},0,'visited','alice','Chrome History');
             INSERT INTO mail_sources(id,volume_id,path,kind,size,deleted,messages,read_at) VALUES (1,1,'Users/a/mail.mbox','mbox',10,0,2,'t');
             INSERT INTO messages(source_id,n,subject,sender,recipients,date,envelope_date,size) VALUES
               (1,1,'Lunch plans','bob@example.test','alice@example.test',{t1},NULL,10),
               (1,2,'','carol@example.test','alice@example.test',NULL,{t3},10),
               (1,3,'No date at all','dave@example.test','alice@example.test',NULL,NULL,10);
             INSERT INTO keyword_searches(id,name,terms,options,scope,created_at) VALUES (1,'secrets','password','','','t');
             INSERT INTO keyword_hits(search_id,file_id,stream,part,term,encoding,offset,length,before,matched,after) VALUES
               (1,(SELECT id FROM files WHERE name='gone.txt'),'','','password','ascii',4,8,'my ','password','123');
             INSERT INTO carved(volume_id,offset,length,ext,kind,md5,sha1,sha256,entropy,known,carved_at) VALUES (1,4096,500,'jpg','JPEG','m','s','h',7.5,NULL,'2026-11-10 09:30:00');
             INSERT INTO timeline_imports(id,name,source_path,tool,time_column,zone,imported_at,rows) VALUES (1,'AmCache','a.csv','AmcacheParser','Time','UTC','t',2);
             INSERT INTO timeline_import_rows(import_id,time,source,name,detail) VALUES (1,{t1},'AmCache','evil.exe','SHA1: abc; Size: 5'),(1,{t3},'AmCache','good.exe','');"
        ))
        .unwrap();
        (path, t1)
    }

    #[test]
    fn email_web_keyword_carved_and_imported_rows_join_the_timeline() {
        let (path, t1) = case_with_more();
        let names = |f: &Filter| -> Vec<(usize, String)> { rows(&path, f, 1000).unwrap().iter().filter(|r| r.group >= 9).map(|r| (r.group, r.name.clone())).collect() };
        // Defaults: email and web history and imported CSVs are in, keyword hits and carved files are not.
        let d = names(&Filter::default());
        assert!(d.contains(&(9, "http://example.test/a".into())), "web history is its own category: {d:?}");
        assert!(d.contains(&(10, "Lunch plans".into())) && d.contains(&(10, "(no subject)".into())), "{d:?}");
        assert!(!d.iter().any(|x| x.1 == "No date at all"), "a message with no date has no place on a timeline");
        assert!(d.contains(&(13, "evil.exe".into())) && d.contains(&(13, "good.exe".into())));
        assert!(!d.iter().any(|x| x.0 == 11 || x.0 == 12), "{d:?}");
        // Keyword hits sit at the hit file's modified time; carved files at the moment they were carved.
        let k = names(&Filter { keywords: true, carved: true, ..Default::default() });
        assert!(k.contains(&(12, "Users/gone.txt".into())) && k.iter().any(|x| x.0 == 11 && x.1.contains("JPEG (.jpg) at offset 4096")), "{k:?}");
        let all = rows(&path, &Filter { keywords: true, carved: true, ..Default::default() }, 1000).unwrap();
        let hit = all.iter().find(|r| r.origin == 'k').unwrap();
        assert_eq!((hit.source.as_str(), hit.detail.as_str(), hit.deleted), ("Keyword: secrets", "password: my password123", true));
        let carved = all.iter().find(|r| r.origin == 'c').unwrap();
        assert_eq!(carved.time, crate::calendar::days_from_civil(2026, 11, 10) * 86_400 + 9 * 3600 + 30 * 60);
        let mail = all.iter().find(|r| r.name == "Lunch plans").unwrap();
        assert_eq!((mail.origin, mail.time, mail.source.as_str(), mail.kind()), ('m', t1, "Email", "email"));
        assert!(mail.detail.contains("bob@example.test") && mail.detail.contains("alice@example.test"));
        assert_eq!(all.iter().find(|r| r.name == "(no subject)").unwrap().time, all.iter().find(|r| r.name == "Users/gone.txt" && r.origin == 'f').unwrap().time, "the mbox From-line date stands in for a missing Date header");
        // Each can be switched off, by source or by category.
        assert!(!names(&Filter { email: false, ..Default::default() }).iter().any(|x| x.0 == 10));
        assert!(!names(&Filter { groups: std::array::from_fn(|i| i != 10), ..Default::default() }).iter().any(|x| x.0 == 10));
        assert!(!names(&Filter { imports_off: vec![1], ..Default::default() }).iter().any(|x| x.0 == 13));
        assert_eq!(names(&Filter { groups: std::array::from_fn(|i| i == 9), ..Default::default() }).len(), 1, "only the web visit");
        // Imported rows belong to no volume: choosing a volume leaves them out; email and web follow the volume.
        let v1 = names(&Filter { volume: Some(1), ..Default::default() });
        assert!(v1.iter().any(|x| x.0 == 10) && !v1.iter().any(|x| x.0 == 13));
        assert!(!names(&Filter { volume: Some(99), ..Default::default() }).iter().any(|x| x.0 >= 9));
        // Text search covers the new rows; the graph and the span count them too.
        assert_eq!(names(&Filter { text: "evil".into(), ..Default::default() }), vec![(13, "evil.exe".to_string())]);
        assert_eq!(names(&Filter { text: "carol".into(), ..Default::default() }), vec![(10, "(no subject)".to_string())], "the sender is searched too");
        let total = |f: &Filter| histogram(&path, f, Bucket::Year).unwrap().iter().map(|x| x.1.iter().sum::<i64>()).sum::<i64>();
        assert_eq!(total(&Filter::default()), rows(&path, &Filter::default(), 1000).unwrap().len() as i64);
        assert_eq!(span(&path, &Filter::default()).unwrap().unwrap().2, rows(&path, &Filter::default(), 1000).unwrap().len() as i64);
        // The source counts.
        let s = sources(&path, None).unwrap();
        assert_eq!((s.email, s.keywords, s.carved), (2, 1, 1));
        assert_eq!(s.imports, vec![(1, "AmCache".to_string(), 2)]);
        assert!(s.artifacts.iter().any(|a| a.0 == "Web history"));
        let v = sources(&path, Some(1)).unwrap();
        assert_eq!((v.email, v.keywords, v.carved, v.imports.len()), (2, 1, 1, 0));
    }

    #[test]
    fn details_of_the_new_rows() {
        let (path, _) = case_with_more();
        let all = rows(&path, &Filter { keywords: true, carved: true, ..Default::default() }, 1000).unwrap();
        let get = |origin: char| detail(&path, all.iter().find(|r| r.origin == origin).unwrap()).unwrap();
        let m = get('m');
        assert_eq!(m.sections[0].0, "EMAIL");
        assert!(m.sections[0].1.iter().any(|(k, v)| k == "Subject" && v == "Lunch plans") && m.sections[0].1.iter().any(|(k, v)| k == "From" && v == "bob@example.test"), "{m:?}");
        assert!(m.sections[1].1.iter().any(|(k, v)| k == "Mail file" && v == "Users/a/mail.mbox"), "{m:?}");
        let k = get('k');
        assert!(k.sections[0].1.iter().any(|(a, v)| a == "Keyword" && v == "password") && k.sections[0].1.iter().any(|(a, v)| a == "Context" && v == "my password123"), "{k:?}");
        assert!(k.sections[1].1.iter().any(|(a, v)| a == "Full path" && v == "Users/gone.txt"));
        let c = get('c');
        assert!(c.sections[0].1.iter().any(|(a, v)| a == "Format" && v == "JPEG") && c.sections[0].1.iter().any(|(a, v)| a == "Offset in volume" && v == "4096"), "{c:?}");
        let i = get('i');
        assert_eq!(i.title, "evil.exe");
        assert!(i.sections[0].1.iter().any(|(a, v)| a == "SHA1" && v == "abc") && i.sections[0].1.iter().any(|(a, v)| a == "Size" && v == "5"), "{i:?}");
        assert!(i.sections[1].1.iter().any(|(a, v)| a == "Tool" && v == "AmcacheParser"), "{i:?}");
    }

    #[test]
    fn the_new_kinds_can_be_bookmarked_and_found_again() {
        let (path, _) = case_with_more();
        let all = rows(&path, &Filter { keywords: true, carved: true, ..Default::default() }, 1000).unwrap();
        let picks: Vec<_> = ['m', 'k', 'c', 'i'].iter().map(|o| all.iter().find(|r| r.origin == *o).unwrap()).collect();
        let mut case = hfs_case::Case::open(&path).unwrap();
        let marks: Vec<_> = picks.iter().map(|r| r.mark()).collect();
        assert_eq!(case.bookmark_timeline(&marks, "More", "").unwrap(), 4);
        drop(case);
        let m = marks_of(&path);
        for r in &picks {
            assert!(m.items.contains(&r.key()), "{}", r.key());
        }
        assert_eq!(picks.iter().map(|r| r.kind()).collect::<Vec<_>>(), ["email", "keyword", "carved", "import"]);
        // Web history is an artifact category and groups the same way in the case crate.
        assert_eq!(hfs_case::timemarks::timeline_category("Web cookie"), "Web activity");
        assert_eq!(GROUPS[9], "Web activity");
    }

    fn marks_of(path: &std::path::Path) -> Marks {
        super::marks(path).unwrap()
    }
}

#[cfg(test)]
mod user_file_tests {
    #[test]
    fn user_files_keep_documents_and_pictures_and_leave_out_system_folders() {
        let (path, _, _) = super::tests::case_for_sources();
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "INSERT INTO files(volume_id,record,seq,parent,name,path,is_dir,deleted,size) VALUES
               (1,20,1,5,'Photo.JPG','Users/bob/Pictures/Photo.JPG',0,0,9),
               (1,21,1,5,'report.docx','Users/bob/Documents/report.docx',0,0,9),
               (1,22,1,5,'cache.jpg','Users/bob/AppData/Local/Cache/cache.jpg',0,0,9),
               (1,23,1,5,'logo.png','Program Files/App/logo.png',0,0,9),
               (1,24,1,5,'ntdll.dll','Windows/System32/ntdll.dll',0,0,9),
               (1,25,1,5,'noext','Users/bob/noext',0,0,9),
               (1,26,1,5,'old.xls','Users/bob/old.xls',0,1,9),
               (1,27,1,5,'bundle.zip','Users/bob/bundle.zip',0,0,9),
               (1,28,1,5,'dir.jpg','Users/bob/dir.jpg',1,0,0);",
        )
        .unwrap();
        let groups = [true, true, true, true, true, false];
        let names = |v: Vec<crate::data::FileRow>| v.into_iter().map(|f| f.name).collect::<Vec<_>>();
        let got = names(crate::data::user_files(&path, None, &groups, false, false, 100).unwrap());
        assert!(got.contains(&"Photo.JPG".to_string()) && got.contains(&"report.docx".to_string()), "{got:?}");
        assert!(got.contains(&"a.txt".to_string()), "plain text counts as a document: {got:?}");
        for left_out in ["cache.jpg", "logo.png", "ntdll.dll", "noext", "old.xls", "bundle.zip", "dir.jpg"] {
            assert!(!got.contains(&left_out.to_string()), "{left_out} should be left out: {got:?}");
        }
        let all = names(crate::data::user_files(&path, Some(1), &groups, true, true, 100).unwrap());
        assert!(all.contains(&"cache.jpg".to_string()) && all.contains(&"logo.png".to_string()) && all.contains(&"old.xls".to_string()));
        assert!(!all.contains(&"ntdll.dll".to_string()) && !all.contains(&"bundle.zip".to_string()));
        let with_zip = names(crate::data::user_files(&path, None, &[false, false, false, false, false, true], false, false, 100).unwrap());
        assert_eq!(with_zip, vec!["bundle.zip".to_string()]);
        assert!(crate::data::user_files(&path, None, &[false; 6], false, false, 100).unwrap().is_empty());
    }
}
