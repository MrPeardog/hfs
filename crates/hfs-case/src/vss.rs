//! Shadow copies in a case: finding them, and comparing what a volume looked like at two moments.
//!
//! A snapshot is registered as a volume of its own (index 1000 and up, see `hfs_volume::SNAPSHOT_INDEX_BASE`) but its
//! file listing is only loaded when asked for, because it costs as much as a whole volume. Once two listings are loaded
//! (two snapshots, or a snapshot and the live volume) [`compare`] says what was created, deleted, changed or moved
//! between them.

use std::collections::HashMap;

use rusqlite::params;

use crate::ops::open_image;
use crate::{Case, Result};

/// Add a volume row for every shadow copy found in the evidence's image that the case does not list yet. Returns how
/// many were added. Nothing is read from the snapshots themselves.
pub fn register_snapshots(case: &mut Case, evidence_id: i64) -> Result<usize> {
    let row = case.evidence_by_id(evidence_id)?;
    let ev = open_image(&row)?;
    let scheme = match ev.layout.scheme {
        hfs_volume::Scheme::None => "none",
        hfs_volume::Scheme::Mbr => "MBR",
        hfs_volume::Scheme::Gpt => "GPT",
    };
    let mut added = 0;
    for p in ev.layout.partitions.iter().filter(|p| p.snapshot.is_some()) {
        let n = case.conn.execute(
            "INSERT OR IGNORE INTO volumes(evidence_id, idx, scheme, start_lba, sectors, kind, label, fs) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            params![evidence_id, p.index as i64, scheme, p.start_lba as i64, p.sectors as i64, p.kind, p.label, p.fs.to_string()],
        )?;
        added += n;
    }
    if added > 0 {
        case.log("find-shadow-copies", &format!("evidence {evidence_id}: {added} shadow copy volume(s) found"))?;
    }
    Ok(added)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChangeKind {
    /// In the first volume, not in the second.
    Deleted,
    /// In the second volume, not in the first.
    Created,
    /// Same path, different size or contents.
    Modified,
    /// Same path and size, but the modified time differs (and no hashes to say whether the contents do).
    Touched,
    /// The same MFT record (and sequence number) under a different path.
    Moved,
}

impl ChangeKind {
    pub fn label(self) -> &'static str {
        match self {
            ChangeKind::Deleted => "Deleted",
            ChangeKind::Created => "Created",
            ChangeKind::Modified => "Modified",
            ChangeKind::Touched => "Touched",
            ChangeKind::Moved => "Moved",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Change {
    pub kind: ChangeKind,
    /// Path in the first (earlier) volume, or in the second for `Created`.
    pub path: String,
    /// Path in the second volume when it differs (`Moved`).
    pub new_path: Option<String>,
    pub size_a: Option<i64>,
    pub size_b: Option<i64>,
    pub modified_a: Option<i64>,
    pub modified_b: Option<i64>,
    pub sha256_a: Option<String>,
    pub sha256_b: Option<String>,
    /// Case file ids in each volume.
    pub file_a: Option<i64>,
    pub file_b: Option<i64>,
}

struct F {
    id: i64,
    record: i64,
    seq: i64,
    path: String,
    size: i64,
    modified: Option<i64>,
    sha: Option<String>,
}

fn files_of(case: &Case, volume_id: i64) -> Result<Vec<F>> {
    let mut st = case.conn.prepare(
        "SELECT f.id, f.record, f.seq, f.path, f.size, f.modified, (SELECT h.sha256 FROM hashes h WHERE h.file_id = f.id AND h.stream = '' LIMIT 1)
         FROM files f WHERE f.volume_id = ? AND f.is_dir = 0 AND f.deleted = 0 AND f.path NOT LIKE '$%' AND f.path NOT LIKE 'System Volume Information/%'",
    )?;
    let rows = st.query_map([volume_id], |r| Ok(F { id: r.get(0)?, record: r.get(1)?, seq: r.get(2)?, path: r.get(3)?, size: r.get(4)?, modified: r.get(5)?, sha: r.get(6)? }))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// What changed between volume `a` (earlier) and volume `b` (later), both given as `volumes.id`, comparing the files that
/// were not deleted in each listing. Needs both file listings loaded; hashes are used when both sides have them.
pub fn compare(case: &Case, a: i64, b: i64) -> Result<Vec<Change>> {
    let fa = files_of(case, a)?;
    let fb = files_of(case, b)?;
    let by_path_b: HashMap<String, usize> = fb.iter().enumerate().map(|(i, f)| (f.path.to_lowercase(), i)).collect();
    let by_rec_b: HashMap<(i64, i64), usize> = fb.iter().enumerate().map(|(i, f)| ((f.record, f.seq), i)).collect();
    let mut seen_b = vec![false; fb.len()];
    let mut out = Vec::new();
    for x in &fa {
        let mk = |kind, y: Option<&F>| Change {
            kind,
            path: x.path.clone(),
            new_path: y.filter(|y| !y.path.eq_ignore_ascii_case(&x.path)).map(|y| y.path.clone()),
            size_a: Some(x.size),
            size_b: y.map(|y| y.size),
            modified_a: x.modified,
            modified_b: y.and_then(|y| y.modified),
            sha256_a: x.sha.clone(),
            sha256_b: y.and_then(|y| y.sha.clone()),
            file_a: Some(x.id),
            file_b: y.map(|y| y.id),
        };
        if let Some(&i) = by_path_b.get(&x.path.to_lowercase()) {
            seen_b[i] = true;
            let y = &fb[i];
            let differs = match (&x.sha, &y.sha) {
                (Some(h1), Some(h2)) => (h1 != h2).then_some(ChangeKind::Modified),
                _ if x.size != y.size => Some(ChangeKind::Modified),
                _ if x.modified != y.modified => Some(ChangeKind::Touched),
                _ => None,
            };
            if let Some(k) = differs {
                out.push(mk(k, Some(y)));
            }
        } else if let Some(&i) = by_rec_b.get(&(x.record, x.seq)).filter(|&&i| fb[i].size == x.size) {
            // same MFT record and sequence, so the same file, under another path
            seen_b[i] = true;
            out.push(mk(ChangeKind::Moved, Some(&fb[i])));
        } else {
            out.push(mk(ChangeKind::Deleted, None));
        }
    }
    for (i, y) in fb.iter().enumerate().filter(|(i, _)| !seen_b[*i]) {
        let _ = i;
        out.push(Change {
            kind: ChangeKind::Created,
            path: y.path.clone(),
            new_path: None,
            size_a: None,
            size_b: Some(y.size),
            modified_a: None,
            modified_b: y.modified,
            sha256_a: None,
            sha256_b: y.sha.clone(),
            file_a: None,
            file_b: Some(y.id),
        });
    }
    out.sort_by(|p, q| p.kind.cmp(&q.kind).then_with(|| p.path.to_lowercase().cmp(&q.path.to_lowercase())));
    Ok(out)
}

/// What [`compare_to_results`] wrote.
#[derive(Debug, Clone)]
pub struct CompareReport {
    pub folder: std::path::PathBuf,
    pub counts: Vec<(ChangeKind, usize)>,
    pub total: usize,
}

/// Compare two loaded volumes of one evidence item (partition numbers, e.g. a snapshot 1000 and the live volume 0) and write
/// the result as a run in the Tool Results tab: a summary, one CSV of every change and one per kind of change.
pub fn compare_to_results(case: &mut Case, evidence_id: i64, a_idx: usize, b_idx: usize) -> Result<CompareReport> {
    use crate::eztools::{sha256_file, Output};
    use crate::triage::csv_row;
    let started = std::time::Instant::now();
    let row = case.evidence_by_id(evidence_id)?;
    let (va, vb) = (case.volume(evidence_id, a_idx)?, case.volume(evidence_id, b_idx)?);
    for v in [&va, &vb] {
        if v.ingested_at.is_none() {
            return crate::other(format!("partition {} has no file listing loaded yet; load it first", v.idx));
        }
    }
    let changes = compare(case, va.id, vb.id)?;
    let tz = hfs_fs::time::Zone::parse(&row.tz).unwrap_or_else(|_| hfs_fs::time::Zone::utc());
    let when = |t: Option<i64>| t.map(|t| tz.format(t)).unwrap_or_default();
    let stamp = hfs_fs::time::format_utc(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)).replace([' ', ':'], "-");
    let mut dir_name = case.path().file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "case".into());
    dir_name.push_str(".hfsout");
    let folder = std::path::absolute(case.path())?.with_file_name(dir_name).join("eztools").join(format!("{stamp}-HFS-ShadowCompare-{evidence_id}-p{a_idx}-p{b_idx}"));
    let out = folder.join("out");
    std::fs::create_dir_all(&out)?;

    let head = ["Change", "Path", "Moved to", "Size before", "Size after", "Modified before", "Modified after", "SHA-256 before", "SHA-256 after"].map(String::from);
    let line = |c: &Change| {
        csv_row(&[
            c.kind.label().to_string(),
            c.path.clone(),
            c.new_path.clone().unwrap_or_default(),
            c.size_a.map(|s| s.to_string()).unwrap_or_default(),
            c.size_b.map(|s| s.to_string()).unwrap_or_default(),
            when(c.modified_a),
            when(c.modified_b),
            c.sha256_a.clone().unwrap_or_default(),
            c.sha256_b.clone().unwrap_or_default(),
        ])
    };
    let mut all = csv_row(&head);
    for c in &changes {
        all.push_str(&line(c));
    }
    std::fs::write(out.join("01-all-changes.csv"), all)?;
    let kinds = [ChangeKind::Deleted, ChangeKind::Created, ChangeKind::Modified, ChangeKind::Touched, ChangeKind::Moved];
    let mut counts = Vec::new();
    for (i, k) in kinds.iter().enumerate() {
        let mut text = csv_row(&head);
        let mut n = 0;
        for c in changes.iter().filter(|c| c.kind == *k) {
            text.push_str(&line(c));
            n += 1;
        }
        counts.push((*k, n));
        if n > 0 {
            std::fs::write(out.join(format!("{:02}-{}.csv", 2 + i, k.label().to_lowercase())), text)?;
        }
    }
    let (la, lb) = (va.label.clone(), vb.label.clone());
    let mut summary = csv_row(&["Change", "Files", "Meaning"].map(String::from));
    let meaning = |k: ChangeKind| match k {
        ChangeKind::Deleted => "in the first volume, not in the second",
        ChangeKind::Created => "in the second volume, not in the first",
        ChangeKind::Modified => "same path, different size or contents",
        ChangeKind::Touched => "same path and size, different modified time (no hashes to compare)",
        ChangeKind::Moved => "same MFT record and sequence under another path",
    };
    for (k, n) in &counts {
        summary.push_str(&csv_row(&[k.label().to_string(), n.to_string(), meaning(*k).to_string()]));
    }
    summary.push_str(&csv_row(&["First".to_string(), String::new(), format!("partition {a_idx}: {la}")]));
    summary.push_str(&csv_row(&["Second".to_string(), String::new(), format!("partition {b_idx}: {lb}")]));
    summary.push_str(&csv_row(&["Note".to_string(), String::new(), "files whose names start with $ and Windows' own snapshot storage (System Volume Information) are left out; hashes are used where both sides were scanned".to_string()]));
    std::fs::write(out.join("00-summary.csv"), summary)?;
    let mut outputs = Vec::new();
    let mut names: Vec<std::path::PathBuf> = std::fs::read_dir(&out)?.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
    names.sort();
    for p in names {
        outputs.push(Output { name: p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), size: p.metadata()?.len(), sha256: sha256_file(&p)? });
    }
    let record = serde_json::json!({
        "tool": "HFS Shadow copy comparison",
        "version": env!("CARGO_PKG_VERSION"),
        "program": "HFS built-in comparison of two loaded file listings of the case (no other program is run)",
        "command": format!("vss compare evidence {evidence_id} partition {a_idx} -> partition {b_idx}"),
        "evidence_id": evidence_id,
        "partition": a_idx,
        "input_files": 0,
        "exit_code": 0,
        "seconds": started.elapsed().as_secs_f64(),
        "outputs": outputs.iter().map(|x| serde_json::json!({"name": x.name, "size": x.size, "sha256": x.sha256})).collect::<Vec<_>>(),
    });
    std::fs::write(folder.join("run.json"), serde_json::to_string_pretty(&record).unwrap_or_default())?;
    let summary_text: Vec<String> = counts.iter().map(|(k, n)| format!("{n} {}", k.label().to_lowercase())).collect();
    case.log("shadow-compare", &format!("evidence {evidence_id}: partition {a_idx} -> {b_idx}: {} ({})", summary_text.join(", "), folder.display()))?;
    let total = changes.len();
    Ok(CompareReport { folder, counts, total })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_finds_created_deleted_modified_touched_and_moved_files() {
        let dir = std::env::temp_dir().join(format!("hfs_vss_{}_{:?}", std::process::id(), std::thread::current().id()).replace(['(', ')', ' '], "_"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.hfscase");
        let _ = std::fs::remove_file(&path);
        let case = Case::create(&path, "t", "e").unwrap();
        case.conn
            .execute_batch(
                "INSERT INTO evidence(id,label,path,format,size_bytes,added_at) VALUES (1,'PC','x','VHD',1,'t');
                 INSERT INTO volumes(id,evidence_id,idx,scheme,start_lba,sectors,fs) VALUES (1,1,0,'MBR',0,0,'NTFS'), (2,1,1000,'MBR',0,0,'NTFS');
                 -- earlier volume (1): kept, deleted, modified by size, touched, moved, a hash-changed file, an unchanged file, an NTFS metafile, snapshot storage
                 INSERT INTO files(id,volume_id,record,seq,parent,name,path,is_dir,deleted,size,modified) VALUES
                   (1,1,30,1,5,'kept.txt','kept.txt',0,0,10,100),
                   (2,1,31,1,5,'gone.txt','gone.txt',0,0,10,100),
                   (3,1,32,1,5,'grown.txt','grown.txt',0,0,10,100),
                   (4,1,33,1,5,'touched.txt','touched.txt',0,0,10,100),
                   (5,1,34,1,5,'old.txt','Old/m.txt',0,0,10,100),
                   (6,1,35,1,5,'same_size.bin','same_size.bin',0,0,10,100),
                   (7,1,0,1,5,'$MFT','$MFT',0,0,10,100),
                   (8,1,36,1,5,'x','System Volume Information/x',0,0,10,100),
                   (9,1,37,1,5,'dir','dir',1,0,0,100);
                 INSERT INTO files(id,volume_id,record,seq,parent,name,path,is_dir,deleted,size,modified) VALUES
                   (11,2,30,1,5,'kept.txt','kept.txt',0,0,10,100),
                   (13,2,32,1,5,'grown.txt','grown.txt',0,0,99,100),
                   (14,2,33,1,5,'touched.txt','touched.txt',0,0,10,555),
                   (15,2,34,1,5,'m.txt','New/m.txt',0,0,10,100),
                   (16,2,35,1,5,'same_size.bin','same_size.bin',0,0,10,100),
                   (20,2,50,1,5,'fresh.txt','fresh.txt',0,0,3,100);
                 INSERT INTO hashes(file_id, stream, status, sha256, hashed_at) VALUES (6,'','Match','aa','t'), (16,'','Match','bb','t'), (1,'','Match','cc','t'), (11,'','Match','cc','t');",
            )
            .unwrap();
        let c = compare(&case, 1, 2).unwrap();
        let find = |p: &str| c.iter().find(|x| x.path == p).map(|x| (x.kind, x.new_path.clone()));
        assert_eq!(find("gone.txt"), Some((ChangeKind::Deleted, None)));
        assert_eq!(find("grown.txt"), Some((ChangeKind::Modified, None)));
        assert_eq!(find("touched.txt"), Some((ChangeKind::Touched, None)));
        assert_eq!(find("Old/m.txt"), Some((ChangeKind::Moved, Some("New/m.txt".to_string()))));
        assert_eq!(find("same_size.bin"), Some((ChangeKind::Modified, None)), "different hashes beat equal size and time");
        assert_eq!(find("fresh.txt"), Some((ChangeKind::Created, None)));
        assert_eq!(find("kept.txt"), None, "identical hashes: unchanged");
        assert!(c.iter().all(|x| !x.path.starts_with('$') && !x.path.starts_with("System Volume") && x.path != "dir"), "metafiles, snapshot storage and folders are left out");
        assert_eq!(c.len(), 6);
    }
}
