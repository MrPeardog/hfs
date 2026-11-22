//! The NTFS `$LogFile` of a volume as events and Artifacts rows (category "NTFS log"): file records created and freed,
//! names added to and removed from folders, alternate data streams and other special attributes created or removed,
//! and USN change-journal records the log still holds (even when the journal itself was cleared).
//!
//! The reader is `hfs_analyze::logfile`; this module decodes what the operations say. Honest limits: the log has no
//! time stamps of its own. Rows get a time only when the event carries one (a new file record's creation time, a USN
//! record) or when neighbouring USN records in the log are close together in time (the row then says it is
//! approximate and between which times). What a file was called when it was freed is not in the log; the row shows what
//! the log or the file listing knows about that record number.

use std::collections::HashMap;

use hfs_analyze::logfile::{self, op_name, LogFile, NameInfo, Op};
use hfs_analyze::regviews::{unix_text, Artifact};
use hfs_fs::usn::UsnRecord;
use hfs_fs::{Entry, FileSystem};

const CAT: &str = "NTFS log";

#[derive(Debug, Clone, Copy)]
pub struct Geometry {
    pub cluster_size: u64,
    pub record_size: u64,
}

impl Default for Geometry {
    fn default() -> Self {
        Geometry { cluster_size: 4096, record_size: 1024 }
    }
}

/// Cluster and file-record size from the boot sector (`$Boot`).
pub fn geometry_of(boot: &[u8]) -> Option<Geometry> {
    if boot.len() < 0x48 || &boot[3..7] != b"NTFS" {
        return None;
    }
    let bps = u16::from_le_bytes([boot[0x0B], boot[0x0C]]) as u64;
    let spc = boot[0x0D] as u64;
    let cpr = boot[0x40] as i8;
    let cluster_size = bps * spc;
    if cluster_size == 0 {
        return None;
    }
    let record_size = if cpr > 0 { cpr as u64 * cluster_size } else { 1u64 << (-(cpr as i32)) };
    Some(Geometry { cluster_size, record_size })
}

#[derive(Debug, Clone)]
pub struct Event {
    pub lsn: u64,
    pub transaction: u32,
    pub action: &'static str,
    pub record: Option<u64>,
    pub seq: Option<u16>,
    pub name: String,
    pub parent: Option<(u64, u16)>,
    /// Created, modified, MFT changed, accessed (from the name or standard information in the data).
    pub times: [Option<i64>; 4],
    pub size: Option<u64>,
    pub directory: Option<bool>,
    pub detail: String,
    /// An exact time (new file record's creation, USN record).
    pub time: Option<i64>,
    pub usn: Option<UsnRecord>,
    /// Name space of `name` when it came from a `$FILE_NAME` (0 POSIX, 1 Win32, 2 DOS short name, 3 both).
    pub namespace: Option<u8>,
    /// An approximate time: the earlier of two USN records around the event that are at most two minutes apart.
    pub approx: Option<i64>,
}

fn best_name(names: &[NameInfo]) -> Option<&NameInfo> {
    names.iter().find(|n| n.namespace == 1 || n.namespace == 3).or_else(|| names.iter().find(|n| n.namespace == 0)).or_else(|| names.first())
}

/// MFT record number a log operation applies to (the target is a cluster of the `$MFT`; `cluster_index` counts
/// 512-byte units inside it).
fn target_record(o: &Op, g: &Geometry) -> u64 {
    (o.target_vcn * g.cluster_size + o.cluster_index as u64 * 512) / g.record_size
}

/// An index entry (file reference, key = `$FILE_NAME`) from the data of an index operation.
fn index_entry(d: &[u8]) -> Option<(u64, u16, NameInfo)> {
    if d.len() < 0x10 + 0x42 {
        return None;
    }
    let fref = u64::from_le_bytes(d[0..8].try_into().ok()?);
    let klen = u16::from_le_bytes([d[0x0A], d[0x0B]]) as usize;
    if klen < 0x42 || 0x10 + klen > d.len() {
        return None;
    }
    let n = logfile::parse_name(&d[0x10..0x10 + klen])?;
    Some((fref & 0x0000_FFFF_FFFF_FFFF, (fref >> 48) as u16, n))
}

fn attr_header(d: &[u8]) -> Option<(u32, String)> {
    if d.len() < 0x18 {
        return None;
    }
    let ty = u32::from_le_bytes(d[0..4].try_into().ok()?);
    let nl = d[9] as usize;
    let no = u16::from_le_bytes([d[0x0A], d[0x0B]]) as usize;
    let name = if nl > 0 {
        let raw = d.get(no..no + nl * 2)?;
        String::from_utf16_lossy(&raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
    } else {
        String::new()
    };
    Some((ty, name))
}

fn blank(lsn: u64, tx: u32, action: &'static str) -> Event {
    Event { lsn, transaction: tx, action, record: None, seq: None, name: String::new(), parent: None, times: [None; 4], size: None, directory: None, detail: String::new(), time: None, usn: None, namespace: None, approx: None }
}

/// Decode the interesting operations of a parsed log, in LSN order.
pub fn events(lf: &LogFile, g: &Geometry) -> Vec<Event> {
    let mut out: Vec<Event> = Vec::new();
    for o in &lf.ops {
        // USN records in the data of any operation (the journal is written through the log).
        for buf in [&o.redo, &o.undo] {
            if buf.len() >= 60 {
                let (recs, _) = hfs_fs::usn::parse(buf, 0, true);
                for r in recs {
                    let mut e = blank(o.lsn, o.transaction, "USN record in the log");
                    e.record = Some(r.file_record());
                    e.seq = Some(r.file_seq());
                    e.name = r.name.clone();
                    e.parent = Some((r.parent_record(), r.parent_seq()));
                    e.time = r.unix_time();
                    e.detail = format!("USN {}; reasons {}", r.usn, r.reason_names().join("|"));
                    e.usn = Some(r);
                    if !out.iter().rev().take(8).any(|x| x.usn.as_ref().is_some_and(|u| e.usn.as_ref().is_some_and(|v| u.usn == v.usn))) {
                        out.push(e);
                    }
                }
            }
        }
        match o.redo_op {
            2 => {
                let Some(r) = logfile::parse_record(&o.redo) else { continue };
                let mut e = blank(o.lsn, o.transaction, "File record created");
                let rec = if r.record != 0 { r.record } else { target_record(o, g) };
                e.record = Some(rec);
                e.seq = Some(r.seq);
                if let Some(n) = best_name(&r.names) {
                    e.name = n.name.clone();
                    e.namespace = Some(n.namespace);
                    e.parent = Some((n.parent_record, n.parent_seq));
                    e.times = n.times;
                }
                e.directory = Some(r.directory);
                e.size = r.data_size;
                e.time = r.si_times[0];
                let mut d = vec![format!("standard information times (created, modified, MFT changed, accessed): {}", r.si_times.iter().map(|t| t.map(unix_text).unwrap_or_else(|| "-".into())).collect::<Vec<_>>().join(", "))];
                if !r.streams.is_empty() {
                    d.push(format!("streams: {}", r.streams.join(", ")));
                }
                if !r.in_use {
                    d.push("record not marked in use".into());
                }
                e.detail = d.join("; ");
                out.push(e);
            }
            3 => {
                let mut e = blank(o.lsn, o.transaction, "File record freed");
                e.record = Some(target_record(o, g));
                out.push(e);
            }
            12 | 14 | 13 | 15 => {
                let adding = o.redo_op == 12 || o.redo_op == 14;
                let entry = index_entry(&o.redo).or_else(|| index_entry(&o.undo));
                let Some((rec, seq, n)) = entry else { continue };
                // The DOS short name has an index entry of its own; the long name's entry says the same thing.
                if n.namespace == 2 {
                    continue;
                }
                let mut e = blank(o.lsn, o.transaction, if adding { "Name added to folder" } else { "Name removed from folder" });
                e.record = Some(rec);
                e.seq = Some(seq);
                e.namespace = Some(n.namespace);
                e.name = n.name.clone();
                e.parent = Some((n.parent_record, n.parent_seq));
                e.times = n.times;
                e.size = Some(n.size);
                e.directory = Some(n.flags & 0x1000_0000 != 0);
                e.detail = format!("name type {}", match n.namespace { 0 => "POSIX", 1 => "Win32", 2 => "DOS (short)", _ => "Win32 and DOS" });
                out.push(e);
            }
            5 | 6 => {
                let creating = o.redo_op == 5;
                // A new `$FILE_NAME` attribute carries the file's long name (not an event of its own, but it names
                // records that were first created with a short name).
                if creating {
                    if let Some(0x30) = attr_header(&o.redo).map(|h| h.0) {
                        let vo = u16::from_le_bytes([o.redo[0x14], o.redo[0x15]]) as usize;
                        if let Some(n) = o.redo.get(vo..).and_then(logfile::parse_name) {
                            let mut e = blank(o.lsn, o.transaction, "(name attribute)");
                            e.record = Some(target_record(o, g));
                            e.name = n.name;
                            e.namespace = Some(n.namespace);
                            out.push(e);
                        }
                    }
                }
                let data = if creating { &o.redo } else if !o.undo.is_empty() { &o.undo } else { &o.redo };
                let Some((ty, name)) = attr_header(data) else { continue };
                let (what, keep) = match (ty, name.as_str()) {
                    // WofCompressedData is Windows' own compression; names starting with $ are NTFS internals.
                    (0x80, n) if !n.is_empty() && n != "WofCompressedData" && !n.starts_with('$') => ("alternate data stream", true),
                    (0xC0, _) => ("reparse point", true),
                    (0x100, "$EFS") => ("encryption ($EFS)", true),
                    _ => ("", false),
                };
                if !keep {
                    continue;
                }
                let mut e = blank(o.lsn, o.transaction, if creating { "Special attribute created" } else { "Special attribute removed" });
                e.record = Some(target_record(o, g));
                e.detail = format!("{what}{}", if name.is_empty() { String::new() } else { format!(" \"{name}\"") });
                out.push(e);
            }
            _ => {}
        }
    }
    // Names. A record is often created with its short name and given the long one a moment later; a freed record's
    // name is what the log last knew of it before that point.
    let named: Vec<(u64, u64, u8, String)> = out.iter().filter(|e| !e.name.is_empty() && e.namespace.is_some() && e.usn.is_none()).filter_map(|e| e.record.map(|r| (r, e.lsn, e.namespace.unwrap_or(1), e.name.clone()))).collect();
    for e in out.iter_mut() {
        let Some(rec) = e.record else { continue };
        match e.action {
            "File record created" if e.namespace == Some(2) || e.name.is_empty() => {
                if let Some((_, _, _, long)) = named.iter().find(|(r, l, ns, _)| *r == rec && *l >= e.lsn && *ns != 2) {
                    if !e.name.is_empty() {
                        e.detail = format!("created as short name {}; {}", e.name, e.detail);
                    }
                    e.name = long.clone();
                    e.namespace = Some(1);
                }
            }
            "File record freed" => {
                if let Some((_, _, _, n)) = named.iter().rev().find(|(r, l, ns, _)| *r == rec && *l < e.lsn && *ns != 2) {
                    e.name = n.clone();
                    e.detail = "name as last seen in the log before this".into();
                }
            }
            _ => {}
        }
    }
    out.retain(|e| e.action != "(name attribute)");
    // Times for events that have none of their own: the nearest earlier USN record in the log, when the nearest
    // later one is within two minutes of it.
    let usn_times: Vec<(u64, i64)> = out.iter().filter(|e| e.usn.is_some()).filter_map(|e| e.time.map(|t| (e.lsn, t))).collect();
    for e in out.iter_mut().filter(|e| e.usn.is_none()) {
        let i = usn_times.partition_point(|(l, _)| *l <= e.lsn);
        if i > 0 && i < usn_times.len() {
            let (before, after) = (usn_times[i - 1].1, usn_times[i].1);
            if after >= before && after - before <= 120 {
                e.approx = Some(before);
                e.detail = if e.detail.is_empty() { String::new() } else { format!("{}; ", e.detail) } + &format!("between USN records of {} and {}", unix_text(before), unix_text(after));
            }
        }
    }
    out
}

fn windows_name(entries: &[Entry]) -> HashMap<u64, &Entry> {
    let mut m: HashMap<u64, &Entry> = HashMap::new();
    for e in entries {
        // Prefer a live entry; keep the first deleted one otherwise.
        match m.get(&e.record) {
            Some(old) if !old.deleted || e.deleted => {}
            _ => {
                m.insert(e.record, e);
            }
        }
    }
    m
}

fn time_or_dash(t: Option<i64>) -> String {
    t.map(unix_text).unwrap_or_default()
}

/// Rows for the Artifacts table. `entries` names records and folders the log mentions only by number.
pub fn rows(fs: &dyn FileSystem, entries: &[Entry], notes: &mut Vec<String>) -> Vec<Artifact> {
    let Some(log) = entries.iter().find(|e| !e.is_dir && !e.deleted && e.record == 2 && e.path.eq_ignore_ascii_case("$LogFile")) else { return Vec::new() };
    let mut data = Vec::new();
    if let Err(e) = fs.copy_to(log.record, &mut data) {
        notes.push(format!("$LogFile could not be read ({e})"));
        return Vec::new();
    }
    let lf = match logfile::parse(&data) {
        Ok(l) => l,
        Err(e) => {
            notes.push(format!("$LogFile: {e}"));
            return Vec::new();
        }
    };
    let mut geo = Geometry::default();
    if let Some(b) = entries.iter().find(|e| !e.is_dir && !e.deleted && e.record == 7 && e.path.eq_ignore_ascii_case("$Boot")) {
        let mut boot = Vec::new();
        if fs.copy_to(b.record, &mut boot).is_ok() {
            if let Some(g) = geometry_of(&boot) {
                geo = g;
            }
        }
    }
    let ev = events(&lf, &geo);
    notes.push(format!("$LogFile: {} log records read, {} events decoded", lf.ops.len(), ev.len()));
    to_rows(&ev, entries, &log.path)
}

pub(crate) fn to_rows(ev: &[Event], entries: &[Entry], source: &str) -> Vec<Artifact> {
    let by_record = windows_name(entries);
    // What the log itself learned about a record: its latest name.
    let mut known: HashMap<u64, String> = HashMap::new();
    for e in ev {
        if let (Some(r), false) = (e.record, e.name.is_empty()) {
            if e.action != "Name removed from folder" || !known.contains_key(&r) {
                known.insert(r, e.name.clone());
            }
        }
    }
    let folder_name = |rec: u64| -> String {
        match by_record.get(&rec) {
            Some(en) => en.path.clone(),
            None => known.get(&rec).cloned().map(|n| format!("(folder named {n})")).unwrap_or_else(|| format!("(record {rec})")),
        }
    };
    let mut out = Vec::new();
    for e in ev {
        let mut name = e.name.clone();
        let mut parts: Vec<String> = Vec::new();
        parts.push(format!("Action: {}", e.action));
        if let Some(r) = e.record {
            parts.push(format!("File record: {r}{}", e.seq.map(|s| format!(" (sequence {s})")).unwrap_or_default()));
            if name.is_empty() {
                // A freed record, or one the log gave no name for.
                if let Some(n) = known.get(&r) {
                    name = n.clone();
                    parts.push("Name from earlier in the log".into());
                } else if let Some(en) = by_record.get(&r) {
                    if en.deleted || e.action.starts_with("Special attribute") {
                        name = en.name.clone();
                        parts.push(format!("The record's entry in the file listing{}: {}", if en.deleted { " (deleted)" } else { "" }, en.path));
                    } else {
                        parts.push(format!("The record now holds {} (it may be a different file after reuse)", en.path));
                    }
                }
            }
        }
        if let Some((p, s)) = e.parent {
            parts.push(format!("Folder: {} (record {p}, sequence {s})", folder_name(p)));
        }
        if e.usn.is_none() {
            if e.times.iter().any(|t| t.is_some()) && e.action != "File record created" {
                parts.push(format!("Name times (created, modified, MFT changed, accessed): {}", e.times.iter().map(|t| time_or_dash(*t)).map(|s| if s.is_empty() { "-".to_string() } else { s }).collect::<Vec<_>>().join(", ")));
            }
            if let Some(s) = e.size {
                parts.push(format!("Size: {s}"));
            }
            if e.directory == Some(true) {
                parts.push("Folder".into());
            }
        }
        if !e.detail.is_empty() {
            parts.push(e.detail.clone());
        }
        parts.push(format!("LSN {}", e.lsn));
        let (time, note) = match e.time {
            Some(t) if e.usn.is_some() => (Some(t), "time of the USN record"),
            Some(t) => (Some(t), "creation time in the new file record"),
            None => match e.approx {
                Some(t) => (Some(t), "approximate: the earlier of two neighbouring USN records in the log (the log stamps no time of its own)"),
                None => (None, "the log has no time for this event"),
            },
        };
        out.push(Artifact {
            category: CAT.into(),
            name: if name.is_empty() { format!("(record {})", e.record.map(|r| r.to_string()).unwrap_or_default()) } else { name },
            detail: parts.join("; "),
            time,
            floating: false,
            time_note: note.into(),
            user: String::new(),
            source: format!("{source}#{}", e.lsn),
        });
    }
    out
}

/// Operation counts for a note or a summary.
pub fn op_counts(lf: &LogFile) -> Vec<(String, usize)> {
    let mut m: HashMap<&'static str, usize> = HashMap::new();
    for o in &lf.ops {
        *m.entry(op_name(o.redo_op)).or_default() += 1;
    }
    let mut v: Vec<(String, usize)> = m.into_iter().map(|(k, n)| (k.to_string(), n)).collect();
    v.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geometry_from_boot_sector() {
        let mut b = vec![0u8; 512];
        b[3..7].copy_from_slice(b"NTFS");
        b[0x0B] = 0x00;
        b[0x0C] = 0x02;
        b[0x0D] = 8;
        b[0x40] = 0xF6; // -10 -> 1024 bytes
        let g = geometry_of(&b).unwrap();
        assert_eq!((g.cluster_size, g.record_size), (4096, 1024));
        b[0x40] = 1;
        assert_eq!(geometry_of(&b).unwrap().record_size, 4096);
        assert!(geometry_of(&[0u8; 512]).is_none());
    }

    #[test]
    fn record_number_from_target() {
        let g = Geometry::default();
        let mut o = Op { lsn: 1, prev_lsn: 0, undo_next_lsn: 0, transaction: 0, record_type: 1, redo_op: 3, undo_op: 2, redo: vec![], undo: vec![], target_attribute: 0, record_offset: 0, attribute_offset: 0, cluster_index: 2, target_vcn: 5829, lcns: vec![], file_offset: 0 };
        assert_eq!(target_record(&o, &g), 23317); // seen in a real log: the new record's own header says 23317
        o.cluster_index = 0;
        o.target_vcn = 497;
        assert_eq!(target_record(&o, &g), 1988);
    }
}

#[cfg(test)]
mod real {
    use super::*;

    /// The laptop's `$LogFile` (`_work/logfile_corpus`, skipped when absent). The decode was checked against the case's
    /// change journal: 1,920 USN records found in the log equal the journal's record for the same USN in every field
    /// (the rest fall in gaps the image's journal has), and against the file listing (creation times of new file
    /// records 949 of 972).
    #[test]
    fn laptop_log() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../_work/logfile_corpus/laptop/$LogFile");
        let Ok(data) = std::fs::read(p) else { return };
        let lf = logfile::parse(&data).unwrap();
        assert_eq!((lf.ops.len(), lf.truncated, lf.seq_bits), (306_621, 0, 41));
        let ev = events(&lf, &Geometry::default());
        assert_eq!(ev.iter().filter(|e| e.action == "File record created").count(), 1488);
        let u = ev.iter().filter_map(|e| e.usn.as_ref()).find(|u| u.usn == 132_112_384).expect("USN record 132112384");
        assert_eq!((u.name.as_str(), u.file_record(), u.unix_time()), ("Local State~RF13f243.TMP", 2053, Some(1_573_592_568)));
        let created = ev.iter().find(|e| e.action == "File record created" && e.record == Some(23317) && e.seq == Some(10)).expect("record 23317 seq 10");
        assert_eq!(created.parent.map(|p| p.0), Some(90879));
    }
}
