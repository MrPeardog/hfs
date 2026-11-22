//! `$STANDARD_INFORMATION` against `$FILE_NAME` time stamps of NTFS files (timestomp candidates).
//!
//! Windows sets both sets of times when a file is created, but only a program using the file-time API can change the
//! `$STANDARD_INFORMATION` set afterwards; the `$FILE_NAME` set follows only creation, rename and move. Two
//! observations are worth a look:
//!   * the file's creation time is more than 2 seconds EARLIER than its name's creation time (set back), and
//!   * the creation and modification times have no fractional second at all (7 zero digits), which a real clock
//!     almost never gives but several tools do, while the name's time has one.
//! Together they are a **Strong** candidate; the first alone is **Weak** (it also happens legitimately when a file was
//! copied or moved from another volume with its times kept, extracted from an archive, or installed from an image).
//! Both are pointers for the examiner, never proof.

use std::collections::HashMap;

use hfs_fs::NameTimes;

use crate::ops::{open_image, pick_volume};
use crate::{other, Case, Error, Result};

const TICKS_PER_SEC: u64 = 10_000_000;
/// Creation times closer than this to the name's time are treated as equal (2 s).
const SLACK: u64 = 2 * TICKS_PER_SEC;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Class {
    Strong,
    /// The strong signs, but 3 or more such files had their names created in the same second: an installer or an archive wrote them in one go.
    Batch,
    Weak,
}

/// Files that share the same created time and the same name-creation second are one batch.
const BATCH: usize = 3;

#[derive(Debug, Clone)]
pub struct Candidate {
    pub path: String,
    pub record: u64,
    pub deleted: bool,
    pub class: Class,
    pub reason: String,
    /// Unix time of the name's creation (for sorting and the local-time column).
    pub fn_created_unix: Option<i64>,
    /// Times as UTC text with 100 ns resolution: SI created, FN created, SI modified, FN modified.
    pub si_created: String,
    pub fn_created: String,
    pub si_modified: String,
    pub fn_modified: String,
}

fn rank(c: &Class) -> u8 {
    match c {
        Class::Strong => 0,
        Class::Batch => 1,
        Class::Weak => 2,
    }
}

fn frac(t: u64) -> u64 {
    t % TICKS_PER_SEC
}

/// UTC text of a FILETIME with 7 fractional digits (empty for 0).
pub fn filetime_text(ft: u64) -> String {
    match hfs_fs::time::filetime_to_unix(ft) {
        Some(secs) => format!("{}.{:07}", hfs_fs::time::format_utc(secs), frac(ft)),
        None => String::new(),
    }
}

/// Judge one record. `None` when nothing stands out.
pub fn judge(t: &NameTimes) -> Option<(Class, String)> {
    let (si, f) = (&t.si, &t.fname);
    if si[0] == 0 || f[0] == 0 {
        return None;
    }
    let set_back = si[0] + SLACK < f[0];
    let no_fraction = frac(si[0]) == 0 && frac(si[1]) == 0 && frac(f[0]) != 0;
    match (set_back, no_fraction) {
        (true, true) => Some((Class::Strong, "created time earlier than the name's creation, and created/modified times have no fractional second while the name's time has one".into())),
        (true, false) => Some((Class::Weak, "created time earlier than the name's creation (also normal for copied, moved or extracted files)".into())),
        _ => None,
    }
}

/// Read both time sets of the NTFS volume `(evidence, partition)` and list the candidates, strongest first.
/// The volume's file listing must be loaded (paths come from it).
pub fn analyze(case: &Case, evidence_id: i64, part: Option<usize>) -> Result<Vec<Candidate>> {
    let row = case.evidence_by_id(evidence_id)?;
    let vol = pick_volume(case, evidence_id, part)?;
    let ev = open_image(&row)?;
    let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
    let fs = ev.mount(partition)?;
    if fs.kind() != "NTFS" {
        return other(format!("this volume is {}: only NTFS keeps two sets of time stamps", fs.kind()));
    }
    let times = fs.name_times()?;
    // record -> (seq, path) from the case's listing
    let mut paths: HashMap<u64, (u16, String)> = HashMap::new();
    {
        let mut st = case.conn.prepare("SELECT record, seq, path FROM files WHERE volume_id = ?")?;
        let rows = st.query_map([vol.id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u16, r.get::<_, String>(2)?)))?;
        for r in rows {
            let (rec, seq, path) = r?;
            paths.insert(rec, (seq, path));
        }
    }
    // Strong-looking files per second in which their names were created: an installer or an extraction writes many at once.
    let mut shared: HashMap<u64, usize> = HashMap::new();
    for t in &times {
        if matches!(judge(t), Some((Class::Strong, _))) {
            *shared.entry(t.fname[0] / TICKS_PER_SEC).or_default() += 1;
        }
    }
    let mut out = Vec::new();
    for t in &times {
        let Some((mut class, mut reason)) = judge(t) else { continue };
        if class == Class::Strong {
            let n = shared[&(t.fname[0] / TICKS_PER_SEC)];
            if n >= BATCH {
                class = Class::Batch;
                reason = format!("{reason}; {n} files with these signs had their names created in the same second (an installer or archive extraction)");
            }
        }
        let path = match paths.get(&t.record) {
            Some((seq, p)) if *seq == t.seq => p.clone(),
            _ => format!("(record {} not in the file listing)", t.record),
        };
        out.push(Candidate {
            path,
            record: t.record,
            deleted: t.deleted,
            class,
            reason,
            fn_created_unix: hfs_fs::time::filetime_to_unix(t.fname[0]),
            si_created: filetime_text(t.si[0]),
            fn_created: filetime_text(t.fname[0]),
            si_modified: filetime_text(t.si[1]),
            fn_modified: filetime_text(t.fname[1]),
        });
    }
    out.sort_by(|a, b| rank(&a.class).cmp(&rank(&b.class)).then_with(|| a.path.cmp(&b.path)));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = TICKS_PER_SEC;
    const BASE: u64 = 132_000_000_000 * S / 1000 * 1000; // an arbitrary whole-second FILETIME

    fn nt(si: [u64; 4], f: [u64; 4]) -> NameTimes {
        NameTimes { record: 1, seq: 1, deleted: false, si, fname: f }
    }

    #[test]
    fn equal_times_are_not_flagged() {
        let t = BASE + 1234567;
        assert!(judge(&nt([t; 4], [t; 4])).is_none());
    }

    #[test]
    fn set_back_with_zero_fraction_is_strong() {
        let name = BASE + 100 * S + 7654321;
        let si = BASE; // 100 s earlier, whole second
        let (c, _) = judge(&nt([si, si, si, si], [name; 4])).unwrap();
        assert_eq!(c, Class::Strong);
    }

    #[test]
    fn set_back_with_a_real_fraction_is_weak() {
        let name = BASE + 100 * S + 7654321;
        let si = BASE + 4_000_001;
        let (c, _) = judge(&nt([si, si, si, si], [name; 4])).unwrap();
        assert_eq!(c, Class::Weak);
    }

    #[test]
    fn a_small_difference_is_ignored_and_a_later_si_is_normal() {
        let name = BASE + 7654321;
        assert!(judge(&nt([name - S, name, name, name], [name; 4])).is_none());
        assert!(judge(&nt([name + 500 * S, name, name, name], [name; 4])).is_none());
    }

    #[test]
    fn whole_second_times_alone_are_not_flagged() {
        // Unset sub-seconds without a set-back: FAT-converted or imported files look like this.
        assert!(judge(&nt([BASE, BASE, BASE, BASE], [BASE + 5; 4])).is_none());
    }

    #[test]
    fn times_print_with_seven_digits() {
        let s = filetime_text(116_444_736_000_000_000 + 12_345_678);
        assert_eq!(s, "1970-01-01 00:00:01.2345678");
    }
}
