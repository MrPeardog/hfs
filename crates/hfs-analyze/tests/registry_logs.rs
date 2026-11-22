//! Transaction-log replay against real hives exported by `_work/reg_corpus` (skipped if absent).
//!
//! In a cleanly closed hive every log entry is already in the hive (the hive's sequence number is the last
//! entry's plus one). So: damage the pages the newest entries wrote, set the hive's sequence numbers back to
//! the first of those entries, replay the logs, and the hive must come back byte for byte.

use std::path::PathBuf;

use hfs_analyze::registry::Hive;

fn corpus() -> Option<PathBuf> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../_work/reg_corpus");
    d.join("Windows/System32/config/SYSTEM").is_file().then_some(d)
}

fn u32at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

/// (sequence, [(page offset, length)]) of every entry of a modern log.
fn entries(log: &[u8]) -> Vec<(u32, Vec<(usize, usize)>)> {
    let mut out = Vec::new();
    let mut p = 512;
    while p + 40 <= log.len() && &log[p..p + 4] == b"HvLE" {
        let size = u32at(log, p + 4) as usize;
        let seq = u32at(log, p + 12);
        let n = u32at(log, p + 20) as usize;
        out.push((seq, (0..n).map(|i| (u32at(log, p + 40 + i * 8) as usize, u32at(log, p + 44 + i * 8) as usize)).collect()));
        p += size;
    }
    out
}

fn replay_roundtrip(rel: &str, newest: usize) {
    let Some(d) = corpus() else { return };
    let hive_path = d.join(rel);
    let original = std::fs::read(&hive_path).unwrap();
    let mut logs = Vec::new();
    for ext in ["LOG1", "LOG2"] {
        let mut p = hive_path.clone().into_os_string();
        p.push(format!(".{ext}"));
        if let Ok(b) = std::fs::read(PathBuf::from(p)) {
            if b.len() > 600 {
                logs.push(b);
            }
        }
    }
    let mut all: Vec<(u32, Vec<(usize, usize)>)> = logs.iter().flat_map(|l| entries(l)).collect();
    all.sort_by_key(|e| e.0);
    assert!(all.len() >= newest, "{rel}: only {} log entries", all.len());
    let want = all[all.len() - newest].0;
    assert_eq!(all.last().unwrap().0 + 1, u32at(&original, 4), "{rel}: hive sequence is not last entry + 1");

    let mut damaged = original.clone();
    let mut touched = 0;
    for (seq, pages) in &all {
        if *seq >= want {
            for (off, len) in pages {
                damaged[4096 + off..4096 + off + len].fill(0xEE);
                touched += 1;
            }
        }
    }
    damaged[4..8].copy_from_slice(&(want + 1).to_le_bytes());
    damaged[8..12].copy_from_slice(&want.to_le_bytes());
    assert_ne!(damaged[4096..], original[4096..], "{rel}: damage changed nothing");

    let mut hive = Hive::parse(damaged).unwrap();
    assert!(hive.notes.iter().any(|n| n.contains("not cleanly closed")), "{:?}", hive.notes);
    let refs: Vec<&[u8]> = logs.iter().map(|l| l.as_slice()).collect();
    let applied = hive.apply_logs(&refs);
    assert!(applied >= touched / 2 && applied > 0, "{rel}: applied {applied} pages, damaged {touched}");
    assert!(hive.bytes()[4096..original.len()] == original[4096..], "{rel}: hive differs from the original after replay");
    assert_eq!((hive.seq1, hive.seq2), (all.last().unwrap().0 + 1, all.last().unwrap().0 + 1));
    assert!(!hive.notes.iter().any(|n| n.contains("not cleanly closed")));
    assert!(hive.root().subkey_count() > 0, "{rel}: no subkeys after replay");
}

#[test]
fn replay_restores_real_hives_exactly() {
    replay_roundtrip("Windows/System32/config/SYSTEM", 3); // two logs: entries from both are needed
    replay_roundtrip("Windows/System32/config/SOFTWARE", 4);
    replay_roundtrip("Windows/System32/config/DEFAULT", 2);
    replay_roundtrip("Users/admin/NTUSER.DAT", 2);
    replay_roundtrip("Windows/appcompat/Programs/Amcache.hve", 3);
}

#[test]
fn clean_hives_are_not_changed_by_their_logs() {
    let Some(d) = corpus() else { return };
    let p = d.join("Windows/System32/config/SYSTEM");
    let original = std::fs::read(&p).unwrap();
    let l1 = std::fs::read(d.join("Windows/System32/config/SYSTEM.LOG1")).unwrap();
    let l2 = std::fs::read(d.join("Windows/System32/config/SYSTEM.LOG2")).unwrap();
    let mut h = Hive::parse(original.clone()).unwrap();
    assert_eq!(h.apply_logs(&[&l1, &l2]), 0);
    assert!(h.bytes() == &original[..]);
}

/// Key and value counts of the real hives, as read by python-registry (an independent reader; see
/// `_work/reg_corpus/compare_hives.py` for the full comparison of every key, value, type and byte).
#[test]
fn real_hive_counts_match_the_independent_reader() {
    let Some(d) = corpus() else { return };
    let cases = [
        ("Windows/System32/config/SYSTEM", 33202usize, 74675usize),
        ("Windows/System32/config/SOFTWARE", 233318, 385754),
        ("Windows/System32/config/SAM", 80, 98),
        ("Windows/System32/config/SECURITY", 107, 116),
        ("Windows/System32/config/DEFAULT", 413, 1160),
        ("Users/admin/NTUSER.DAT", 2713, 3921),
        ("Users/admin/AppData/Local/Microsoft/Windows/UsrClass.dat", 5422, 11044),
        ("Windows/appcompat/Programs/Amcache.hve", 378, 9082),
    ];
    for (rel, keys, values) in cases {
        let h = Hive::parse(std::fs::read(d.join(rel)).unwrap()).unwrap();
        let (mut k, mut v) = (0, 0);
        hfs_analyze::registry::walk(h.root(), "", &mut |_, key| {
            k += 1;
            v += key.values().len();
        });
        assert_eq!((k, v), (keys, values), "{rel}");
    }
}
