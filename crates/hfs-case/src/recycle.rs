//! Recycle Bin pairing: `$Recycle.Bin\<SID>\$I<name>` (what was deleted, when, from where) joined to its
//! `$R<name>` (the deleted data itself), as `Recycle Bin` rows for the Artifacts tab.
//!
//! The file listing of the volume already holds deleted records, so a bin that was emptied still shows its
//! `$I`/`$R` records as deleted; those are reported as "emptied" (a deleted `$I` is read when its data is still
//! there). A `$R` with no `$I` at all is reported too, with the original path unknown.

use std::collections::{BTreeMap, HashMap};

use hfs_analyze::recyclebin::parse_i;
use hfs_analyze::regviews::{unix_text, user_of, Artifact};
use hfs_fs::{Entry, FileSystem};

#[derive(Default)]
struct Pair<'a> {
    i: Vec<&'a Entry>,
    r: Vec<&'a Entry>,
}

fn kb(n: u64) -> String {
    format!("{n} bytes")
}

pub(crate) fn rows(fs: &dyn FileSystem, entries: &[Entry], profiles: &[(String, String)], notes: &mut Vec<String>) -> Vec<Artifact> {
    // (sid, rest of the name after `$I` / `$R`) -> the entries, live and deleted.
    let mut pairs: BTreeMap<(String, String), (String, Pair)> = BTreeMap::new();
    for e in entries {
        let parts: Vec<&str> = e.path.split('/').collect();
        if parts.len() != 3 || !parts[0].eq_ignore_ascii_case("$Recycle.Bin") {
            continue;
        }
        let leaf = parts[2];
        let (kind, rest) = match leaf.get(..2) {
            Some(p) if p.eq_ignore_ascii_case("$I") && !e.is_dir => ('i', &leaf[2..]),
            Some(p) if p.eq_ignore_ascii_case("$R") => ('r', &leaf[2..]),
            _ => continue,
        };
        let slot = pairs.entry((parts[1].to_lowercase(), rest.to_lowercase())).or_insert_with(|| (parts[1].to_string(), Pair::default()));
        if kind == 'i' {
            slot.1.i.push(e);
        } else {
            slot.1.r.push(e);
        }
    }
    if pairs.is_empty() {
        return Vec::new();
    }
    // Item counts under recycled folders, from the same listing.
    let mut under: HashMap<String, usize> = HashMap::new();
    for ((_, _), (sid, p)) in &pairs {
        for r in p.r.iter().filter(|r| r.is_dir) {
            let prefix = format!("{}/", r.path.to_lowercase());
            let n = entries.iter().filter(|e| !e.is_dir && e.deleted == r.deleted && e.path.to_lowercase().starts_with(&prefix)).count();
            under.insert(format!("{sid}/{}", r.path), n);
        }
    }

    let mut out = Vec::new();
    for (_, (sid, p)) in pairs {
        let user = user_of(&sid, profiles);
        // The data side: a live $R wins over deleted ones.
        let r = p.r.iter().find(|r| !r.deleted).or_else(|| p.r.first()).copied();
        let r_text = |r: &Entry| {
            let kind = if r.is_dir { format!("folder with {} file(s)", under.get(&format!("{sid}/{}", r.path)).copied().unwrap_or(0)) } else { format!("file of {}", kb(r.size)) };
            format!("{} ({kind}{})", r.name, if r.deleted { ", deleted record" } else { "" })
        };
        if p.i.is_empty() {
            let Some(r) = r else { continue };
            out.push(Artifact {
                category: "Recycle Bin".into(),
                name: format!("(original path unknown) {}", r.name),
                detail: format!("State: {} but no $I file for it (original path, size and deletion time unknown); $R: {}", if r.deleted { "deleted $R" } else { "$R present" }, r_text(r)),
                time: r.modified,
                floating: false,
                time_note: "$R last modified (not the deletion time)".into(),
                user,
                source: r.path.clone(),
            });
            continue;
        }
        for i in &p.i {
            let mut data = Vec::new();
            let read = fs.copy_to(i.record, &mut data);
            let info = match read {
                Ok(_) => parse_i(&data),
                Err(e) => Err(format!("could not be read ({e})")),
            };
            let state = match (i.deleted, r.map(|r| r.deleted)) {
                (false, Some(false)) => "In the Recycle Bin".to_string(),
                (false, Some(true)) => "$R was deleted (bin emptied or file purged); $I remains".to_string(),
                (false, None) => "No $R file found; $I remains".to_string(),
                (true, Some(false)) => "$I was deleted but $R is still present".to_string(),
                (true, _) => "Emptied: $I (and $R) deleted, records still in the file table".to_string(),
            };
            match info {
                Ok(inf) => {
                    let mut parts = vec![
                        format!("State: {state}"),
                        format!("Original size: {}", kb(inf.size)),
                        format!("Deleted: {}", inf.deleted.map(unix_text).unwrap_or_default()),
                        format!("Recycled as: {}", r.map(|r| r.name.as_str()).unwrap_or("(no $R)")),
                    ];
                    if let Some(r) = r {
                        parts.push(format!("$R: {}", r_text(r)));
                        if !r.is_dir && !r.deleted && r.size != inf.size {
                            parts.push(format!("size in bin differs from the $I size by {} bytes", (r.size as i128 - inf.size as i128).abs()));
                        }
                    }
                    parts.push(format!("$I version {}", inf.version));
                    out.push(Artifact { category: "Recycle Bin".into(), name: inf.path, detail: parts.join("; "), time: inf.deleted, floating: false, time_note: "deletion time (from $I)".into(), user: user.clone(), source: i.path.clone() });
                }
                Err(why) => {
                    notes.push(format!("{}: $I not read: {why}", i.path));
                    out.push(Artifact {
                        category: "Recycle Bin".into(),
                        name: format!("(unreadable $I) {}", i.name),
                        detail: format!("State: {state}; $I {why}; $I created {}; {}", i.created.map(unix_text).unwrap_or_default(), r.map(|r| format!("$R: {}", r_text(r))).unwrap_or_default()),
                        time: i.created,
                        floating: false,
                        time_note: "$I created (the deletion time, as a rule)".into(),
                        user: user.clone(),
                        source: i.path.clone(),
                    });
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    struct Mem(Vec<(u64, Vec<u8>)>);
    impl FileSystem for Mem {
        fn kind(&self) -> &'static str {
            "mem"
        }
        fn root_id(&self) -> u64 {
            0
        }
        fn entries(&self) -> io::Result<Vec<Entry>> {
            Ok(Vec::new())
        }
        fn cluster_size(&self) -> u64 {
            512
        }
        fn unallocated(&self) -> io::Result<Vec<hfs_fs::Extent>> {
            Ok(Vec::new())
        }
        fn copy_to(&self, id: u64, out: &mut dyn io::Write) -> io::Result<u64> {
            match self.0.iter().find(|(r, _)| *r == id) {
                Some((_, d)) => out.write_all(d).map(|_| d.len() as u64),
                None => Err(io::Error::new(io::ErrorKind::NotFound, "gone")),
            }
        }
    }

    fn entry(record: u64, path: &str, is_dir: bool, deleted: bool, size: u64) -> Entry {
        Entry {
            record,
            seq: 1,
            parent: 0,
            parent_seq: 0,
            name: path.rsplit('/').next().unwrap().to_string(),
            path: path.to_string(),
            is_dir,
            deleted,
            size,
            created: Some(1000 + record as i64),
            modified: Some(2000 + record as i64),
            accessed: None,
            mft_modified: None,
            floating: Default::default(),
            streams: Vec::new(),
        }
    }

    fn i_file(size: u64, unix: i64, path: &str) -> Vec<u8> {
        let mut v = 2u64.to_le_bytes().to_vec();
        v.extend(size.to_le_bytes());
        v.extend(((unix as u64 + 11_644_473_600) * 10_000_000).to_le_bytes());
        v.extend(((path.encode_utf16().count() + 1) as u32).to_le_bytes());
        v.extend(path.encode_utf16().chain(std::iter::once(0)).flat_map(|c| c.to_le_bytes()));
        v
    }

    #[test]
    fn pairs_folders_emptied_orphans_and_junk() {
        let sid = "$Recycle.Bin/S-1-5-21-1-2-3-1001";
        let fs = Mem(vec![
            (10, i_file(17, 1_572_993_340, "C:\\Users\\a\\Desktop\\note.txt")),
            (12, i_file(5000, 1_573_590_103, "C:\\Users\\a\\Downloads\\takeout")),
            (14, i_file(9, 1_573_590_200, "C:\\Users\\a\\gone.bin")),
            (16, b"not an I file at all, just text bytes....".to_vec()),
        ]);
        let entries = vec![
            entry(1, &format!("{sid}"), true, false, 0),
            entry(10, &format!("{sid}/$IAAA.txt"), false, false, 100),
            entry(11, &format!("{sid}/$RAAA.txt"), false, false, 17),
            // A recycled folder with two files inside.
            entry(12, &format!("{sid}/$IBBB"), false, false, 100),
            entry(13, &format!("{sid}/$RBBB"), true, false, 0),
            entry(30, &format!("{sid}/$RBBB/a.txt"), false, false, 1),
            entry(31, &format!("{sid}/$RBBB/b.txt"), false, false, 2),
            // An emptied bin: both records deleted, the $I data still readable.
            entry(14, &format!("{sid}/$ICCC.bin"), false, true, 100),
            entry(15, &format!("{sid}/$RCCC.bin"), false, true, 9),
            // A $R with no $I, and a $I that is not one.
            entry(17, &format!("{sid}/$RDDD.dat"), false, false, 77),
            entry(16, &format!("{sid}/$IEEE.dat"), false, false, 41),
            // Not part of any bin.
            entry(40, "Users/a/$Inotabin.txt", false, false, 5),
            entry(41, &format!("{sid}/desktop.ini"), false, false, 129),
        ];
        let mut notes = Vec::new();
        let rows = rows(&fs, &entries, &[("S-1-5-21-1-2-3-1001".into(), "alice".into())], &mut notes);
        assert_eq!(rows.len(), 5, "{rows:#?}");
        let by = |n: &str| rows.iter().find(|r| r.name.contains(n)).unwrap_or_else(|| panic!("no row {n}"));

        let a = by("note.txt");
        assert_eq!(a.time, Some(1_572_993_340));
        assert_eq!(a.user, "alice (S-1-5-21-1-2-3-1001)");
        assert!(a.detail.contains("State: In the Recycle Bin") && a.detail.contains("Original size: 17 bytes") && a.detail.contains("Recycled as: $RAAA.txt"), "{}", a.detail);
        assert!(!a.detail.contains("differs"));

        let b = by("takeout");
        assert!(b.detail.contains("folder with 2 file(s)"), "{}", b.detail);

        let c = by("gone.bin");
        assert!(c.detail.contains("Emptied") && c.time == Some(1_573_590_200), "{}", c.detail);

        let d = by("(original path unknown)");
        assert!(d.name.ends_with("$RDDD.dat") && d.detail.contains("no $I file"));

        let e = by("(unreadable $I)");
        assert!(e.detail.contains("unknown $I version") && e.time == Some(1000 + 16), "{}", e.detail);
        assert_eq!(notes.len(), 1);
    }

    #[test]
    fn a_size_that_changed_in_the_bin_is_flagged() {
        let sid = "$Recycle.Bin/S-1-5-18";
        let fs = Mem(vec![(1, i_file(100, 1_600_000_000, "C:\\x.bin"))]);
        let entries = vec![entry(1, &format!("{sid}/$IZZZ.bin"), false, false, 80), entry(2, &format!("{sid}/$RZZZ.bin"), false, false, 90)];
        let r = rows(&fs, &entries, &[], &mut Vec::new());
        assert_eq!(r.len(), 1);
        assert!(r[0].detail.contains("differs from the $I size by 10 bytes"), "{}", r[0].detail);
    }
}
