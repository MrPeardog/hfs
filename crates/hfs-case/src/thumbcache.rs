//! Thumbnail caches of a volume as Artifacts rows (`hfs_analyze::thumbcache`): one row per identifier per user, with
//! the sizes Explorer cached it at and, as a picture, the largest one.
//!
//! What an identifier says:
//! - A hash (`e892fa7f558be8fe`): Windows' `ThumbnailCacheId`. It follows the file's identity and modified time, not
//!   its path, and cannot be computed from a file here, so the row does not name a file.
//! - `?<volume serial>?<file reference>`: written for some items (program assets, for example). It names the file
//!   exactly: the volume serial (checked against this volume's `$Boot`) and the MFT record and sequence number
//!   (checked against the file listing). A matching sequence gives the file's path; a different one means the
//!   record was freed and reused since (the file was deleted).
//! - `::{GUID}`: a shell folder (the Recycle Bin, for example).

use std::collections::HashMap;

use hfs_analyze::regviews::Artifact;
use hfs_analyze::shellitem::known_folder;
use hfs_analyze::thumbcache::{label_from_name, parse, Entry as Thumb, ImageKind};
use hfs_fs::{Entry, FileSystem};

/// The picture kept with a row.
#[derive(Debug, Clone)]
pub struct Picture {
    pub kind: &'static str,
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
}

/// The low 32 bits of an NTFS volume's serial number, from its `$Boot` record (what shortcuts and thumbnail
/// identifiers call the volume serial).
fn ntfs_serial(fs: &dyn FileSystem) -> Option<u32> {
    if fs.kind() != "NTFS" {
        return None;
    }
    let mut boot = Vec::new();
    fs.copy_to(7, &mut boot).ok()?;
    boot.get(0x48..0x4C).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
}

/// `?eadf4e9e?1000000006325` -> (serial, sequence, record).
fn file_ref(identifier: &str) -> Option<(u32, u16, u64)> {
    let rest = identifier.strip_prefix('?')?;
    let (serial, reference) = rest.split_once('?')?;
    let serial = u32::from_str_radix(serial, 16).ok()?;
    let reference = u64::from_str_radix(reference, 16).ok()?;
    Some((serial, (reference >> 48) as u16, reference & 0xFFFF_FFFF_FFFF))
}

struct Item {
    label: String,
    entry: Thumb,
    /// Where the entry is: the cache file's path in the volume.
    path: String,
    deleted: bool,
}

pub(crate) fn rows(fs: &dyn FileSystem, entries: &[Entry], notes: &mut Vec<String>) -> Vec<(Artifact, Option<Picture>)> {
    // The cache files, by user.
    let mut caches: Vec<(&Entry, String)> = Vec::new();
    for e in entries.iter().filter(|e| !e.is_dir) {
        let lc = e.path.to_lowercase();
        if !lc.contains("/appdata/local/microsoft/windows/explorer/") || label_from_name(&e.name).is_none() {
            continue;
        }
        let mut parts = e.path.split('/');
        let user = match parts.next() {
            Some(p) if p.eq_ignore_ascii_case("users") || p.eq_ignore_ascii_case("documents and settings") => parts.next().unwrap_or("").to_string(),
            _ => String::new(),
        };
        caches.push((e, user));
    }
    if caches.is_empty() {
        return Vec::new();
    }
    let serial = ntfs_serial(fs);
    let by_record: HashMap<u64, &Entry> = entries.iter().filter(|e| !e.deleted).map(|e| (e.record, e)).collect();

    // identifier (lower case) -> items, per user, in cache-size order.
    let mut groups: Vec<((String, String), Vec<Item>)> = Vec::new();
    let mut files: HashMap<String, Vec<u8>> = HashMap::new();
    for (e, user) in &caches {
        let mut data = Vec::new();
        if let Err(err) = fs.copy_to(e.record, &mut data) {
            notes.push(format!("{}: could not be read ({err})", e.path));
            continue;
        }
        let cache = match parse(&data) {
            Ok(c) => c,
            Err(why) => {
                // A cache that is only the 24-byte header is an empty cache, not a problem.
                if data.len() > 24 {
                    notes.push(format!("{}: not read ({why})", e.path));
                }
                continue;
            }
        };
        for n in &cache.notes {
            notes.push(format!("{}: {n}", e.path));
        }
        let label = label_from_name(&e.name).unwrap_or_default();
        for t in &cache.entries {
            let key = (user.clone(), t.identifier.to_lowercase());
            let item = Item { label: label.clone(), entry: t.clone(), path: e.path.clone(), deleted: e.deleted };
            match groups.iter_mut().find(|(k, _)| *k == key) {
                Some((_, v)) => v.push(item),
                None => groups.push((key, vec![item])),
            }
        }
        files.insert(e.path.clone(), data);
    }

    let size_order = |l: &str| ["16", "32", "48", "96", "256", "768", "1280", "1920", "2560"].iter().position(|x| *x == l).unwrap_or(99);
    let mut out = Vec::new();
    for ((user, _), mut items) in groups {
        items.sort_by_key(|i| size_order(&i.label));
        let ident = items[0].entry.identifier.clone();
        // The biggest picture.
        let best = items.iter().filter(|i| i.entry.kind.is_some_and(|k| k != ImageKind::Unknown)).max_by_key(|i| i.entry.width as u64 * i.entry.height as u64);
        let mut parts = Vec::new();
        let mut name = ident.clone();
        if let Some((vol, seq, record)) = file_ref(&ident) {
            parts.push(format!("Identifier names volume serial {:04X}-{:04X}, MFT record {record}, sequence {seq}", vol >> 16, vol & 0xFFFF));
            match (serial, by_record.get(&record)) {
                (Some(s), _) if s != vol => parts.push(format!("This volume's serial is {:04X}-{:04X}: the file was on another volume", s >> 16, s & 0xFFFF)),
                (None, _) => parts.push("This volume's serial could not be read to check it".into()),
                (Some(_), Some(f)) if f.seq == seq => {
                    name = f.path.clone();
                    parts.push("Source file (exact: volume serial, record and sequence agree)".into());
                }
                (Some(_), Some(f)) => parts.push(format!("Record {record} now holds {} with sequence {} (not {seq}): the file was deleted and its record reused", f.path, f.seq)),
                (Some(_), None) => parts.push(format!("Record {record} is not a live file in this volume: the file is deleted")),
            }
        } else if ident.starts_with("::") {
            let guid = ident.trim_start_matches(':');
            if let Some(n) = known_folder(&guid.to_uppercase()) {
                parts.push(format!("Shell folder: {n}"));
            }
        } else {
            parts.push("Hash identifier (Windows' ThumbnailCacheId: follows the file's identity and modified time; it does not name the file)".into());
        }
        let sizes: Vec<String> = items
            .iter()
            .map(|i| match i.entry.kind {
                Some(k) => format!("{} {}x{} {} ({} bytes)", i.label, i.entry.width, i.entry.height, k.name(), i.entry.data_len),
                None => format!("{} no picture", i.label),
            })
            .collect();
        parts.push(format!("Cached at: {}", sizes.join(", ")));
        if best.is_none() {
            parts.push("No picture stored (a placeholder: Explorer looked at the file and kept no thumbnail)".into());
        }
        if items.iter().any(|i| i.deleted) {
            parts.push("A cache file holding it was deleted (recovered from its record)".into());
        }
        let source_item = best.unwrap_or(&items[0]);
        let picture = best.map(|b| Picture { kind: b.entry.kind.unwrap().ext(), width: b.entry.width, height: b.entry.height, data: b.entry.data(&files[&b.path]).to_vec() });
        out.push((
            Artifact {
                category: "Thumbnail cache".into(),
                name,
                detail: parts.join("; "),
                time: None,
                floating: false,
                time_note: String::new(),
                user,
                source: format!("{}@{}", source_item.path, source_item.entry.offset),
            },
            picture,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::path::PathBuf;

    /// A volume that says it is NTFS: record 7 is a boot sector with the given serial, the others are files.
    struct Mem {
        serial: u32,
        files: Vec<(u64, Vec<u8>)>,
    }
    impl FileSystem for Mem {
        fn kind(&self) -> &'static str {
            "NTFS"
        }
        fn root_id(&self) -> u64 {
            5
        }
        fn entries(&self) -> io::Result<Vec<Entry>> {
            Ok(Vec::new())
        }
        fn cluster_size(&self) -> u64 {
            4096
        }
        fn unallocated(&self) -> io::Result<Vec<hfs_fs::Extent>> {
            Ok(Vec::new())
        }
        fn copy_to(&self, id: u64, out: &mut dyn io::Write) -> io::Result<u64> {
            if id == 7 {
                let mut b = vec![0u8; 512];
                b[0x48..0x4C].copy_from_slice(&self.serial.to_le_bytes());
                return out.write_all(&b).map(|_| 512);
            }
            match self.files.iter().find(|(r, _)| *r == id) {
                Some((_, d)) => out.write_all(d).map(|_| d.len() as u64),
                None => Err(io::Error::new(io::ErrorKind::NotFound, "no such record")),
            }
        }
    }

    fn entry(record: u64, seq: u16, path: &str, deleted: bool) -> Entry {
        Entry { record, seq, parent: 5, parent_seq: 0, name: path.rsplit('/').next().unwrap().to_string(), path: path.to_string(), is_dir: false, deleted, size: 1, created: None, modified: None, accessed: None, mft_modified: None, floating: Default::default(), streams: Vec::new() }
    }

    #[test]
    fn file_references_in_identifiers() {
        assert_eq!(file_ref("?eadf4e9e?1000000006325"), Some((0xEADF_4E9E, 1, 0x6325)));
        assert_eq!(file_ref("?eadf4e9e?2000000016a30"), Some((0xEADF_4E9E, 2, 0x16a30)));
        assert_eq!(file_ref("e892fa7f558be8fe"), None);
        assert_eq!(file_ref("?nothex?1"), None);
        assert_eq!(file_ref("?1?"), None);
    }

    /// The laptop's caches: a hash identifier names no file; `?serial?reference` identifiers name the file when the
    /// volume serial, record and sequence agree, and say what is different when they do not.
    #[test]
    fn identifiers_are_linked_to_files_only_when_everything_agrees() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../_work/thumbcache_corpus/laptop");
        if !base.join("thumbcache_256.db").is_file() {
            return;
        }
        let dir = "Users/AntiRenzik/AppData/Local/Microsoft/Windows/Explorer";
        let photos = "Program Files/WindowsApps/Microsoft.Windows.Photos_2019.19071.17920.0_x64__8wekyb3d8bbwe/Assets/PhotosLogoExtensions.targetsize-256.png";
        let entries = vec![
            entry(1, 1, &format!("{dir}/thumbcache_256.db"), false),
            entry(2, 1, &format!("{dir}/thumbcache_32.db"), false),
            entry(0x6325, 1, photos, false),
            // Record 0x6323 (a 20x20 logo) was reused: its sequence is not the one in the identifier.
            entry(0x6323, 9, "Users/AntiRenzik/Pictures/new.png", false),
            // Record 92720 (Profilepic.png) is not live any more.
            entry(92720, 2, "Users/AntiRenzik/Downloads/Profilepic.png", true),
            entry(8, 1, &format!("{dir}/thumbcache_idx.db"), false),
        ];
        let files = vec![(1, std::fs::read(base.join("thumbcache_256.db")).unwrap()), (2, std::fs::read(base.join("thumbcache_32.db")).unwrap())];
        let mut notes = Vec::new();
        let rows = rows(&Mem { serial: 0xEADF_4E9E, files: files.clone() }, &entries, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        let by = |n: &str| rows.iter().find(|(a, _)| a.name == n).unwrap_or_else(|| panic!("no row {n}"));

        let (exact, pic) = by(photos);
        assert!(exact.detail.contains("Source file (exact") && exact.detail.contains("256 256x256 PNG (6695 bytes)"), "{}", exact.detail);
        let pic = pic.as_ref().unwrap();
        assert_eq!((pic.kind, pic.width, pic.height), ("png", 256, 256));
        assert!(pic.data.starts_with(&[0x89, b'P', b'N', b'G']));
        assert_eq!(exact.user, "AntiRenzik");

        let (reused, _) = by("?eadf4e9e?1000000006323");
        assert!(reused.detail.contains("now holds Users/AntiRenzik/Pictures/new.png with sequence 9 (not 1)"), "{}", reused.detail);
        let (gone, _) = by("?eadf4e9e?2000000016a30");
        assert!(gone.detail.contains("Record 92720 is not a live file in this volume: the file is deleted"), "{}", gone.detail);

        // A hash names no file; a placeholder says it kept no picture; the Recycle Bin is named as a shell folder.
        let (hash, hpic) = by("8feb428de345b741");
        assert!(hash.detail.contains("does not name the file") && hpic.is_some(), "{}", hash.detail);
        assert!(rows.iter().any(|(a, p)| a.detail.contains("No picture stored") && p.is_none()));
        assert!(rows.iter().any(|(a, _)| a.name == "::{645FF040-5081-101B-9F08-00AA002F954E}" && a.detail.contains("Shell folder: Recycle Bin")));
        assert!(rows.iter().all(|(a, _)| a.category == "Thumbnail cache" && a.time.is_none()));

        // The same caches on a volume with another serial: the identifier is about a different volume.
        let rows = rows_for(&Mem { serial: 0x1111_2222, files }, &entries);
        let (other, _) = rows.iter().find(|(a, _)| a.name == "?eadf4e9e?1000000006325").unwrap();
        assert!(other.detail.contains("This volume's serial is 1111-2222: the file was on another volume"), "{}", other.detail);
    }

    fn rows_for(fs: &Mem, entries: &[Entry]) -> Vec<(Artifact, Option<Picture>)> {
        rows(fs, entries, &mut Vec::new())
    }
}
