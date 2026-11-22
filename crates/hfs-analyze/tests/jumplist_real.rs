//! Jump Lists and shortcuts of the laptop image (`_work/jumplist_corpus/laptop`, exported from the image; skipped if
//! absent). What is asserted was checked against independent evidence: every DestList entry's path equals the path
//! inside its own embedded shortcut; the volume serial EADF-4E9E is the low half of the NTFS serial in the laptop's
//! `$Boot` (18EADF76EADF4E9E); the DestList times equal the Recent shortcut file times to the second; the pin
//! count in the header equals the number of pinned entries.

use std::path::PathBuf;

use hfs_analyze::jumplist::{parse_automatic, parse_custom};
use hfs_analyze::lnk;

fn recent() -> Option<PathBuf> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../_work/jumplist_corpus/laptop/Users/AntiRenzik/AppData/Roaming/Microsoft/Windows/Recent");
    d.join("AutomaticDestinations").is_dir().then_some(d)
}

fn auto(id: &str) -> hfs_analyze::jumplist::AutoList {
    let p = recent().unwrap().join("AutomaticDestinations").join(format!("{id}.automaticDestinations-ms"));
    parse_automatic(&std::fs::read(p).unwrap()).unwrap()
}

#[test]
fn notepad_list_items_order_counts_and_volumes() {
    if recent().is_none() {
        return;
    }
    let l = auto("9b9cdc69c1c24e2b");
    assert_eq!(l.version, Some(4));
    assert!(l.notes.is_empty(), "{:?}", l.notes);
    let paths: Vec<&str> = l.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, vec!["C:\\Users\\AntiRenzik\\Desktop\\VCPW.txt", "E:\\HOWTO.txt", "E:\\Playlists.txt", "Z:\\MANIFESTO.txt", "C:\\Users\\AntiRenzik\\Desktop\\PW.jpg.txt", "Z:\\ImportantFile.txt.txt"]);
    assert_eq!(l.entries.iter().map(|e| e.entry_id).collect::<Vec<_>>(), vec![6, 5, 4, 3, 2, 1]);
    let vcpw = &l.entries[0];
    assert_eq!(vcpw.last_access, Some(1_572_993_325));
    assert_eq!((vcpw.host.as_str(), vcpw.mac.as_str()), ("desktop-jei7853", "ac:bc:32:97:6b:4e"));
    assert_eq!(l.entries[5].access_count, 3);
    // The shortcut inside says the same file, on the laptop's own volume (serial = low half of the NTFS serial).
    let k = vcpw.lnk.as_ref().unwrap();
    assert_eq!((k.volume_serial, k.drive_type), (Some(0xEADF_4E9E), Some(3)));
    assert_eq!((k.target_created, k.target_written), (Some(1_572_993_319), Some(1_572_993_319)));
    // Files on the two USB sticks carry the sticks' own volume labels and serials.
    let howto = l.entries[1].lnk.as_ref().unwrap();
    assert_eq!((howto.volume_label.as_str(), howto.volume_serial, howto.drive_type), ("SUPERSECURE", Some(0x52FC_EE23), Some(2)));
}

#[test]
fn every_destlist_path_equals_its_shortcut_and_pins_add_up() {
    let Some(dir) = recent() else { return };
    let mut items = 0;
    for f in std::fs::read_dir(dir.join("AutomaticDestinations")).unwrap() {
        let f = f.unwrap().path();
        let l = parse_automatic(&std::fs::read(&f).unwrap()).unwrap();
        for e in l.entries.iter().filter(|e| e.in_destlist) {
            items += 1;
            let k = e.lnk.as_ref().unwrap_or_else(|| panic!("{f:?} item {:x}: {:?}", e.entry_id, e.lnk_error));
            // Folders pinned by Explorer are `knownfolder:{GUID}` here and a real path in the shortcut; URLs and
            // `ms-settings:` items are web-style shell items the item parser does not decode.
            let special = e.path.starts_with("knownfolder:") || !e.path.contains(":\\");
            if !special {
                assert!(k.target_path.eq_ignore_ascii_case(&e.path), "{f:?}: {} vs {}", e.path, k.target_path);
            }
        }
        assert_eq!(l.entries.iter().filter(|e| e.pin.is_some()).count() as u32, l.pinned_count, "{f:?}");
    }
    assert_eq!(items, 36, "DestList items in the laptop corpus");
    let explorer = auto("f01b4d95cf55d32a");
    let mut pins: Vec<u32> = explorer.entries.iter().filter_map(|e| e.pin).collect();
    pins.sort();
    assert_eq!(pins, vec![0, 1, 2, 3]);
}

#[test]
fn custom_lists_and_recent_shortcuts() {
    let Some(dir) = recent() else { return };
    let chrome = std::fs::read(dir.join("CustomDestinations").join("d249d9ddd424b688.customDestinations-ms")).unwrap();
    assert!(!parse_custom(&chrome).is_empty());
    // A file that holds only the 24-byte header has no shortcuts.
    let empty = std::fs::read(dir.join("CustomDestinations").join("7e4dca80246863e3.customDestinations-ms")).unwrap();
    assert_eq!(empty.len(), 24);
    assert!(parse_custom(&empty).is_empty());

    let l = lnk::parse(&std::fs::read(dir.join("VCPW.lnk")).unwrap()).unwrap();
    assert_eq!(l.target_path, "C:\\Users\\AntiRenzik\\Desktop\\VCPW.txt");
    assert_eq!((l.target_created, l.target_accessed, l.target_written), (Some(1_572_993_319), Some(1_572_993_319), Some(1_572_993_319)));
    assert_eq!(l.volume_serial, Some(0xEADF_4E9E));
    assert_eq!(l.tracker.as_ref().map(|t| t.machine_id.as_str()), Some("desktop-jei7853"));
}
