//! Thumbnail caches of the laptop and the clean install (`_work/thumbcache_corpus`, exported from the images;
//! skipped if absent). 306 entries were checked against Pillow: every entry chain ends exactly at the header's used
//! offset, every picture decodes with the width and height its entry says, every BMP's own length field equals the
//! entry's data size, every hex identifier equals the entry hash.

use std::path::PathBuf;

use hfs_analyze::thumbcache::{label_from_name, parse, ImageKind};

fn dir(which: &str) -> Option<PathBuf> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../_work/thumbcache_corpus").join(which);
    d.is_dir().then_some(d)
}

fn cache(which: &str, name: &str) -> (Vec<u8>, hfs_analyze::thumbcache::Cache) {
    let data = std::fs::read(dir(which).unwrap().join(name)).unwrap();
    let c = parse(&data).unwrap();
    (data, c)
}

#[test]
fn laptop_caches_have_the_entries_python_found() {
    if dir("laptop").is_none() {
        return;
    }
    // (file, entries, entries without a picture)
    for (name, n, empty) in [("thumbcache_16.db", 1, 0), ("thumbcache_32.db", 18, 0), ("thumbcache_48.db", 1, 0), ("thumbcache_96.db", 109, 0), ("thumbcache_256.db", 72, 59), ("thumbcache_768.db", 8, 0)] {
        let (_, c) = cache("laptop", name);
        assert_eq!(c.version, 0x20, "{name}");
        assert!(c.notes.is_empty(), "{name}: {:?}", c.notes);
        assert_eq!(c.label(), label_from_name(name).unwrap(), "{name}: the header's cache type names the file's size");
        assert_eq!((c.entries.len(), c.entries.iter().filter(|e| e.kind.is_none()).count()), (n, empty), "{name}");
    }
}

#[test]
fn pictures_are_what_they_claim_to_be() {
    let Some(d) = dir("laptop") else { return };
    let mut jpegs = 0;
    for f in std::fs::read_dir(d).unwrap() {
        let f = f.unwrap().path();
        let data = std::fs::read(&f).unwrap();
        let c = parse(&data).unwrap();
        for e in &c.entries {
            // Hex identifiers are the entry's hash.
            if e.identifier.chars().all(|c| c.is_ascii_hexdigit()) {
                assert_eq!(u64::from_str_radix(&e.identifier, 16).unwrap(), e.hash, "{f:?}");
            }
            let Some(kind) = e.kind else { continue };
            let img = e.data(&data);
            match kind {
                ImageKind::Bmp => assert_eq!(u32::from_le_bytes(img[2..6].try_into().unwrap()) as usize, img.len(), "BMP length field in {f:?} at {}", e.offset),
                ImageKind::Jpeg => {
                    jpegs += 1;
                    assert!(img.ends_with(&[0xFF, 0xD9]), "JPEG end marker in {f:?} at {}", e.offset);
                }
                ImageKind::Png => assert!(img.ends_with(&[0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82]), "PNG end chunk in {f:?}"),
                other => panic!("unexpected {other:?}"),
            }
        }
    }
    assert_eq!(jpegs, 17 + 0, "9 JPEGs at 256 and 8 at 768");
}

#[test]
fn shell_keys_and_file_references_in_identifiers() {
    if dir("laptop").is_none() {
        return;
    }
    let (_, c) = cache("laptop", "thumbcache_256.db");
    assert!(c.entries.iter().any(|e| e.identifier == "::{645FF040-5081-101B-9F08-00AA002F954E}"));
    // The Photos app's 256-pixel logo: identified by volume serial + file reference, a 256x256 PNG.
    let e = c.entries.iter().find(|e| e.identifier == "?eadf4e9e?1000000006325").unwrap();
    assert_eq!((e.width, e.height, e.kind), (256, 256, Some(ImageKind::Png)));
}
