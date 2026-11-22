//! Shadow copy reader against volumes made by `_work/make_vss_test.ps1` and `_work/make_vss_test2.ps1` (each test is
//! skipped if its image is absent): every snapshot must read back, block for block, exactly as Windows showed it when it
//! was made (`truth_N.raw`), apart from blocks that were free at snapshot time (Windows keeps no copy of those) and
//! Windows' own catalog block.

use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::Arc;

use hfs_image::{ImageSource, SubImage};
use hfs_volume::vss::VssSet;

fn dir(name: &str, vhd: &str) -> Option<PathBuf> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../_work").join(name);
    d.join(vhd).is_file().then_some(d)
}

/// `truths[k]` = the Windows snapshot number whose dump belongs to the k-th oldest store.
fn check(d: &PathBuf, vhd: &str, truths: &[usize]) {
    let img: Arc<dyn ImageSource> = Arc::from(hfs_image::open(&d.join(vhd)).unwrap());
    let layout = hfs_volume::scan(img.as_ref()).unwrap();
    assert_eq!(layout.partitions.iter().filter(|p| p.snapshot.is_some()).count(), truths.len(), "number of shadow copies");
    let parent = layout.partitions.iter().find(|p| p.index == 0).unwrap();
    let vol: Arc<dyn ImageSource> = Arc::new(SubImage::new(img.clone(), parent.offset(), parent.size()));
    let set = Arc::new(VssSet::open(vol.clone()).unwrap().unwrap());
    assert_eq!(set.len(), truths.len());
    let mut hdr = [0u8; 512];
    vol.read_exact_at(0x1E00, &mut hdr).unwrap();
    let catalog_block = u64::from_le_bytes(hdr[48..56].try_into().unwrap()) / 0x4000;

    for (k, n) in truths.iter().enumerate() {
        let mut truth = std::fs::File::open(d.join(format!("truth_{n}.raw"))).unwrap();
        let len = truth.metadata().unwrap().len();
        let snap = set.snapshot(k).unwrap();
        let (mut compared, mut skipped_free) = (0u64, 0u64);
        let (mut a, mut b) = (vec![0u8; 0x4000], vec![0u8; 0x4000]);
        for block in 0..len / 0x4000 {
            if block == catalog_block {
                continue;
            }
            if set.free_at_snapshot(k, block) == Some(true) {
                skipped_free += 1;
                continue;
            }
            truth.seek(SeekFrom::Start(block * 0x4000)).unwrap();
            truth.read_exact(&mut b).unwrap();
            snap.read_exact_at(block * 0x4000, &mut a).unwrap();
            assert!(a == b, "store {k} (Windows snapshot {n}) block {block} differs from Windows' copy");
            compared += 1;
        }
        assert!(compared > 4000, "store {k}: only {compared} blocks compared ({skipped_free} free)");
    }
}

#[test]
fn snapshots_match_what_windows_showed() {
    let Some(d) = dir("vss", "vss_test.vhd") else { return };
    check(&d, "vss_test.vhd", &[1, 2, 3]);
}

/// Six snapshots were made; Windows then removed #1 and deleted #2 and #5. Stores 3, 4, 6 are live; #5's catalog
/// remnant still reads back correctly (a deleted restore point is recoverable until its data is overwritten).
#[test]
fn heavily_changed_volume_with_deleted_snapshots() {
    let Some(d) = dir("vss2", "vss_test2.vhd") else { return };
    check(&d, "vss_test2.vhd", &[3, 4, 5, 6]);
}
