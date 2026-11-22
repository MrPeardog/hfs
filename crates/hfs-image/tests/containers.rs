//! Container readers against images made by `_work/imgtests/make_images.py` (skipped if absent).
//! Every image must read back byte for byte as the source disk (or the changed disk for the
//! differencing ones); the bad-parent and missing-segment sets must be refused.

use std::path::PathBuf;

fn out_dir() -> Option<PathBuf> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../_work/imgtests/out");
    d.join("source.raw").is_file().then_some(d)
}

fn read_all(img: &dyn hfs_image::ImageSource) -> Vec<u8> {
    let mut v = vec![0u8; img.size() as usize];
    let mut pos = 0;
    let mut i = 0usize;
    while pos < v.len() {
        let want = (1 + (i * 7919) % 300_000).min(v.len() - pos);
        let n = img.read_at(pos as u64, &mut v[pos..pos + want]).unwrap();
        assert!(n > 0);
        pos += n;
        i += 1;
    }
    v
}

#[test]
fn containers_read_back_exactly() {
    let Some(d) = out_dir() else { return };
    let src = std::fs::read(d.join("source.raw")).unwrap();
    let child = std::fs::read(d.join("child.raw")).unwrap();
    let same = ["fixed.vhd", "dynamic.vhd", "dynamic.vhdx", "dynamic4k.vhdx", "sparse.vmdk", "stream.vmdk", "flat.vmdk", "split.dd.001"];
    for name in same {
        let img = hfs_image::open(&d.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(read_all(img.as_ref()) == src, "{name} differs from the source");
    }
    for name in ["diff.vhd", "diff.vhdx", "delta.vmdk"] {
        let img = hfs_image::open(&d.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(read_all(img.as_ref()) == child, "{name} differs from the changed disk");
    }
}

#[test]
fn bad_sets_are_refused() {
    let Some(d) = out_dir() else { return };
    let e = hfs_image::open(&d.join("badparent.vhd")).err().expect("wrong parent must be refused");
    assert!(e.to_string().contains("not the parent"), "{e}");
    let e = hfs_image::open(&d.join("gap/g.001")).err().expect("a missing segment must be refused");
    assert!(e.to_string().contains("missing"), "{e}");
}

#[test]
fn ex01_reads_back_exactly_and_refuses_gaps() {
    let Some(d) = out_dir() else { return };
    if !d.join("ex_deflate.Ex01").is_file() {
        return;
    }
    let src = std::fs::read(d.join("ex_source.raw")).unwrap();
    let mixed = std::fs::read(d.join("ex_mixed.raw")).unwrap();
    for (name, want) in [("ex_deflate.Ex01", &src), ("ex_stored.Ex01", &src), ("ex_mixed.Ex01", &mixed)] {
        let img = hfs_image::open(&d.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(read_all(img.as_ref()) == *want, "{name} differs");
        assert!(img.metadata().iter().any(|(k, v)| k == "Stored MD5" && v.len() == 32), "{name}: stored MD5");
    }
    // A missing middle segment must be refused, not read as a shorter disk.
    let tmp = std::env::temp_dir().join(format!("hfs-ex01-gap-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    for n in [1, 2, 3, 5, 6, 7] {
        std::fs::copy(d.join(format!("ex_mixed.Ex{n:02}")), tmp.join(format!("g.Ex{n:02}"))).unwrap();
    }
    let e = hfs_image::open(&tmp.join("g.Ex01")).err().expect("gap must be refused");
    assert!(e.to_string().contains("incomplete"), "{e}");
    // A truncated last segment fails its descriptor check.
    let bytes = std::fs::read(d.join("ex_deflate.Ex01")).unwrap();
    std::fs::write(tmp.join("t.Ex01"), &bytes[..bytes.len() - 100]).unwrap();
    assert!(hfs_image::open(&tmp.join("t.Ex01")).is_err());
    std::fs::remove_dir_all(&tmp).ok();
}
