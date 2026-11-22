"""The low-level API: hashing, classification, opening an image and reading its file system."""

import hashlib

import pytest

import hfs

from conftest import CONTENT, DELETED_CONTENT, FAT_UNIX, SUB_CONTENT, md5


def test_hash_bytes_agrees_with_hashlib():
    data = bytes(range(256)) * 100
    r = hfs.hash_bytes(data)
    assert r["md5"] == hashlib.md5(data).hexdigest()
    assert r["sha1"] == hashlib.sha1(data).hexdigest()
    assert r["sha256"] == hashlib.sha256(data).hexdigest()
    assert r["size"] == len(data) and r["entropy"] == pytest.approx(8.0)
    assert hfs.hash_bytes(b"")["md5"] == "d41d8cd98f00b204e9800998ecf8427e"


def test_classify_reports_type_and_extension_mismatch():
    png = b"\x89PNG\r\n\x1a\n" + bytes(64)
    assert hfs.classify(png, "a.png")["status"] == "Match"
    wrong = hfs.classify(png, "a.txt")
    assert (wrong["status"], wrong["type"]) == ("MISMATCH", "PNG image")
    text = hfs.classify(b"just some text\n" * 10, "photo.jpg")
    assert text["status"] == "MISMATCH" and text["type"] == "Text" and text["expected"] == "JPEG image"
    assert hfs.classify(bytes(100), "x.exe")["status"] == "AllZero"
    assert hfs.classify(b"", "x")["status"] == "Empty"


def test_evidence_describes_the_image(image_path):
    ev = hfs.Evidence(str(image_path))
    assert (ev.format, ev.scheme, ev.size) == ("Raw", "none", 8192 * 512)
    assert ev.metadata() == []
    (p,) = ev.partitions()
    assert (p["index"], p["start_lba"], p["fs"], p["mountable"]) == (0, 0, "FAT16", True)
    assert ev.read_at(510, 2) == b"\x55\xAA"
    assert len(ev.read_at(ev.size - 10, 100)) == 10, "a read past the end is cut short"
    assert ev.read_at(ev.size + 5, 10) == b""
    with pytest.raises(ValueError):
        ev.read_at(0, 2 << 30)


def test_missing_and_non_image_inputs_raise_proper_errors(tmp_path):
    with pytest.raises(FileNotFoundError):
        hfs.Evidence(str(tmp_path / "nope.dd"))
    junk = tmp_path / "junk.dd"
    junk.write_bytes(b"x" * 100)  # too short to hold a partition table
    with pytest.raises(OSError):
        hfs.Evidence(str(junk))


def test_mount_lists_and_reads_files(image_path):
    vol = hfs.Evidence(str(image_path)).mount()
    assert (vol.kind, vol.partition) == ("FAT16", 0)
    by_lower = {e["path"].lower(): e for e in vol.entries()}
    # The deleted file keeps its name except the first character, which the file system overwrote.
    assert set(by_lower) == {"hello.txt", "photo.jpg", "fake.png", "empty.dat", "sub", "sub/inner.txt", "sub/big.bin", "_one.txt"}
    hello = by_lower["hello.txt"]
    assert (hello["size"], hello["is_dir"], hello["deleted"], hello["modified"]) == (12, False, False, FAT_UNIX)
    assert by_lower["sub"]["is_dir"] and by_lower["_one.txt"]["deleted"]
    for name, data in CONTENT.items():
        assert vol.read(by_lower[name.lower()]["record"]) == data, name
    for name, data in SUB_CONTENT.items():
        assert vol.read(by_lower["sub/" + name.lower()]["record"]) == data, name


def test_deleted_files_are_listed_and_recoverable(image_path):
    vol = hfs.Evidence(str(image_path)).mount()
    gone = next(e for e in vol.entries() if e["deleted"])
    assert gone["name"].endswith("ONE.TXT") and gone["size"] == len(DELETED_CONTENT["GONE.TXT"])
    assert vol.read(gone["record"]) == DELETED_CONTENT["GONE.TXT"]


def test_read_limits_and_errors(image_path):
    vol = hfs.Evidence(str(image_path)).mount()
    by_name = {e["name"].lower(): e for e in vol.entries()}
    big = by_name["big.bin"]
    assert vol.read(big["record"], max_bytes=100) == SUB_CONTENT["BIG.BIN"][:100]
    assert vol.read(big["record"], max_bytes=0) == b""
    assert vol.read(big["record"], max_bytes=10_000) == SUB_CONTENT["BIG.BIN"], "a limit above the size changes nothing"
    with pytest.raises(OSError):
        vol.read(by_name["sub"]["record"])  # a folder
    with pytest.raises(OSError):
        vol.read(big["record"], stream="Zone.Identifier")  # FAT has no alternate streams
    with pytest.raises(OSError):
        vol.stat(big["record"])  # NTFS-only
    with pytest.raises(OSError):
        vol.usn()
    with pytest.raises(OSError):
        vol.read(999_999)


def test_mount_errors_and_explicit_partition(image_path):
    ev = hfs.Evidence(str(image_path))
    with pytest.raises(hfs.HfsError):
        ev.mount(7)
    vol = ev.mount(0)
    hello = next(e for e in vol.entries() if e["name"] == "HELLO.TXT")
    assert md5(vol.read(hello["record"])) == md5(CONTENT["HELLO.TXT"])
