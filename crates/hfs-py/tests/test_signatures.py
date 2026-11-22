"""Learning a carving signature from sample files, keeping it, and carving with it."""

from __future__ import annotations

import hashlib
import struct

import pytest

import hfs

from conftest import build_fat16


def bmp_bytes(width: int, height: int) -> bytes:
    "A 24-bit BMP built here, so the learner is checked against a file it did not help to make."
    row = -(-width * 3 // 4) * 4
    pixels = bytes((x * 5 + y * 11) % 256 for y in range(height) for x in range(row))
    header = b"BM" + struct.pack("<IHHI", 54 + len(pixels), 0, 0, 54)
    dib = struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(pixels), 2835, 2835, 0, 0)
    return header + dib + pixels


@pytest.fixture()
def library(tmp_path, monkeypatch):
    "A private signature library, so the tests do not touch the user's."
    monkeypatch.setenv("HFS_SIGNATURES", str(tmp_path / "signatures.json"))
    return tmp_path / "signatures.json"


def test_a_signature_is_learned_from_samples_saved_and_used_to_carve(tmp_path, library):
    samples = []
    for i, (w, h) in enumerate([(10, 10), (33, 7), (64, 48)]):
        p = tmp_path / f"sample{i}.bmp"
        p.write_bytes(bmp_bytes(w, h))
        samples.append(str(p))

    result = hfs.learn_signature(samples, name="My bitmap", ext="bmx")
    sig = result["signature"]
    assert sig["size"] == {"rule": "length_field", "offset": 2, "width": 4, "big_endian": False, "adjust": 0}
    assert sig["header"].startswith("42 4D ?? ?? ?? ?? 00 00 00 00 36 00 00 00")
    assert result["strength"] == "strong" and "fixed byte" in result["strength_text"]
    assert result["tests"] and all(t["exact"] for t in result["tests"])
    # Nothing is saved until asked.
    assert hfs.signatures() == []
    assert hfs.test_signature(sig, samples)[0]["exact"]

    hfs.save_signature(sig)
    assert [s["name"] for s in hfs.signatures()] == ["My bitmap"]
    assert hfs.signatures()[0] == sig, "everything survives the library"

    # An image whose only BMP was deleted: carve it with just the new signature.
    deleted = bmp_bytes(25, 17)
    image = tmp_path / "card.dd"
    image.write_bytes(build_fat16({"HELLO.TXT": b"hi"}, None, {"PIC.BMP": deleted}))
    case = hfs.create(str(tmp_path / "c.hfscase"))
    case.add_image(str(image), label="Card")
    report = case.carve(1, builtin=False, custom=["My bitmap"])
    assert report["files"] == 1 and report["by_ext"] == {"bmx": 1}
    (row,) = case.carved()
    assert (row["ext"], row["length"], row["kind"]) == ("bmx", len(deleted), "My bitmap (custom)")
    assert row["md5"] == hashlib.md5(deleted).hexdigest()
    # The audit trail records the signature that was used.
    assert any("custom signatures: My bitmap" in e["detail"] for e in case.recent_log(10) if e["action"] == "carve-start")

    # The built-in BMP carver finds the same file under its own name; with both, the built-in format wins.
    assert case.carve(1)["by_ext"] == {"bmp": 1}
    assert case.carve(1, custom=["bmx"])["by_ext"] == {"bmp": 1}, "a custom signature can be named by its extension"

    # Mistakes are explained, not ignored.
    with pytest.raises(hfs.HfsError, match="needs custom"):
        case.carve(1, builtin=False)
    with pytest.raises(hfs.HfsError, match="no saved signature called 'nope'"):
        case.carve(1, custom=["nope"])
    assert hfs.remove_signature("my bitmap") and not hfs.remove_signature("my bitmap")
    assert hfs.signatures() == []


def test_unusable_samples_and_signatures_are_refused_with_a_reason(tmp_path, library):
    a, b = tmp_path / "a.bin", tmp_path / "b.bin"
    a.write_bytes(bytes(range(256)) * 4)
    b.write_bytes(bytes(range(255, -1, -1)) * 4)
    with pytest.raises(hfs.HfsError, match="more than one kind"):
        hfs.learn_signature([a, b], name="x", ext="bin")
    tiny = tmp_path / "tiny.bin"
    tiny.write_bytes(b"abc")
    with pytest.raises(hfs.HfsError, match="too small"):
        hfs.learn_signature([tiny])
    with pytest.raises(OSError):
        hfs.learn_signature([tmp_path / "missing.bin"])
    weak = {"name": "Weak", "ext": "wk", "header": "41 ?? ?? ??", "header_offset": 0, "size": {"rule": "fixed", "length": 64}, "max_len": 1024}
    with pytest.raises(hfs.HfsError, match="at least 2 fixed bytes"):
        hfs.save_signature(weak)
    assert hfs.signatures() == []
