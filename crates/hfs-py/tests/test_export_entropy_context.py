"""Export, entropy tests, the audit-log check, and the context a program-run script receives."""

from __future__ import annotations

import csv
import hashlib
import os
import sqlite3
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

import hfs

from conftest import CONTENT, DELETED_CONTENT, SUB_CONTENT, md5


def random_bytes(n: int, seed: int = 1) -> bytes:
    """Uniform bytes from SHA-256 in counter mode (independent of the engine's own test generator)."""
    out, ctr = bytearray(), 0
    while len(out) < n:
        out += hashlib.sha256(seed.to_bytes(8, "little") + ctr.to_bytes(8, "little")).digest()
        ctr += 1
    return bytes(out[:n])


# ------------------------------------------------------------------------------------------------ entropy of bytes
def test_random_bytes_look_encrypted_and_text_does_not():
    r = hfs.entropy(random_bytes(2 << 20))
    assert r.looks_encrypted and r.verdict == "encrypted" and r.confidence == "high"
    assert r.entropy > 7.9999 and 0.001 < r.chi_p < 0.999 and abs(r.serial_correlation) < 0.005
    assert (r.blocks, r.random_blocks) == (32, 32) and len(r.profile) == 32 and r.random_block_percent == 100.0
    assert "Possible encryption" in r.summary() and r.notes[0] in str(r)
    t = hfs.entropy(b"The quick brown fox jumps over the lazy dog. " * 10_000)
    assert t.verdict == "structured" and not t.looks_encrypted


def test_a_recognised_format_and_a_tiny_input_are_not_flagged():
    png = hfs.entropy(b"\x89PNG\r\n\x1a\n" + random_bytes(1 << 20, 2))
    assert png.verdict == "known-format" and png.format == "PNG image" and not png.looks_encrypted
    assert hfs.entropy(random_bytes(500)).verdict == "too-small"
    assert hfs.entropy(b"").verdict == "blank" and hfs.entropy(bytes(10_000)).verdict == "blank"


def test_a_path_gives_the_same_answer_as_the_bytes(tmp_path):
    data = random_bytes(3 << 20, 3)
    p = tmp_path / "blob.bin"
    p.write_bytes(data)
    by_path, by_bytes = hfs.entropy(p), hfs.entropy(data)
    assert by_path == by_bytes
    assert hfs.entropy(str(p)) == by_bytes
    with pytest.raises(OSError):
        hfs.entropy(tmp_path / "missing.bin")


# ------------------------------------------------------------------------------------------------ entropy in a case
def test_entropy_files_stores_results_per_file(scanned):
    r = scanned.entropy_files(1, paths=["SUB/BIG.BIN", "HELLO.TXT"])
    # Only BIG.BIN (5,000 bytes) reaches the 4 KiB minimum; HELLO.TXT is too small to test at all.
    assert r["tested"] == 1 and r["failed"] == 0
    rows = scanned.entropy_results(1)
    assert [x.path for x in rows] == ["SUB/BIG.BIN"]
    row = rows[0]
    assert row.size == 5000 and row.verdict in {"not-uniform", "structured", "encrypted"} and row.confidence == "low"
    # Re-testing replaces the row.
    scanned.entropy_files(1, paths="SUB")
    assert len(scanned.entropy_results(1)) == 1
    assert scanned.entropy_results(1, verdict="encrypted") == []
    assert any(l["action"] == "entropy" for l in scanned.recent_log(10))


def test_entropy_volume_tests_the_raw_partition(case):
    r = case.entropy_volume(1)
    assert isinstance(r, hfs.Entropy) and r.verdict in {"structured", "blank"} and not r.looks_encrypted
    assert r.bytes == 8192 * 512
    stored = case.entropy_results(1)
    assert len(stored) == 1 and stored[0].path is None and stored[0].size == 8192 * 512


# ------------------------------------------------------------------------------------------------ export
def read_manifest(folder: Path):
    files = sorted(folder.glob("export-manifest-*.csv"))
    assert files, list(folder.iterdir())
    with open(files[-1], encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def test_export_copies_files_with_hashes_and_a_manifest(case, tmp_path):
    dest = tmp_path / "out"
    r = case.export(1, ["SUB", "HELLO.TXT"], str(dest))
    assert (r["files"], r["folders"], r["failed"]) == (3, 1, 0)
    assert (dest / "HELLO.TXT").read_bytes() == CONTENT["HELLO.TXT"]
    for name, data in SUB_CONTENT.items():
        assert (dest / "SUB" / name).read_bytes() == data
    rows = {x["Source path"]: x for x in read_manifest(dest)}
    assert rows["SUB/BIG.BIN"]["MD5"] == md5(SUB_CONTENT["BIG.BIN"])
    assert rows["SUB/BIG.BIN"]["SHA-256"] == hashlib.sha256(SUB_CONTENT["BIG.BIN"]).hexdigest()
    assert rows["HELLO.TXT"]["Size"] == str(len(CONTENT["HELLO.TXT"])) and rows["SUB"]["Status"] == "folder"
    manifest = next(dest.glob("export-manifest-*.csv"))
    assert r["manifest_sha256"] == hashlib.sha256(manifest.read_bytes()).hexdigest()
    log = case.recent_log(5)
    assert any(l["action"] == "export" and r["manifest_sha256"] in l["detail"] for l in log)


def test_export_never_overwrites_and_can_keep_full_paths(case, tmp_path):
    dest = tmp_path / "out"
    case.export(1, "SUB/INNER.TXT", str(dest))
    (dest / "INNER.TXT").write_bytes(b"changed by the examiner")
    case.export(1, "SUB/INNER.TXT", str(dest))
    assert (dest / "INNER.TXT").read_bytes() == b"changed by the examiner"
    copies = [p for p in dest.iterdir() if p.name.startswith("INNER.TXT~")]
    assert len(copies) == 1 and copies[0].read_bytes() == SUB_CONTENT["INNER.TXT"]
    full = tmp_path / "full"
    case.export(1, "SUB/INNER.TXT", str(full), full_paths=True)
    assert (full / "SUB" / "INNER.TXT").read_bytes() == SUB_CONTENT["INNER.TXT"]


def test_export_deleted_files_only_when_asked_or_named(case, tmp_path):
    a, b, c = tmp_path / "a", tmp_path / "b", tmp_path / "c"
    case.export(1, "", str(a))                       # the whole volume, deleted files left out
    assert not (a / "_ONE.TXT").exists()
    case.export(1, "", str(b), deleted=True)
    assert (b / "_ONE.TXT").exists()  # FAT loses the first letter of a deleted name
    case.export(1, "_ONE.TXT", str(c))               # named explicitly: exported although deleted
    assert (c / "_ONE.TXT").exists()
    # What a deleted file's cluster chain still held is exactly what is written (this image keeps the bytes).
    got = (b / "_ONE.TXT").read_bytes()
    assert got[: len(DELETED_CONTENT["GONE.TXT"])] == DELETED_CONTENT["GONE.TXT"] or set(got) == {0}


def test_export_errors_are_clear(case, tmp_path):
    with pytest.raises(hfs.HfsError, match="none of the selected paths"):
        case.export(1, "no/such/folder", str(tmp_path / "x"))
    with pytest.raises(hfs.HfsError, match="nothing selected"):
        case.export(1, [], str(tmp_path / "y"))


# ------------------------------------------------------------------------------------------------ audit log
def test_verify_log_reports_intact_and_tampered(case):
    ok = case.verify_log()
    assert ok["intact"] and ok["broken_at"] is None and ok["rows"] >= 2 and len(ok["head"]) == 64
    case.log("noted something")
    assert case.verify_log()["rows"] == ok["rows"] + 1
    raw = sqlite3.connect(case.path)
    raw.execute("UPDATE log SET detail = 'edited' WHERE id = 1")
    raw.commit()
    raw.close()
    bad = hfs.open(case.path).verify_log()
    assert not bad["intact"] and bad["broken_at"][0] == 1


# ------------------------------------------------------------------------------------------------ scripts run by the program
def run_module(*args: str, env: dict[str, str] | None = None):
    e = {**os.environ, **(env or {})}
    return subprocess.run([sys.executable, "-m", "hfs", *args], capture_output=True, text=True, timeout=120, env=e)


def test_context_is_read_from_the_environment(case, tmp_path):
    script = tmp_path / "ctx.py"
    script.write_text(textwrap.dedent("""
        ctx = hfs.context()
        c = ctx.open()
        f = ctx.selected_file(c)
        print("ctx:", ctx.evidence, ctx.part, ctx.volume, repr(ctx.folder), ctx.selected, f.size if f else None, f.read() if f else None)
    """))
    env = {"HFS_CASE": case.path, "HFS_EVIDENCE": "1", "HFS_PART": "0", "HFS_VOLUME": "1", "HFS_FOLDER": "SUB", "HFS_SELECTED": "SUB/INNER.TXT"}
    r = run_module("run", str(script), env=env)
    assert r.returncode == 0, r.stderr
    assert "ctx: 1 0 1 'SUB' SUB/INNER.TXT 11 b'inner file\\n'" in r.stdout, r.stdout


def test_context_without_the_program_is_empty():
    saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("HFS_") and k in {"HFS_CASE", "HFS_EVIDENCE", "HFS_PART", "HFS_VOLUME", "HFS_FOLDER", "HFS_SELECTED"}}
    try:
        ctx = hfs.context()
        assert ctx == hfs.Context(None, None, None, None, None, None)
        with pytest.raises(hfs.HfsError, match="not started with a case"):
            ctx.open()
    finally:
        os.environ.update(saved)


def test_example_scripts_are_shipped_and_copyable(tmp_path):
    names = sorted(p for p in os.listdir(hfs.examples_dir()) if p.endswith(".py") and p != "__init__.py")
    assert names == ["downloads.py", "duplicates.py", "find_text.py", "timeline.py"]
    dest = tmp_path / "scripts"
    r = run_module("examples", str(dest))
    assert r.returncode == 0 and sorted(os.listdir(dest)) == names
    (dest / "downloads.py").write_text("# mine\n")
    r = run_module("examples", str(dest))
    assert "kept" in r.stdout and (dest / "downloads.py").read_text() == "# mine\n"
