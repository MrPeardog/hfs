"""The ready-made script library: every script is run for real (`python -m hfs run`) on a disk image built in pure Python,
and its results are checked against what was put in the image."""

from __future__ import annotations

import csv
import io
import json
import os
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

import hfs
from hfs import library

from conftest import FAT_UNIX, REAL_DEMO_CASE, build_fat16, md5, needs_demo


# ------------------------------------------------------------------------------------------------ test content
def random_bytes(n: int, seed: int = 1) -> bytes:
    import hashlib
    out, ctr = bytearray(), 0
    while len(out) < n:
        out += hashlib.sha256(seed.to_bytes(8, "little") + ctr.to_bytes(8, "little")).digest()
        ctr += 1
    return bytes(out[:n])


def make_zip(entries: dict[str, bytes], encrypt_flag: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    data = bytearray(buf.getvalue())
    if encrypt_flag:  # set general-purpose flag bit 0 in every local and central header
        i = 0
        while (i := data.find(b"PK\x03\x04", i)) != -1:
            data[i + 6] |= 1
            i += 4
        i = 0
        while (i := data.find(b"PK\x01\x02", i)) != -1:
            data[i + 8] |= 1
            i += 4
    return bytes(data)


def make_exif_jpeg(lat: float, lon: float, make: str = "Acme", model: str = "Cam One", taken: str = "2019:11:05 12:34:56") -> bytes:
    """A JPEG whose APP1 holds a little-endian EXIF block: Make, Model, DateTimeOriginal and a GPS position."""

    def ascii_(s: str) -> bytes:
        return s.encode() + b"\0"

    def rationals(vals):
        return b"".join(struct.pack("<II", n, d) for n, d in vals)

    def dms(x: float):
        x = abs(x)
        d = int(x)
        m = int((x - d) * 60)
        s = round(((x - d) * 60 - m) * 60 * 10000)
        return [(d, 1), (m, 1), (s, 10000)]

    def ifd(entries, at: int) -> tuple[bytes, bytes]:
        """entries: (tag, type, count, value bytes); returns (the IFD, its out-of-line data) for an IFD placed at `at`."""
        table = struct.pack("<H", len(entries))
        data_at = at + 2 + 12 * len(entries) + 4
        data = b""
        for tag, typ, count, val in entries:
            if len(val) <= 4:
                table += struct.pack("<HHI", tag, typ, count) + val.ljust(4, b"\0")
            else:
                table += struct.pack("<HHII", tag, typ, count, data_at + len(data))
                data += val
        return table + struct.pack("<I", 0), data

    # layout: header(8) | IFD0 | data0 | Exif IFD | data | GPS IFD | data
    n0 = 4
    ifd0_at = 8
    ifd0_len = 2 + 12 * n0 + 4
    make_b, model_b = ascii_(make), ascii_(model)
    data0_len = len(make_b) + len(model_b)
    exif_at = ifd0_at + ifd0_len + data0_len
    exif_entries = [(0x9003, 2, len(ascii_(taken)), ascii_(taken))]
    exif_ifd, exif_data = ifd(exif_entries, exif_at)
    gps_at = exif_at + len(exif_ifd) + len(exif_data)
    gps_entries = [
        (1, 2, 2, ascii_("N" if lat >= 0 else "S")), (2, 5, 3, rationals(dms(lat))),
        (3, 2, 2, ascii_("E" if lon >= 0 else "W")), (4, 5, 3, rationals(dms(lon))),
    ]
    gps_ifd, gps_data = ifd(gps_entries, gps_at)
    ifd0, data0 = ifd([
        (0x010F, 2, len(make_b), make_b), (0x0110, 2, len(model_b), model_b),
        (0x8769, 4, 1, struct.pack("<I", exif_at)), (0x8825, 4, 1, struct.pack("<I", gps_at)),
    ], ifd0_at)
    tiff = b"II*\0" + struct.pack("<I", 8) + ifd0 + data0 + exif_ifd + exif_data + gps_ifd + gps_data
    app1 = b"Exif\0\0" + tiff
    return b"\xff\xd8" + b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + b"\xff\xd9"


def recycle_record_v2(original: str, size: int, filetime: int) -> bytes:
    path = (original + "\0").encode("utf-16-le")
    return struct.pack("<QQQI", 2, size, filetime, len(path) // 2) + path


def recycle_record_v1(original: str, size: int, filetime: int) -> bytes:
    return struct.pack("<QQQ", 1, size, filetime) + (original + "\0").encode("utf-16-le").ljust(520, b"\0")


# 2019-11-05 22:17:23 UTC as a Windows FILETIME
FILETIME = (1572992243 + 11644473600) * 10_000_000
TEXT = b"Meeting notes: the password is hunter2. Contact bob@example.com. Password again: Hunter2!\nsecond line\n"
GPS_JPEG = make_exif_jpeg(41.4994, -81.6954)
FAR_JPEG = make_exif_jpeg(-33.8688, 151.2093, make="Other", model="Cam Two")
ROOT = {
    "NOTES.TXT": TEXT,
    "DUP1.TXT": b"same content here\n" * 40,
    "DUP2.TXT": b"same content here\n" * 40,
    "LONE.TXT": b"nobody else has this\n" * 30,
    "FAKE.JPG": b"this is plain text pretending to be a picture\n" * 12,
    "ZERO.BIN": bytes(4096) + b"\x01" * 512,
    "RAND.BIN": random_bytes(80_000, 7),
    "DOC.ZIP": make_zip({"inside/readme.txt": b"hello from inside\n", "inside/budget.xls": b"x" * 600}),
    "LOCKED.ZIP": make_zip({"secret.txt": b"classified" * 50}, encrypt_flag=True),
    "SECRET.PDF": b"%PDF-1.6\n1 0 obj<<>>endobj\ntrailer<</Root 1 0 R/Encrypt 5 0 R>>\n%%EOF\n" + b"x" * 300,
    "HERE.JPG": GPS_JPEG,
    "THERE.JPG": FAR_JPEG,
}
RECYCLE = {
    "$IABC123.TXT": recycle_record_v2("C:\\Users\\Bob\\Desktop\\plans.docx", 123456, FILETIME),
    "$IOLD456.TXT": recycle_record_v1("C:\\Users\\Bob\\Documents\\old.xls", 777, FILETIME + 10_000_000 * 3600),
    "$RABC123.TXT": b"the deleted file's content moved here\n",
}


@pytest.fixture(scope="module")
def lib_image(tmp_path_factory) -> Path:
    p = tmp_path_factory.mktemp("libimg") / "lib.dd"
    p.write_bytes(build_fat16(ROOT, folders={"$RECYCLE.BIN": RECYCLE}, deleted={"GONE.TXT": b"deleted text\n"}))
    return p


@pytest.fixture()
def lcase(tmp_path, lib_image):
    c = hfs.create(str(tmp_path / "lib.hfscase"), name="Library test", examiner="T")
    c.add_image(str(lib_image), label="Lib")
    c.scan(1)
    return c


def run_script(lcase, script: str, *args: str, expect: int = 0) -> str:
    path = next(s["path"] for s in library.scripts() if s["file"] == script)
    r = subprocess.run([sys.executable, "-m", "hfs", "run", path, "--case", lcase.path, *args], capture_output=True, text=True, timeout=300,
                       env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    assert r.returncode == expect, f"{script}: {r.stdout}\n{r.stderr}"
    return r.stdout


def table(lcase, name: str):
    return hfs.open(lcase.path).sql(f"SELECT * FROM x_{name}")


# ------------------------------------------------------------------------------------------------ the library itself
def test_every_script_has_a_title_category_and_description():
    items = library.scripts()
    assert len(items) >= 19
    for it in items:
        assert it["title"] and it["category"] and it["description"], it["file"]
        assert Path(it["path"]).exists()
    assert len({it["file"] for it in items}) == len(items), "script file names are unique"


def test_library_listing_and_copy(tmp_path):
    r = subprocess.run([sys.executable, "-m", "hfs", "library"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "Count Files by Type" in r.stdout
    j = subprocess.run([sys.executable, "-m", "hfs", "library", "--json"], capture_output=True, text=True, timeout=60)
    assert {x["file"] for x in json.loads(j.stdout)} == {x["file"] for x in library.scripts()}
    dest = tmp_path / "copy"
    c = subprocess.run([sys.executable, "-m", "hfs", "library", str(dest)], capture_output=True, text=True, timeout=60)
    assert c.returncode == 0 and (dest / "File_System" / "count_files_by_type.py").exists()


def test_every_script_explains_itself_with_help(lcase):
    for it in library.scripts():
        r = subprocess.run([sys.executable, "-m", "hfs", "run", it["path"], "--case", lcase.path, "-h"], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and "--evidence" in r.stdout, (it["file"], r.stderr)


# ------------------------------------------------------------------------------------------------ File System
def test_count_files_by_type(lcase):
    out = run_script(lcase, "count_files_by_type.py")
    rows = {r.type: r for r in table(lcase, "count_by_extension")}
    assert rows["txt"].files == 8 and rows["txt"].deleted == 1      # NOTES, DUP1, DUP2, LONE, deleted _ONE and three recycle-bin files
    assert rows["jpg"].files == 3 and rows["zip"].files == 2
    assert "files by extension" in out.lower()
    run_script(lcase, "count_files_by_type.py", "--by", "type")
    kinds = {r.type for r in table(lcase, "count_by_type")}
    assert any("JPEG" in k for k in kinds) and any("ZIP" in k for k in kinds)


def test_count_zero_sectors(lcase):
    run_script(lcase, "count_zero_sectors.py")
    rows = {r.path: r for r in table(lcase, "zero_sectors")}
    z = rows["ZERO.BIN"]
    assert (z.size, z.sectors, z.zero_sectors) == (4608, 9, 8) and z.zero_percent == pytest.approx(88.89, abs=0.01)
    assert rows["RAND.BIN"].zero_sectors == 0
    run_script(lcase, "count_zero_sectors.py", "--min-zero-percent", "60")
    assert [r.path for r in table(lcase, "zero_sectors")] == ["ZERO.BIN"]


def test_duplicate_files_and_bookmarks(lcase):
    run_script(lcase, "duplicate_files.py", "--bookmark")
    rows = table(lcase, "duplicates")
    assert sorted(r.path for r in rows) == ["DUP1.TXT", "DUP2.TXT"] and {r.md5 for r in rows} == {md5(ROOT["DUP1.TXT"])}
    marks = hfs.open(lcase.path).bookmarks()
    assert [(b["path"], b["folder"]) for b in marks] == [("DUP2.TXT", "Duplicates")] and "DUP1.TXT" in marks[0]["comment"]
    run_script(lcase, "duplicate_files.py", "--bookmark")
    # (a second run bookmarks the same extra copy again; bookmarks are not de-duplicated by this script)
    assert len(hfs.open(lcase.path).bookmarks()) == 2


def test_encrypted_files_finds_markers(lcase):
    out = run_script(lcase, "encrypted_files.py", "--bookmark")
    rows = {r.path: r.indicator for r in table(lcase, "encrypted_files")}
    assert rows == {"LOCKED.ZIP": "ZIP entry encrypted", "SECRET.PDF": "PDF encrypted"}, out
    assert {b["path"] for b in hfs.open(lcase.path).bookmarks()} == {"LOCKED.ZIP", "SECRET.PDF"}


def test_signature_mismatches(lcase):
    run_script(lcase, "signature_mismatches.py", "--bookmark")
    rows = {r.path: r for r in table(lcase, "signature_mismatches")}
    assert "FAKE.JPG" in rows and "HERE.JPG" not in rows
    assert any(b["path"] == "FAKE.JPG" and b["folder"] == "Signature mismatches" for b in hfs.open(lcase.path).bookmarks())


def test_entropy_analysis_flags_the_random_file(lcase):
    run_script(lcase, "entropy_analysis.py", "--min-size", "60000")
    rows = {r.path: r for r in table(lcase, "entropy_analysis")}
    assert rows["RAND.BIN"].verdict == "encrypted" and "NOTES.TXT" not in rows


def test_zip_internal_names(lcase):
    run_script(lcase, "zip_internal_names.py")
    rows = table(lcase, "archive_entries")
    got = {(r.archive, r.entry, r.encrypted) for r in rows}
    assert ("DOC.ZIP", "inside/readme.txt", 0) in got and ("DOC.ZIP", "inside/budget.xls", 0) in got and ("LOCKED.ZIP", "secret.txt", 1) in got
    run_script(lcase, "zip_internal_names.py", "--contains", "BUDGET")
    assert [r.entry for r in table(lcase, "archive_entries")] == ["inside/budget.xls"]


def test_export_by_type(lcase, tmp_path):
    out_dir = tmp_path / "exp"
    run_script(lcase, "export_by_type.py", "--out", str(out_dir), "--sig-type", "JPEG", "--ext", "txt")
    exported = {p.name for p in out_dir.rglob("*") if p.is_file() and not p.name.startswith("export-manifest")}
    assert {"HERE.JPG", "THERE.JPG", "NOTES.TXT", "LONE.TXT"} <= exported and "RAND.BIN" not in exported and "FAKE.JPG" not in exported
    assert list(out_dir.glob("export-manifest-*.csv"))


# ------------------------------------------------------------------------------------------------ Search / Bookmarks / Hashing
def test_regex_search_names_and_content(lcase):
    run_script(lcase, "regex_search.py", r"password\W+is\W+\w+", "--bookmark")
    rows = table(lcase, "regex_hits")
    assert [(r.path, r["in"], r.line) for r in rows] == [("NOTES.TXT", "content", 1)]
    assert rows[0].match.lower() == "password is hunter2"
    assert [b["path"] for b in hfs.open(lcase.path).bookmarks()] == ["NOTES.TXT"]
    run_script(lcase, "regex_search.py", r"^dup\d", "--in", "names")
    assert sorted(r.path for r in table(lcase, "regex_hits")) == ["DUP1.TXT", "DUP2.TXT"]
    assert "bad regular expression" in subprocess.run([sys.executable, "-m", "hfs", "run", next(s["path"] for s in library.scripts() if s["file"] == "regex_search.py"),
                                                      "--case", lcase.path, "(unclosed"], capture_output=True, text=True).stderr


def test_keyword_count(lcase):
    run_script(lcase, "keyword_count.py", "password", "hunter2", "absent-word")
    totals = {r.keyword: r for r in table(lcase, "keyword_totals")}
    assert (totals["password"].occurrences, totals["password"].files) == (2, 1)    # "password" and "Password" (case-insensitive)
    assert totals["hunter2"].occurrences == 2 and totals["absent-word"].occurrences == 0
    hits = table(lcase, "keyword_hits")
    assert {r.path for r in hits} == {"NOTES.TXT"}


def test_bookmark_by_date_lists_then_applies(lcase):
    args = ["--after", "2019-11-13", "--before", "2019-11-14"]
    out = run_script(lcase, "bookmark_by_date.py", *args)
    assert "nothing bookmarked" in out and hfs.open(lcase.path).bookmarks() == []
    run_script(lcase, "bookmark_by_date.py", *args, "--apply", "--folder-name", "Nov 13")
    marks = hfs.open(lcase.path).bookmarks()
    assert len(marks) == len(ROOT) + len(RECYCLE) and {b["folder"] for b in marks} == {"Nov 13"}
    none = run_script(lcase, "bookmark_by_date.py", "--after", "2019-11-14", "--before", "2019-11-15", "--apply")
    assert "(nothing found)" in none


def test_bookmark_hash_set_matches(lcase, tmp_path):
    out = run_script(lcase, "bookmark_hash_set_matches.py")
    assert "scan with a hash set first" in out
    known = tmp_path / "known.txt"
    known.write_text(md5(ROOT["LONE.TXT"]) + "\n")
    lcase.scan(1, known=[str(known)])
    run_script(lcase, "bookmark_hash_set_matches.py", "--apply")
    assert [b["path"] for b in hfs.open(lcase.path).bookmarks()] == ["LONE.TXT"]


def test_export_hash_list_round_trips_into_a_scan(lcase, tmp_path):
    out = tmp_path / "list.txt"
    run_script(lcase, "export_hash_list.py", "--out", str(out))
    lines = out.read_text().split()
    expected = {md5(v) for v in {**ROOT, **RECYCLE}.values() if v and v.count(0) != len(v)}
    assert lines == sorted(set(lines)) and set(lines) == expected
    assert md5(ROOT["DUP1.TXT"]) in lines and lines.count(md5(ROOT["DUP1.TXT"])) == 1
    lcase.scan(1, known=[str(out)])
    assert lcase.scalar("SELECT COUNT(*) FROM hashes WHERE known = 1") > 10
    assert any(l["action"] == "export-hashes" for l in lcase.recent_log(10))


# ------------------------------------------------------------------------------------------------ Photos / Windows artifacts / Timeline
def test_photo_metadata_gps_and_kml_and_distance(lcase, tmp_path):
    kml = tmp_path / "pics.kml"
    run_script(lcase, "photo_metadata_gps.py", "--kml", str(kml))
    rows = {r.path: r for r in table(lcase, "photo_metadata")}
    here = rows["HERE.JPG"]
    assert (here.make, here.model, here.taken) == ("Acme", "Cam One", "2019:11:05 12:34:56")
    assert here.lat == pytest.approx(41.4994, abs=1e-4) and here.lon == pytest.approx(-81.6954, abs=1e-4)
    assert rows["THERE.JPG"].lat == pytest.approx(-33.8688, abs=1e-4) and rows["THERE.JPG"].lon == pytest.approx(151.2093, abs=1e-4)
    assert "FAKE.JPG" not in rows
    text = kml.read_text(encoding="utf-8")
    assert text.count("<Placemark>") == 2 and "-81.6954" in text
    run_script(lcase, "photo_metadata_gps.py", "--near", "41.5,-81.7", "--radius-km", "50")
    near = table(lcase, "photo_metadata")
    assert [r.path for r in near] == ["HERE.JPG"] and near[0].km_from_point < 2


def test_recycle_bin_records_v1_and_v2(lcase):
    run_script(lcase, "recycle_bin_records.py")
    rows = {r.original_path: r for r in table(lcase, "recycle_bin")}
    new, old = rows["C:\\Users\\Bob\\Desktop\\plans.docx"], rows["C:\\Users\\Bob\\Documents\\old.xls"]
    assert (new.size, new.deleted_utc, new.version) == (123456, "2019-11-05 22:17:23", 2)
    assert (old.size, old.deleted_utc, old.version) == (777, "2019-11-05 23:17:23", 1)
    assert len(rows) == 2


def test_timeline_to_csv_with_a_window(lcase, tmp_path):
    out = tmp_path / "t.csv"
    run_script(lcase, "timeline_to_csv.py", "--no-journal", "--from", "2019-11-13", "--to", "2019-11-14", "--csv", str(out))
    with open(out, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    assert rows and all(r["time_utc"].startswith("2019-11-13") for r in rows)
    assert {r["event"] for r in rows} <= {"Created", "Modified", "Accessed", "MFT changed"}
    assert [r["time_utc"] for r in rows] == sorted(r["time_utc"] for r in rows)


def test_file_activity_counts_by_hour(lcase):
    out = run_script(lcase, "file_activity.py")
    assert "By hour of day" in out and "By day of week" in out
    hours = {r.period: r.files for r in hfs.open(lcase.path).sql("SELECT * FROM x_activity_hour")}
    assert sum(hours.values()) == len(ROOT) + len(RECYCLE)       # every live file once
    assert set(hours) == {"18:00"}                                  # all FAT times in the image are 18:29


def test_journal_summary_without_a_journal_says_so(lcase):
    out = run_script(lcase, "journal_summary.py")
    assert "No change-journal records" in out


@needs_demo
def test_journal_summary_and_timeline_on_the_real_demo_case(tmp_path):
    import shutil
    copy = tmp_path / "demo.hfscase"
    shutil.copy(REAL_DEMO_CASE, copy)
    c = hfs.open(str(copy))
    ev = next(e["id"] for e in c.evidence() if "Laptop" in e["label"] or "laptop" in e["path"].lower())
    part = next(v["index"] for v in c.volumes(ev) if v["fs"] == "NTFS" and v["file_count"] and v["file_count"] > 100_000)
    out = run_script(c, "journal_summary.py", "--evidence", str(ev), "--part", str(part), "--reason", "FILE_DELETE", "--from", "2019-11-05", "--to", "2019-11-06")
    assert "journal events" in out and "FILE_DELETE" in out
    csv_path = tmp_path / "tl.csv"
    run_script(c, "timeline_to_csv.py", "--evidence", str(ev), "--part", str(part), "--from", "2019-11-05 00:34", "--to", "2019-11-05 00:35", "--csv", str(csv_path))
    with open(csv_path, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    # Counted independently with SQL over the same minute and volume.
    vid = c.scalar("SELECT id FROM volumes WHERE evidence_id = ? AND idx = ?", ev, part)
    lo, hi = 1572914040, 1572914100  # 2019-11-05 00:34:00 and 00:35:00 UTC
    want_journal = c.scalar("SELECT COUNT(*) FROM usn WHERE volume_id = ? AND time >= ? AND time < ?", vid, lo, hi)
    want_files = sum(c.scalar(f"SELECT COUNT(*) FROM files WHERE volume_id = ? AND NOT is_dir AND NOT deleted AND {col} >= ? AND {col} < ?", vid, lo, hi)
                     for col in ("created", "modified", "accessed", "mft_modified"))
    assert want_journal > 0
    assert sum(r["source"] == "Journal" for r in rows) == want_journal and sum(r["source"] == "File time" for r in rows) == want_files
    assert [r["time_utc"] for r in rows] == sorted(r["time_utc"] for r in rows)
    out = run_script(c, "shadow_copies.py", "--evidence", str(ev), "--part", str(part))
    assert "Shadow copy files" in out
