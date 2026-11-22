"""Prefetch, shell link and browser-history parsers and scripts.

The synthetic files are built here from the public format descriptions (not with the parsers' own code); the real-image
tests (skipped when the demo case is absent) check the parsers against files whose true content is known from other
evidence: the Prefetch size field and signature, file timestamps, the downloaded installer's own creation time."""

from __future__ import annotations

import datetime as dt
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

import hfs
from hfs import library
from hfs.parsers import browser, lnk, prefetch

from conftest import REAL_DEMO_CASE, build_fat16, needs_demo

UTC = dt.timezone.utc


def ft(t: dt.datetime) -> int:
    return int((t - dt.datetime(1601, 1, 1, tzinfo=UTC)).total_seconds() * 10_000_000)


# ------------------------------------------------------------------------------------------------ builders
def build_lnk(target: str, *, size=1234, created=None, accessed=None, written=None, drive_type=2, serial=0x52FCEE23, label="STICK",
              args="", workdir="", machine="LAPTOP-01", mac=bytes.fromhex("001122334455"), object_time=None) -> bytes:
    flags = 0x02 | 0x08 | 0x10 | 0x20 | 0x80          # link info, relative path, working dir, arguments, unicode strings
    header = struct.pack("<I16sIIQQQIiIH10x", 0x4C, bytes.fromhex("0114020000000000c000000000000046"), flags, 0x20,
                         ft(created) if created else 0, ft(accessed) if accessed else 0, ft(written) if written else 0, size, 0, 1, 0)
    base, suffix = target.rsplit("\\", 1)[0] + "\\", target.rsplit("\\", 1)[1]
    label_b = label.encode("cp1252") + b"\0"
    vol = struct.pack("<IIII", 0x10 + len(label_b), drive_type, serial, 0x10) + label_b
    local = base.encode("cp1252") + b"\0"
    suffix_b = suffix.encode("cp1252") + b"\0"
    hdr_size = 0x1C
    vol_off = hdr_size
    local_off = vol_off + len(vol)
    suffix_off = local_off + len(local)
    info_size = suffix_off + len(suffix_b)
    info = struct.pack("<7I", info_size, hdr_size, 1, vol_off, local_off, 0, suffix_off) + vol + local + suffix_b
    def sd(s: str) -> bytes:
        return struct.pack("<H", len(s)) + s.encode("utf-16-le")
    strings = sd(".\\" + suffix) + sd(workdir) + sd(args)
    # Tracker data block: machine id (16), then the file and birth droid GUIDs (volume + file object id each).
    ts = (object_time or dt.datetime(2019, 11, 5, 12, 0, 0, tzinfo=UTC))
    ticks = int((ts - dt.datetime(1582, 10, 15, tzinfo=UTC)).total_seconds() * 10_000_000)
    file_guid = uuid.UUID(fields=(ticks & 0xFFFFFFFF, (ticks >> 32) & 0xFFFF, ((ticks >> 48) & 0x0FFF) | 0x1000, 0x80, 0x01, int.from_bytes(mac, "big")))
    vol_guid = uuid.UUID("11111111-2222-3333-4444-555555555555")
    tracker = struct.pack("<II", 0x60, 0xA0000003) + struct.pack("<II", 0x58, 0) + machine.encode().ljust(16, b"\0") + vol_guid.bytes_le + file_guid.bytes_le + vol_guid.bytes_le + file_guid.bytes_le
    return header + info + strings + tracker + struct.pack("<I", 0)


def build_prefetch(exe: str, runs: list[dt.datetime], run_count: int, files: list[str], version: int = 30) -> bytes:
    """An uncompressed Prefetch file of the given version (17, 23, 26 or 30), laid out as libscca documents it."""
    first_run, n_slots, count_at, vol_size = {17: (0x78, 1, 0x90, 0x28), 23: (0x80, 1, 0x98, 0x68), 26: (0x80, 8, 0xD0, 0x68), 30: (0x80, 8, 0xC8, 0x60)}[version]
    info_end = {17: 0x98, 23: 0xF0, 26: 0x130, 30: 0x128}[version]
    entry = 20 if version == 17 else 32
    names = b"".join((p + "\0").encode("utf-16-le") for p in files)
    metrics_off = info_end
    metrics = b""
    name_at = 0
    for p in files:
        e = bytearray(entry)
        struct.pack_into("<II", e, 4 if version == 17 else 12, name_at, len(p))
        metrics += bytes(e)
        name_at += (len(p) + 1) * 2
    chains_off = metrics_off + len(metrics)
    names_off = chains_off + 12 * len(files)
    vols_off = names_off + len(names)
    dev = "\\VOLUME{01d58e99defaee6d-eadf4e9e}\0".encode("utf-16-le")
    vol_rec = struct.pack("<IIQI", vol_size, len(dev) // 2, ft(dt.datetime(2019, 10, 29, tzinfo=UTC)), 0xEADF4E9E).ljust(vol_size, b"\0")
    # the device path sits after the record: its offset is relative to the volumes block
    vol_rec = struct.pack("<IIQI", vol_size, len(dev) // 2, ft(dt.datetime(2019, 10, 29, tzinfo=UTC)), 0xEADF4E9E).ljust(vol_size, b"\0") + dev
    body = bytearray(info_end) + metrics + bytes(12 * len(files)) + names + vol_rec
    struct.pack_into("<I4sII", body, 0, version, b"SCCA", 0x0F, len(body))
    body[16:16 + 60] = (exe.encode("utf-16-le") + b"\0\0").ljust(60, b"\0")[:60]
    struct.pack_into("<I", body, 0x4C, 0x9E1B0240)
    struct.pack_into("<9I", body, 0x54, metrics_off, len(files), chains_off, len(files), names_off, len(names), vols_off, 1, vol_size + len(dev))
    for i, t in enumerate(runs[:n_slots]):
        struct.pack_into("<Q", body, first_run + 8 * i, ft(t))
    struct.pack_into("<I", body, count_at, run_count)
    return bytes(body)


def make_history_db(path: Path, *, wal: bool = False) -> sqlite3.Connection:
    """A Chromium-style History database with two visits, a download (with its URL chain) and a search term."""
    def wk(t: dt.datetime) -> int:
        return int((t - dt.datetime(1601, 1, 1, tzinfo=UTC)).total_seconds() * 1_000_000)
    db = sqlite3.connect(path)
    if wal:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=0")
    db.executescript("""
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
        CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER);
        CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, current_path TEXT, start_time INTEGER, end_time INTEGER, received_bytes INTEGER,
                                total_bytes INTEGER, state INTEGER, danger_type INTEGER, referrer TEXT, tab_url TEXT, mime_type TEXT);
        CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT);
        CREATE TABLE keyword_search_terms (keyword_id INTEGER, url_id INTEGER, term TEXT, normalized_term TEXT);
    """)
    t1, t2 = dt.datetime(2019, 11, 5, 10, 0, 0, tzinfo=UTC), dt.datetime(2019, 11, 6, 11, 30, 0, tzinfo=UTC)
    db.execute("INSERT INTO urls VALUES (1, 'https://example.com/start', 'Example Start', 2, 0, ?, 0)", (wk(t2),))
    db.execute("INSERT INTO urls VALUES (2, 'https://www.google.com/search?q=secret+tool', 'secret tool - Google Search', 1, 1, ?, 0)", (wk(t1),))
    db.execute("INSERT INTO visits VALUES (1, 1, ?, 0, 0)", (wk(t2),))
    db.execute("INSERT INTO visits VALUES (2, 2, ?, 0, 1)", (wk(t1),))   # transition 1 = typed
    db.execute("INSERT INTO downloads VALUES (1, 'C:\\\\Users\\\\Bob\\\\Downloads\\\\tool.zip', 'C:\\\\Users\\\\Bob\\\\Downloads\\\\tool.zip', ?, ?, 4096, 4096, 1, 0, 'https://example.com/start', '', 'application/zip')", (wk(t2), wk(t2 + dt.timedelta(seconds=5))))
    db.execute("INSERT INTO downloads_url_chains VALUES (1, 0, 'https://cdn.example.com/redirect')")
    db.execute("INSERT INTO downloads_url_chains VALUES (1, 1, 'https://cdn.example.com/tool.zip')")
    db.execute("INSERT INTO keyword_search_terms VALUES (2, 2, 'secret tool', 'secret tool')")
    db.commit()
    return db


def make_places_db(path: Path) -> None:
    def us(t: dt.datetime) -> int:
        return int(t.timestamp() * 1_000_000)
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER);
        CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER, visit_type INTEGER);
    """)
    db.execute("INSERT INTO moz_places VALUES (1, 'https://mozilla.org/', 'Mozilla', 1)")
    db.execute("INSERT INTO moz_historyvisits VALUES (1, 1, ?, 2)", (us(dt.datetime(2019, 11, 7, 9, 15, 0, tzinfo=UTC)),))
    db.commit()
    db.close()


# ------------------------------------------------------------------------------------------------ parsers on synthetic files
def test_lnk_parser_reads_target_volume_machine_and_object_id():
    created, accessed, written = (dt.datetime(2019, 11, 5, 8, 0, 0, tzinfo=UTC), dt.datetime(2019, 11, 6, 9, 0, 0, tzinfo=UTC), dt.datetime(2019, 11, 4, 7, 30, 0, tzinfo=UTC))
    raw = build_lnk("E:\\Docs\\plan.txt", size=777, created=created, accessed=accessed, written=written, args="--open", workdir="E:\\Docs")
    l = lnk.parse(raw)
    assert l["target"] == "E:\\Docs\\plan.txt" and l["target_size"] == 777
    assert (l["target_created"], l["target_accessed"], l["target_modified"]) == (created, accessed, written)
    assert (l["drive_type"], l["drive_serial"], l["volume_label"]) == ("removable", "52FCEE23", "STICK")
    assert (l["arguments"], l["working_dir"], l["relative_path"]) == ("--open", "E:\\Docs", ".\\plan.txt")
    assert l["machine"] == "LAPTOP-01" and l["object_mac"] == "00:11:22:33:44:55"
    assert l["object_time"] == dt.datetime(2019, 11, 5, 12, 0, 0, tzinfo=UTC)


def test_lnk_parser_rejects_other_data():
    with pytest.raises(hfs.HfsError):
        lnk.parse(b"MZ" + bytes(200))
    with pytest.raises(hfs.HfsError):
        lnk.parse(b"")


@pytest.mark.parametrize("version", [17, 23, 26, 30])
def test_prefetch_parser_reads_every_supported_version(version):
    runs = [dt.datetime(2019, 11, 12, 20, 20, 16, tzinfo=UTC), dt.datetime(2019, 11, 4, 23, 45, 47, tzinfo=UTC), dt.datetime(2019, 10, 31, 3, 51, 22, tzinfo=UTC)]
    files = ["\\VOLUME{01d58e99defaee6d-eadf4e9e}\\WINDOWS\\SYSTEM32\\NTDLL.DLL", "\\VOLUME{01d58e99defaee6d-eadf4e9e}\\PROGRAM FILES\\TOOL\\TOOL.EXE"]
    p = prefetch.parse(build_prefetch("TOOL.EXE", runs, 3, files, version))
    assert (p["version"], p["executable"], p["run_count"], p["path_hash"]) == (version, "TOOL.EXE", 3, "9E1B0240")
    assert p["last_runs"] == (runs if version >= 26 else runs[:1])
    assert p["files"] == files
    assert p["volumes"][0]["device_path"] == "\\VOLUME{01d58e99defaee6d-eadf4e9e}" and p["volumes"][0]["serial"] == "EADF4E9E"


def test_prefetch_parser_rejects_other_data():
    with pytest.raises(hfs.HfsError):
        prefetch.parse(b"\x00" * 300)
    with pytest.raises(hfs.HfsError):
        prefetch.parse(b"MAM\x04" + struct.pack("<I", 10) + b"junk")


def test_browser_parser_reads_chromium_visits_downloads_and_searches(tmp_path):
    db = make_history_db(tmp_path / "History")
    db.close()
    r = browser.read((tmp_path / "History").read_bytes(), path="Users/Bob/AppData/Local/Google/Chrome/User Data/Default/History")
    assert r["browser"] == "Chrome"
    assert [(v["time"], v["url"], v["how"]) for v in r["visits"]] == [
        (dt.datetime(2019, 11, 5, 10, 0, tzinfo=UTC), "https://www.google.com/search?q=secret+tool", "typed"),
        (dt.datetime(2019, 11, 6, 11, 30, tzinfo=UTC), "https://example.com/start", "link"),
    ]
    d = r["downloads"][0]
    assert d["target"].endswith("tool.zip") and d["url"] == "https://cdn.example.com/tool.zip" and d["total"] == 4096 and d["state"] == "complete"
    assert d["start"] == dt.datetime(2019, 11, 6, 11, 30, tzinfo=UTC) and d["end"] == dt.datetime(2019, 11, 6, 11, 30, 5, tzinfo=UTC)
    assert [(s["term"], s["time"]) for s in r["searches"]] == [("secret tool", dt.datetime(2019, 11, 5, 10, 0, tzinfo=UTC))]


def test_browser_parser_reads_firefox_places(tmp_path):
    make_places_db(tmp_path / "places.sqlite")
    r = browser.read((tmp_path / "places.sqlite").read_bytes(), path="Users/Bob/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/places.sqlite")
    assert r["browser"] == "Firefox"
    assert [(v["time"], v["url"], v["how"], v["title"]) for v in r["visits"]] == [(dt.datetime(2019, 11, 7, 9, 15, tzinfo=UTC), "https://mozilla.org/", "typed", "Mozilla")]


def test_browser_parser_includes_rows_that_exist_only_in_the_wal(tmp_path):
    db = make_history_db(tmp_path / "History", wal=True)       # kept open: nothing is checkpointed into the main file
    main, wal = (tmp_path / "History").read_bytes(), (tmp_path / "History-wal").read_bytes()
    assert len(wal) > 0
    with pytest.raises(hfs.HfsError):          # the main file alone holds no tables yet: everything is still in the log
        browser.read(main)
    with_wal = browser.read(main, wal)
    db.close()
    assert len(with_wal["visits"]) == 2 and len(with_wal["downloads"]) == 1
    with pytest.raises(hfs.HfsError):
        browser.read(b"not a database at all, just text" * 10)
    other = tmp_path / "other.db"
    c = sqlite3.connect(other)
    c.execute("CREATE TABLE t (x)")
    c.commit()
    c.close()
    with pytest.raises(hfs.HfsError, match="not a Chromium or Firefox"):
        browser.read(other.read_bytes())


# ------------------------------------------------------------------------------------------------ scripts on an image
@pytest.fixture(scope="module")
def artifact_image(tmp_path_factory) -> Path:
    tmp = tmp_path_factory.mktemp("artifacts")
    make_history_db(tmp / "History").close()
    make_places_db(tmp / "places")
    runs = [dt.datetime(2019, 11, 12, 20, 20, 16, tzinfo=UTC), dt.datetime(2019, 11, 4, 23, 45, 47, tzinfo=UTC)]
    root = {
        "TOOL.PF": build_prefetch("TOOL.EXE", runs, 2, ["\\VOLUME{01d58e99defaee6d-eadf4e9e}\\WINDOWS\\SYSTEM32\\NTDLL.DLL", "\\VOLUME{01d58e99defaee6d-eadf4e9e}\\USERS\\BOB\\SECRET.DOC"]),
        "OTHER.PF": build_prefetch("OTHER.EXE", runs[:1], 1, ["\\VOLUME{x}\\A.DLL"], version=23),
        "NOTES.TXT": b"hello\n",
        "BAD.LNK": b"this is not a link" * 10,
    }
    recent = {
        "STICK.LNK": build_lnk("E:\\Docs\\plan.txt", created=dt.datetime(2019, 11, 5, 8, 0, tzinfo=UTC), written=dt.datetime(2019, 11, 4, 7, 30, tzinfo=UTC), drive_type=2, serial=0x52FCEE23, label="SUPERSECURE"),
        "DISK.LNK": build_lnk("C:\\Windows\\notepad.exe", drive_type=3, serial=0x01020304, label="OS", machine="LAPTOP-01"),
    }
    chrome = {"HISTORY": (tmp / "History").read_bytes()}
    ff = {"PLACES.SQL": (tmp / "places").read_bytes()}
    p = tmp / "artifacts.dd"
    p.write_bytes(build_fat16(root, folders={"RECENT": recent, "CHROME": chrome, "FOX": ff}))
    return p


@pytest.fixture()
def acase(tmp_path, artifact_image):
    c = hfs.create(str(tmp_path / "a.hfscase"), name="Artifacts", examiner="T")
    c.add_image(str(artifact_image), label="Art")
    return c


def run_script(acase, script: str, *args: str) -> str:
    path = next(s["path"] for s in library.scripts() if s["file"] == script)
    r = subprocess.run([sys.executable, "-m", "hfs", "run", path, "--case", acase.path, *args], capture_output=True, text=True, timeout=300,
                       env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    assert r.returncode == 0, f"{script}: {r.stdout}\n{r.stderr}"
    return r.stdout


def table(acase, name: str):
    return hfs.open(acase.path).sql(f"SELECT * FROM x_{name}")


def test_prefetch_script_lists_runs_programs_and_loaded_files(acase):
    out = run_script(acase, "prefetch_executions.py")
    runs = [(r.run_utc, r.executable, r.run_number, r.run_count) for r in table(acase, "prefetch_runs")]
    assert runs == [("2019-11-12 20:20:16", "TOOL.EXE", 2, 2), ("2019-11-12 20:20:16", "OTHER.EXE", 1, 1), ("2019-11-04 23:45:47", "TOOL.EXE", 1, 2)] or \
           sorted(runs) == sorted([("2019-11-12 20:20:16", "TOOL.EXE", 2, 2), ("2019-11-12 20:20:16", "OTHER.EXE", 1, 1), ("2019-11-04 23:45:47", "TOOL.EXE", 1, 2)])
    progs = {r.executable: r for r in table(acase, "prefetch_programs")}
    assert progs["TOOL.EXE"].files_loaded == 2 and progs["TOOL.EXE"].first_recorded_utc == "2019-11-04 23:45:47" and progs["OTHER.EXE"].version == 23
    assert "1 file(s) could not be read" not in out and "BAD.LNK" not in out
    run_script(acase, "prefetch_executions.py", "--files", "--contains", "secret")
    assert [(r.executable, r.file_loaded.rsplit("\\", 1)[-1]) for r in table(acase, "prefetch_files_loaded")] == [("TOOL.EXE", "SECRET.DOC")]
    run_script(acase, "prefetch_executions.py", "--exe", "other")
    assert {r.executable for r in table(acase, "prefetch_runs")} == {"OTHER.EXE"}


def test_lnk_script_lists_links_and_volumes(acase):
    out = run_script(acase, "lnk_files.py")
    rows = {r.link: r for r in table(acase, "lnk_files")}
    assert set(rows) == {"RECENT/STICK.LNK", "RECENT/DISK.LNK"}
    stick = rows["RECENT/STICK.LNK"]
    assert (stick.target, stick.drive_type, stick.drive_serial, stick.volume_label) == ("E:\\Docs\\plan.txt", "removable", "52FCEE23", "SUPERSECURE")
    assert stick.target_created_utc == "2019-11-05 08:00:00" and stick.target_modified_utc == "2019-11-04 07:30:00" and stick.object_mac == "00:11:22:33:44:55"
    assert "52FCEE23  removable" in out and "not shortcut files" in out        # BAD.LNK is counted, not listed
    run_script(acase, "lnk_files.py", "--removable")
    assert [r.link for r in table(acase, "lnk_files")] == ["RECENT/STICK.LNK"]
    run_script(acase, "lnk_files.py", "--recent", "--target", "NOTEPAD")
    assert [r.link for r in table(acase, "lnk_files")] == ["RECENT/DISK.LNK"]


def test_browser_script_reads_chrome_and_firefox_and_filters(acase):
    out = run_script(acase, "browser_history.py", "--also", "places.sql")
    assert "Chrome" in out and "Firefox" in out
    visits = {(r.browser, r.url): r for r in table(acase, "browser_visits")}
    assert ("Chrome", "https://example.com/start") in visits and ("Firefox", "https://mozilla.org/") in visits
    assert visits[("Firefox", "https://mozilla.org/")].time_utc == "2019-11-07 09:15:00" and visits[("Chrome", "https://www.google.com/search?q=secret+tool")].how == "typed"
    dl = table(acase, "browser_downloads")
    assert len(dl) == 1 and dl[0].from_url == "https://cdn.example.com/tool.zip" and dl[0].bytes == 4096
    assert [r.term for r in table(acase, "browser_searches")] == ["secret tool"]
    run_script(acase, "browser_history.py", "--also", "places.sql", "--from", "2019-11-06", "--to", "2019-11-07")
    assert [r.url for r in table(acase, "browser_visits")] == ["https://example.com/start"]
    run_script(acase, "browser_history.py", "--contains", "secret")
    assert [r.term for r in table(acase, "browser_searches")] == ["secret tool"] and len(table(acase, "browser_visits")) == 1
    run_script(acase, "browser_history.py", "--also", "places.sql", "--browser", "firefox")
    assert {r.browser for r in table(acase, "browser_visits")} == {"Firefox"}


# ------------------------------------------------------------------------------------------------ real images
@needs_demo
def test_every_real_prefetch_file_decompresses_and_parses():
    case = hfs.open(str(REAL_DEMO_CASE))
    n = compressed = 0
    for f in case.files(ext="pf", deleted=False):
        raw = f.read()
        p = prefetch.parse(raw)
        n += 1
        compressed += raw[:3] == b"MAM"
        # The file states its own size and name; both must agree with the decoded data and the file name.
        data = hfs._native.prefetch_decompress(raw)
        assert struct.unpack_from("<I", data, 12)[0] == len(data) == p["size"]
        assert p["executable"] and p["last_runs"] and 0 < p["run_count"] < 100_000 and p["files"], f.path
        assert f.name.upper().startswith(p["executable"][:16].upper()[:16]) or p["executable"].upper() in f.name.upper(), (f.name, p["executable"])
    assert n > 300 and compressed == n


@needs_demo
def test_real_artifacts_tell_one_consistent_story(tmp_path):
    case = hfs.open(str(REAL_DEMO_CASE))
    ev = next(e["id"] for e in case.evidence() if "laptop" in e["path"].lower())
    vol = next(v["index"] for v in case.volumes(ev) if v["fs"] == "NTFS" and (v["file_count"] or 0) > 100_000)
    # Prefetch: VeraCrypt ran five times; the last run is within seconds of the Prefetch file's own modified time.
    pf = next(case.files(evidence=ev, part=vol, path_like="%Prefetch/VERACRYPT.EXE-%.pf"))
    p = prefetch.parse(pf.read())
    assert p["run_count"] == 5 and len(p["last_runs"]) == 5
    assert 0 <= (pf.modified - p["last_runs"][0]).total_seconds() <= 30
    assert abs((pf.created - p["last_runs"][-1]).total_seconds()) <= 30        # the first run created the file
    # Chrome: the VeraCrypt installer's download starts at the installer file's own creation time.
    hist = next(case.files(evidence=ev, part=vol, path_like="%Chrome/User Data/Default/History"))
    h = browser.read(hist.read(), path=hist.path)
    d = next(x for x in h["downloads"] if x["target"].endswith("VeraCrypt Setup 1.24-Hotfix1.exe"))
    installer = case.file("Users/AntiRenzik/Downloads/VeraCrypt Setup 1.24-Hotfix1.exe", evidence=ev, part=vol)
    assert abs((d["start"] - installer.created).total_seconds()) <= 2
    assert any(s["term"] == "veracrypt" for s in h["searches"])
    # The browser parser agrees with SQLite itself on the number of visits in the same file.
    exported = tmp_path / "History"
    exported.write_bytes(hist.read())
    count = sqlite3.connect(exported).execute("SELECT COUNT(*) FROM visits").fetchone()[0]
    assert len(h["visits"]) == count > 100
    # LNK: the USB stick shortcut.
    link = lnk.parse(next(case.files(evidence=ev, part=vol, path_like="%Recent/HOWTO.lnk")).read())
    assert (link["target"], link["target_size"], link["drive_type"], link["drive_serial"], link["volume_label"]) == ("E:\\HOWTO.txt", 119, "removable", "52FCEE23", "SUPERSECURE")


def test_library_has_the_new_scripts():
    names = {s["file"] for s in library.scripts()}
    assert {"prefetch_executions.py", "lnk_files.py", "browser_history.py"} <= names


# ------------------------------------------------------------------------------------------------ Wi-Fi profiles
WLAN = """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>{name}</name>
  <SSIDConfig><SSID><hex>{hex}</hex><name>{name}</name></SSID><nonBroadcast>{hidden}</nonBroadcast></SSIDConfig>
  <connectionType>ESS</connectionType><connectionMode>{mode}</connectionMode>
  <MSM><security><authEncryption><authentication>{auth}</authentication><encryption>{enc}</encryption><useOneX>false</useOneX></authEncryption>
  {key}</security></MSM>
</WLANProfile>
"""
KEY = "<sharedKey><keyType>passPhrase</keyType><protected>true</protected><keyMaterial>01000000D08C9DDF0115D1118C7A00C04FC297EB</keyMaterial></sharedKey>"


@pytest.fixture(scope="module")
def wifi_image(tmp_path_factory) -> Path:
    def prof(name, auth, enc, mode="auto", hidden="false", key=KEY):
        return WLAN.format(name=name, hex=name.encode().hex().upper(), auth=auth, enc=enc, mode=mode, hidden=hidden, key=key).encode()
    files = {"HOME.XML": prof("HomeNet", "WPA2PSK", "AES"), "CAFE.XML": prof("Cafe Guest", "open", "none", mode="manual", key=""),
             "OTHER.XML": b"<?xml version='1.0'?><settings><name>not a wifi profile</name></settings>" + b" " * 60, "BROKEN.XML": b"<WLANProfile><name>x" + b" " * 120}
    p = tmp_path_factory.mktemp("wifi") / "wifi.dd"
    p.write_bytes(build_fat16({"README.TXT": b"x"}, folders={"WLANSVC": files}))
    return p


def test_wifi_profiles_script(tmp_path, wifi_image):
    c = hfs.create(str(tmp_path / "w.hfscase"), name="Wifi", examiner="T")
    c.add_image(str(wifi_image), label="W")
    out = run_script(c, "wifi_profiles.py")
    rows = {r.ssid: r for r in table(c, "wifi_profiles")}
    assert set(rows) == {"HomeNet", "Cafe Guest"}
    home, cafe = rows["HomeNet"], rows["Cafe Guest"]
    assert (home.authentication, home.encryption, home.connection_mode, home.key_type, home.key_stored, home.key_protected) == ("WPA2PSK", "AES", "auto", "passPhrase", 1, "true")
    assert home.ssid_hex == b"HomeNet".hex().upper() and home.hidden_network == "false"
    assert (cafe.authentication, cafe.encryption, cafe.connection_mode, cafe.key_stored) == ("open", "none", "manual", 0)
    assert "1 XML file(s)" in out and "01000000D08C" not in out          # the broken file is counted; key material is never printed
    assert all("01000000D08C" not in str(v) for r in table(c, "wifi_profiles") for v in r)
    run_script(c, "wifi_profiles.py", "--ssid", "cafe")
    assert [r.ssid for r in table(c, "wifi_profiles")] == ["Cafe Guest"]
