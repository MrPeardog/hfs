"""The case API: creating, adding images, querying, reading, scanning, bookmarks and script results."""

from __future__ import annotations

import datetime as dt
import hashlib
import struct

import pytest

import hfs

from conftest import BPS, CONTENT, DATA_START, DELETED_CONTENT, FAT_UNIX, SUB_CONTENT, build_fat16, md5


def by_path(case, **kw):
    return {f.path.lower(): f for f in case.files(dirs=True, **kw)}


# ---------------------------------------------------------------------------- creating and opening
def test_create_open_and_refuse_to_overwrite(tmp_path):
    path = str(tmp_path / "c.hfscase")
    c = hfs.create(path, name="Case 7", examiner="A. Person")
    assert (c.name, c.examiner, c.path) == ("Case 7", "A. Person", path)
    assert hfs.open(path).name == "Case 7"
    with pytest.raises(hfs.HfsError, match="refusing to overwrite"):
        hfs.create(path)


def test_opening_something_that_is_not_a_case_is_a_clear_error(tmp_path):
    junk = tmp_path / "junk.hfscase"
    junk.write_bytes(b"not a database at all, just padding " * 10)
    with pytest.raises(hfs.HfsError, match="not a hfs case file"):
        hfs.open(str(junk))
    with pytest.raises(hfs.HfsError, match="no such case file"):
        hfs.open(str(tmp_path / "missing.hfscase"))


def test_context_manager(tmp_path):
    with hfs.create(str(tmp_path / "c.hfscase")) as c:
        assert c.summary()["evidence"] == 0


# ---------------------------------------------------------------------------- adding evidence
def test_add_image_loads_the_listing_and_reports(tmp_path, image_path):
    c = hfs.create(str(tmp_path / "c.hfscase"))
    events = []
    report = c.add_image(str(image_path), label="Disk", progress=lambda *a: events.append(a))
    assert report["evidence_id"] == 1 and report["format"] == "Raw"
    (vol,) = report["volumes"]
    assert (vol["fs"], vol["entries"], vol["note"]) == ("FAT16", 8, None)
    assert any(e[0] == "note" and "partition 0" in e[3] for e in events), events
    s = c.summary()
    assert (s["evidence"], s["volumes"], s["files"], s["folders"], s["deleted"]) == (1, 1, 7, 1, 1)
    (ev,) = c.evidence()
    assert (ev["label"], ev["size_bytes"], ev["hash_verified"]) == ("Disk", 8192 * 512, None)
    with pytest.raises(hfs.HfsError, match="already in this case"):
        c.add_image(str(image_path))


def test_verify_hashes_the_image_and_notes_there_is_nothing_to_compare(case, image_path):
    steps = []
    r = case.verify(1, progress=lambda stage, done, total, note: steps.append((stage, done, total)))
    assert r["md5"] == md5(image_path.read_bytes())
    assert r["sha1"] == hashlib.sha1(image_path.read_bytes()).hexdigest()
    assert r["verified"] is None, "a raw image stores no hash to compare with"
    assert steps and steps[-1][0] == "hashing" and steps[-1][1] == steps[-1][2], steps
    assert case.evidence()[0]["computed_md5"] == r["md5"]


def test_a_changed_image_is_refused(case, image_path):
    original = image_path.read_bytes()
    try:
        image_path.write_bytes(original + b"x")  # the image grows after being added
        with pytest.raises(hfs.HfsError, match="has changed since it was added"):
            case.scan(1)
    finally:
        image_path.write_bytes(original)


# ---------------------------------------------------------------------------- files
def test_files_returns_dataclasses_with_datetimes(case):
    files = by_path(case)
    hello = files["hello.txt"]
    assert isinstance(hello, hfs.File)
    assert (hello.size, hello.is_dir, hello.deleted, hello.extension) == (12, False, False, "txt")
    assert hello.modified == dt.datetime.fromtimestamp(FAT_UNIX, tz=dt.timezone.utc)
    assert hello.modified.tzinfo is not None and hello.mft_modified is None
    assert files["sub"].is_dir and files["_one.txt"].deleted
    assert hello.md5 is None and hello.status is None, "not scanned yet"


def test_file_filters(case):
    names = lambda **kw: sorted(f.name.lower() for f in case.files(**kw))
    # (names are compared lower-case and sorted; "_" sorts before letters, and the deleted file lost its first letter)
    assert names() == ["_one.txt", "big.bin", "empty.dat", "fake.png", "hello.txt", "inner.txt", "photo.jpg"]
    assert names(deleted=False) == ["big.bin", "empty.dat", "fake.png", "hello.txt", "inner.txt", "photo.jpg"]
    assert names(deleted=True) == ["_one.txt"]
    assert names(ext="txt") == ["_one.txt", "hello.txt", "inner.txt"]
    assert names(ext=["jpg", ".PNG"]) == ["fake.png", "photo.jpg"]
    assert names(path_prefix="sub/") == ["big.bin", "inner.txt"]
    assert names(path_prefix="SUB\\") == ["big.bin", "inner.txt"], "case-insensitive and backslash-tolerant"
    assert names(path_like="sub/%.txt") == ["inner.txt"]
    assert names(name_like="%.TXT", deleted=False) == ["hello.txt", "inner.txt"]
    assert names(name_regex=r"^[a-f].*\.(png|dat)$") == ["empty.dat", "fake.png"]
    assert names(name_regex=r"^HELLO") == ["hello.txt"], "the regex ignores case, like Windows file names"
    assert names(min_size=1000) == ["big.bin"]
    assert names(max_size=0) == ["empty.dat"]
    assert [f.name for f in case.files(order_by="-size", limit=2)] == ["BIG.BIN", "PHOTO.JPG"]
    assert [f.name for f in case.files(order_by="name", limit=3)] == ["_ONE.TXT", "BIG.BIN", "EMPTY.DAT"]
    assert [f.name for f in case.files(order_by="size", limit=1, deleted=False)] == ["EMPTY.DAT"]
    assert len(list(case.files(limit=3))) == 3
    assert len(list(case.files(name_regex=".", limit=2))) == 2, "limit also applies with a regex filter"
    assert len(names(dirs=True)) == 8 and names(dirs=True)[-1] == "sub"
    assert names(modified_after=dt.datetime(2019, 11, 13, 18, 29, 52)) == names()
    assert names(modified_after=dt.datetime(2019, 11, 13, 18, 29, 53)) == []
    assert names(modified_before=FAT_UNIX) == [] and len(names(modified_before=FAT_UNIX + 1)) == 7
    assert names(evidence=1, part=0) == names() and names(evidence=2) == []
    with pytest.raises(ValueError):
        list(case.files(order_by="colour"))


def test_like_wildcards_versus_exact_paths(case):
    # In LIKE, "_" is a one-character wildcard; file() and path_prefix match literally.
    assert case.file("SUB/INNER.TXT").name == "INNER.TXT"
    assert case.file("sub\\inner.txt").name == "INNER.TXT"
    assert case.file("sub").is_dir
    assert case.file("no/such/file") is None
    assert case.file("hello.txt", evidence=9) is None
    assert [f.name for f in case.files(path_like="HELLO_TXT")] == ["HELLO.TXT"], "the '_' matched the '.'"
    assert list(case.files(path_prefix="hello_")) == [], "path_prefix does not treat '_' as a wildcard"


def test_read_files_through_the_case(case):
    files = by_path(case)
    for name, data in CONTENT.items():
        assert files[name.lower()].read() == data, name
    assert files["sub/big.bin"].read(max_bytes=10) == SUB_CONTENT["BIG.BIN"][:10]
    assert case.read(files["_one.txt"]) == DELETED_CONTENT["GONE.TXT"]
    with pytest.raises(hfs.HfsError, match="is a folder"):
        files["sub"].read()
    assert files["hello.txt"].streams() == []
    assert case.volume(1) is case.volume(1), "the mounted volume is cached"


def test_a_file_detached_from_its_case_explains_itself(case):
    f = next(iter(case.files()))
    import dataclasses
    loose = dataclasses.replace(f, _case=None)
    with pytest.raises(hfs.HfsError, match="not attached"):
        loose.read()


# ---------------------------------------------------------------------------- scanning
def test_scan_stores_hashes_signatures_and_statuses(case):
    steps = []
    r = case.scan(1, threads=2, progress=lambda *a: steps.append(a))
    assert r["items"] == 6 and r["partition"] == 0 and r["known_matches"] == 0
    # hello/inner (text .txt) and photo.jpg match; fake.png is text under a .png name; empty.dat is empty;
    # big.bin is binary noise with an ambiguous extension, so it is merely Unknown.
    assert r["counts"] == {"Match": 3, "MISMATCH": 1, "Empty": 1, "Unknown": 1}, r["counts"]
    files = by_path(case)
    assert files["hello.txt"].md5 == md5(CONTENT["HELLO.TXT"])
    assert files["hello.txt"].sha256 == hashlib.sha256(CONTENT["HELLO.TXT"]).hexdigest()
    assert files["photo.jpg"].status == "Match" and files["photo.jpg"].sig_type == "JPEG image"
    fake = files["fake.png"]
    assert (fake.status, fake.sig_type) == ("MISMATCH", "Text")
    assert files["empty.dat"].status == "Empty"
    assert files["sub/big.bin"].md5 == md5(SUB_CONTENT["BIG.BIN"])
    assert files["_one.txt"].status is None, "deleted files are skipped unless asked for"
    assert [f.name for f in case.files(status="MISMATCH")] == ["FAKE.PNG"]
    assert [f.name for f in case.files(hashed=False)] == ["_ONE.TXT"]
    assert [f.name for f in case.files(md5=md5(CONTENT["HELLO.TXT"]).upper())] == ["HELLO.TXT"]
    assert case.summary()["hashed"] == 6, "every scanned item, including the empty file, has an MD5"
    assert {a[0] for a in steps} <= {"scanning"}


def test_scan_can_include_deleted_files_and_use_a_hash_list(case, tmp_path):
    hashlist = tmp_path / "known.txt"
    hashlist.write_text(f"# known good\n{md5(CONTENT['HELLO.TXT'])}  hello.txt\n")
    r = case.scan(1, deleted=True, known=[str(hashlist)])
    assert r["items"] == 7 and r["known_matches"] == 1
    files = by_path(case)
    assert files["_one.txt"].md5 == md5(DELETED_CONTENT["GONE.TXT"])
    assert files["hello.txt"].known is True and files["photo.jpg"].known is False
    assert case.summary()["known"] == 1
    assert [a["action"] for a in case.recent_log(3)] == ["scan", "scan-start", "ingest-files"]


def test_scan_size_limit_skips_big_files(case):
    r = case.scan(1, max_size_mb=0)  # 0 MB: every non-empty file is over the limit
    assert r["counts"].get("Skipped") == 5 and r["counts"].get("Empty") == 1
    assert by_path(case)["sub/big.bin"].status == "Skipped"


def test_a_bad_hash_list_is_reported(case, tmp_path):
    with pytest.raises(OSError):
        case.scan(1, known=[str(tmp_path / "nope.txt")])


# ---------------------------------------------------------------------------- queries
def test_sql_rows_support_index_name_and_attribute_access(scanned):
    rows = scanned.sql("SELECT name, size, md5 FROM files f JOIN hashes h ON h.file_id = f.id WHERE f.name = ?", "HELLO.TXT")
    (row,) = rows
    assert row[0] == row["name"] == row.name == "HELLO.TXT"
    assert (row.size, row[1]) == (12, 12)
    assert row.as_dict() == {"name": "HELLO.TXT", "size": 12, "md5": md5(CONTENT["HELLO.TXT"])}
    assert row.keys() == ("name", "size", "md5") and tuple(row) == ("HELLO.TXT", 12, md5(CONTENT["HELLO.TXT"]))
    with pytest.raises(KeyError):
        row["nope"]
    with pytest.raises(AttributeError):
        row.nope
    assert "name='HELLO.TXT'" in repr(row)


def test_sql_parameter_types_round_trip(case):
    ((i, f, s, b, n, t),) = case.sql("SELECT ?, ?, ?, ?, ?, ?", 42, 1.5, "text", b"\x00\x01", None, True)
    assert (i, f, s, b, n, t) == (42, 1.5, "text", b"\x00\x01", None, 1)
    assert case.scalar("SELECT COUNT(*) FROM files WHERE size > ?", 100) == 3
    assert case.scalar("SELECT size FROM files WHERE name = ?", "nope") is None
    with pytest.raises(TypeError):
        case.sql("SELECT ?", object())
    with pytest.raises(OverflowError):
        case.sql("SELECT ?", 2**70)


def test_sql_cannot_change_the_case(case):
    for q in ("DELETE FROM files", "DROP TABLE evidence", "UPDATE meta SET value = 'x'", "INSERT INTO log(at, action) VALUES ('x', 'y')"):
        with pytest.raises(hfs.HfsError):
            case.sql(q)
    assert case.summary()["files"] == 7
    with pytest.raises(hfs.HfsError):
        case.sql("SELECT nonsense FROM nowhere")


def test_injection_in_parameters_is_just_data(case):
    assert case.sql("SELECT ? AS x", "'; DROP TABLE files; --")[0].x == "'; DROP TABLE files; --"
    assert case.summary()["files"] == 7


# ---------------------------------------------------------------------------- recording results
def test_bookmarks_by_file_by_path_and_free_standing(scanned):
    f = scanned.file("sub/inner.txt")
    b1 = scanned.bookmark("a file object", file=f)
    b2 = scanned.bookmark("by path", path="HELLO.TXT", folder="Key")
    b3 = scanned.bookmark("a general note")
    marks = {m["id"]: m for m in scanned.bookmarks()}
    assert marks[b1]["path"] == "SUB/INNER.TXT" and marks[b1]["folder"] == "Scripts" and marks[b1]["evidence"] == "Disk"
    assert (marks[b2]["path"], marks[b2]["folder"]) == ("HELLO.TXT", "Key")
    assert marks[b3]["path"] is None
    with pytest.raises(hfs.HfsError, match="no file at"):
        scanned.bookmark("x", path="not/there.txt")
    with pytest.raises(hfs.HfsError):
        scanned.bookmark("x", path="HELLO.TXT", evidence=99)


def test_bookmark_on_a_path_needs_an_unambiguous_evidence(case, tmp_path, image_path):
    other = tmp_path / "second.dd"
    other.write_bytes(image_path.read_bytes())
    case.add_image(str(other), label="Second")
    with pytest.raises(hfs.HfsError, match="name the evidence"):
        case.bookmark("ambiguous", path="HELLO.TXT")
    assert case.bookmark("explicit", path="HELLO.TXT", evidence=2) > 0


def test_save_table_with_dicts_and_with_columns(case):
    assert case.save_table("findings", [{"path": "a.txt", "score": 3, "note": None}, {"path": "b.txt", "score": 0.5, "note": "x"}]) == 2
    rows = case.sql("SELECT path, score, note FROM x_findings ORDER BY path")
    assert [r.as_dict() for r in rows] == [{"path": "a.txt", "score": 3, "note": None}, {"path": "b.txt", "score": 0.5, "note": "x"}]
    assert case.save_table("pairs", [("k", 1), ("j", 2)], columns=["key", "n"]) == 2
    assert case.scalar("SELECT SUM(n) FROM x_pairs") == 3
    assert case.save_table("findings", [{"path": "only"}]) == 1, "saving again replaces the table"
    assert case.scalar("SELECT COUNT(*) FROM x_findings") == 1
    with pytest.raises(hfs.HfsError):
        case.save_table("pairs", [("k", 1)])  # no columns given for non-dict rows
    for bad in ("a b", "1x", "", 'x"; DROP TABLE files; --'):
        with pytest.raises(hfs.HfsError):
            case.save_table(bad, [{"a": 1}])
    assert case.summary()["files"] == 7, "script tables cannot touch the case's own tables"
    case.save_table("files", [{"a": 1}])  # becomes x_files, leaving files alone
    assert case.summary()["files"] == 7 and case.scalar("SELECT COUNT(*) FROM x_files") == 1


def test_log_entries_from_scripts(case):
    case.log("looked at the photos")
    case.log("manual note", action="note")
    log = case.recent_log(2)
    assert (log[0]["action"], log[0]["detail"]) == ("note", "manual note")
    assert (log[1]["action"], log[1]["detail"]) == ("script", "looked at the photos")


# ---------------------------------------------------------------------------- journal (empty on FAT)
def test_journal_is_empty_for_a_volume_without_one(case):
    assert case.journal() == []
    with pytest.raises(OSError):
        case.load_journal(1)  # FAT has no change journal


def test_timestamps_helpers():
    assert hfs.to_datetime(None) is None
    assert hfs.to_datetime(0) == dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
    assert hfs.to_datetime(FAT_UNIX).isoformat() == "2019-11-13T18:29:52+00:00"


# ---------------------------------------------------------------------------- reloading a listing
def test_reload_replaces_the_listing_and_drops_hash_results(scanned):
    assert scanned.summary()["hashed"] == 6
    ids_before = {f.path: f.id for f in scanned.files(dirs=True)}
    mark = scanned.bookmark("keep me", path="SUB/INNER.TXT")
    r = scanned.reload(1)
    kept = next(b for b in scanned.bookmarks() if b["id"] == mark)
    assert (kept["path"], kept["evidence"]) == ("SUB/INNER.TXT", "Disk"), "the bookmark follows its file through a reload"
    assert (r["evidence_id"], r["partition"], r["entries"]) == (1, 0, 8)
    after = {f.path: f for f in scanned.files(dirs=True)}
    assert set(after) == set(ids_before) and all(f.md5 is None for f in after.values()), "listing is back, results are gone"
    assert scanned.summary()["hashed"] == 0
    assert after["HELLO.TXT"].read() == CONTENT["HELLO.TXT"], "the reloaded listing is readable"
    scanned.scan(1)
    assert scanned.summary()["hashed"] == 6, "scanning again restores the results"
    with pytest.raises(hfs.HfsError):
        scanned.reload(1, part=5)
    assert any(a["action"] == "ingest-files" for a in scanned.recent_log(10))


# ---------------------------------------------------------------------------- time zones
def test_evidence_time_zone_rereads_fat_times(case, tmp_path, image_path):
    "FAT times carry no zone: they are the device's wall clock, read in the evidence item's zone."
    assert case.evidence()[0]["tz"] == "UTC"
    modified = lambda: by_path(case)["hello.txt"].modified  # noqa: E731
    utc = dt.datetime.fromtimestamp(FAT_UNIX, tz=dt.timezone.utc)
    assert modified() == utc

    # 2019-11-13 is winter in New York (EST, UTC-5): the same wall clock is five hours later in UTC.
    assert case.set_timezone(1, "America/New_York") == 8
    assert case.evidence()[0]["tz"] == "America/New_York"
    assert modified() == utc + dt.timedelta(hours=5)
    assert case.set_timezone(1, "Asia/Kolkata") == 8
    assert modified() == utc - dt.timedelta(hours=5, minutes=30)
    # The raw wall clock is kept, so going back to UTC restores the original exactly.
    case.set_timezone(1, "utc")
    assert case.evidence()[0]["tz"] == "UTC" and modified() == utc
    assert any(r["action"] == "set-timezone" for r in case.recent_log(20))

    with pytest.raises(hfs.HfsError, match="unknown time zone"):
        case.set_timezone(1, "Mars/Olympus")
    assert case.evidence()[0]["tz"] == "UTC"

    # Setting the zone while adding the image reads the listing in it from the start.
    other = hfs.create(str(tmp_path / "z.hfscase"))
    other.add_image(str(image_path), label="Disk", tz="America/New_York")
    assert other.evidence()[0]["tz"] == "America/New_York"
    assert by_path(other)["hello.txt"].modified == utc + dt.timedelta(hours=5)
    with pytest.raises(hfs.HfsError, match="unknown time zone"):
        hfs.create(str(tmp_path / "bad.hfscase")).add_image(str(image_path), tz="Nowhere/Land")

    # SQL can show a time on the zone's wall clock; for a FAT file that is the original wall clock again.
    shown = other.scalar(
        "SELECT hfs_local_time(f.modified, e.tz) FROM files f JOIN volumes v ON v.id = f.volume_id "
        "JOIN evidence e ON e.id = v.evidence_id WHERE lower(f.path) = 'hello.txt'"
    )
    assert shown == "2019-11-13 18:29:52"


# ---------------------------------------------------------------------------- carving
def _png(width: int, height: int) -> bytes:
    import zlib

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    raw = b"".join(b"\0" + bytes((x * 7 + y * 13) % 256 for x in range(width * 3)) for y in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def _gif() -> bytes:
    return (b"GIF89a" + bytes([4, 0, 4, 0, 0x80, 0, 0]) + bytes([0, 0, 0, 255, 255, 255])
            + bytes([0x21, 0xF9, 4, 0, 0, 0, 0, 0]) + bytes([0x2C, 0, 0, 0, 0, 4, 0, 4, 0, 0])
            + bytes([2, 3, 0x44, 0x01, 0x05, 0]) + b"\x3b")


def test_carving_finds_deleted_files_in_unallocated_space(tmp_path):
    "Two deleted files whose directory entries are gone from view are found by content, with exact hashes."

    png, gif = _png(20, 20), _gif()
    image = tmp_path / "carve.dd"
    # HELLO.TXT takes cluster 2; the deleted PIC.PNG starts at cluster 3 (1 sector per cluster, so every cluster
    # boundary is a possible start); ANIM.GIF follows at the next free cluster.
    image.write_bytes(build_fat16({"HELLO.TXT": b"hello"}, None, {"PIC.PNG": png, "ANIM.GIF": gif}))
    case = hfs.create(str(tmp_path / "c.hfscase"))
    case.add_image(str(image), label="Card")

    out = tmp_path / "saved"
    report = case.carve(1, out=str(out), progress=lambda *a: None)
    assert report["files"] == 2 and report["by_ext"] == {"gif": 1, "png": 1}
    png_at = (DATA_START + 3 - 2) * BPS
    gif_at = (DATA_START + 3 + -(-len(png) // BPS) - 2) * BPS
    rows = case.carved()
    assert [(r["offset"], r["length"], r["ext"]) for r in rows] == [(png_at, len(png), "png"), (gif_at, len(gif), "gif")]
    assert rows[0]["md5"] == hashlib.md5(png).hexdigest() and rows[0]["sha256"] == hashlib.sha256(png).hexdigest()
    assert rows[1]["sha1"] == hashlib.sha1(gif).hexdigest() and rows[0]["evidence"] == 1 and rows[0]["partition"] == 0
    assert (out / f"{png_at:010d}.png").read_bytes() == png and (out / f"{gif_at:010d}.gif").read_bytes() == gif
    # The listing also still shows the deleted entries (with the same bytes), so the file-system view and the carved
    # view agree about what is there.
    deleted = [f for f in case.files() if f.deleted]
    assert {f.size for f in deleted} == {len(png), len(gif)}

    # Filters and re-running: results are replaced, not added to, and a raw carve of the partition finds the same files.
    assert case.carve(1, types=["gif"])["by_ext"] == {"gif": 1}
    assert [r["ext"] for r in case.carved()] == ["gif"]
    assert case.carve(1, raw=True)["files"] == 2
    assert [r["ext"] for r in case.carved(evidence=1, part=0)] == ["png", "gif"]
    assert case.carved(evidence=2) == []


def test_what_to_carve_for_is_chosen_beforehand_and_can_be_added_to(tmp_path):
    "Pick the kinds of file first; carve again with other kinds, replacing or adding to the earlier results."
    types = {key: (label, group) for key, label, group in hfs.carve_types()}
    assert {"jpg", "png", "gif", "pdf", "zip", "exe"} <= set(types) and types["jpg"][1] == "Pictures"

    png, gif = _png(20, 20), _gif()
    image = tmp_path / "choose.dd"
    image.write_bytes(build_fat16({"HELLO.TXT": b"hello"}, None, {"PIC.PNG": png, "ANIM.GIF": gif}))
    case = hfs.create(str(tmp_path / "c.hfscase"))
    case.add_image(str(image), label="Card")

    case.carve(1, types=["png"])
    assert [r["ext"] for r in case.carved()] == ["png"]
    # Adding: the gif joins the png.
    report = case.carve(1, types=["gif"], append=True)
    assert report["by_ext"] == {"gif": 1} and [r["ext"] for r in case.carved()] == ["png", "gif"]
    # Replacing (the default): only what this carve found.
    case.carve(1, types=["gif"])
    assert [r["ext"] for r in case.carved()] == ["gif"]
    # Choosing something that is not there finds nothing; the log says what was chosen.
    assert case.carve(1, types=["pdf"])["files"] == 0 and case.carved() == []
    assert any("pdf" in entry["detail"] for entry in case.recent_log(5) if entry["action"] == "carve")


def test_bookmark_folders_can_be_renamed_moved_commented_and_deleted(scanned):
    a = scanned.bookmark("one", path="HELLO.TXT", folder="A")
    b = scanned.bookmark("two", folder="A")
    c = scanned.bookmark("three", folder="B")
    assert scanned.rename_bookmark_folder("A", "C") == 2
    folders = {m["id"]: m["folder"] for m in scanned.bookmarks()}
    assert folders == {a: "C", b: "C", c: "B"}
    assert scanned.move_bookmarks([c], "C") == (1, 0)
    assert scanned.set_bookmark_comment([a, b], "reviewed") == 2
    assert {m["comment"] for m in scanned.bookmarks() if m["id"] in (a, b)} == {"reviewed"}
    assert scanned.delete_bookmarks([b]) == 1
    assert scanned.delete_bookmark_folder("C") == 2
    assert scanned.bookmarks() == []
    # Artifact and event rows that are not there are skipped; the folder name is checked.
    assert scanned.bookmark_artifacts([123456], folder="X") == 0
    assert scanned.bookmark_events([123456], folder="X") == 0
    with pytest.raises(hfs.HfsError):
        scanned.rename_bookmark_folder("Nowhere", "Y")
    with pytest.raises(hfs.HfsError):
        scanned.move_bookmarks([1], "  ")
