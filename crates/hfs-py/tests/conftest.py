"""Shared fixtures: a small FAT16 disk image built in pure Python, so the tests need no external evidence."""

from __future__ import annotations

import hashlib
import os
import struct
from pathlib import Path

import pytest

import hfs

BPS, RESERVED, FATS, ROOT_ENTRIES, TOTAL, FAT_SECTORS = 512, 1, 2, 512, 8192, 32
ROOT_SECTORS = ROOT_ENTRIES * 32 // BPS
DATA_START = RESERVED + FATS * FAT_SECTORS + ROOT_SECTORS  # first sector of cluster 2 (1 sector per cluster)

# 2019-11-13 18:29:52 in FAT date/time words (and as Unix seconds).
FAT_DATE = (39 << 9) | (11 << 5) | 13
FAT_TIME = (18 << 11) | (29 << 5) | 26
FAT_UNIX = 1_573_669_792


def short_name(name: str) -> bytes:
    base, _, ext = name.upper().partition(".")
    assert len(base) <= 8 and len(ext) <= 3, name
    return base.ljust(8).encode() + ext.ljust(3).encode()


def dir_entry(name11: bytes, attr: int, cluster: int, size: int, deleted: bool = False) -> bytes:
    e = bytearray(32)
    e[:11] = name11
    if deleted:
        e[0] = 0xE5
    e[11] = attr
    # creation time (14), creation date (16), access date (18), cluster high (20), modified time (22), date (24), cluster low (26)
    struct.pack_into("<H", e, 14, FAT_TIME)
    struct.pack_into("<H", e, 16, FAT_DATE)
    struct.pack_into("<H", e, 18, FAT_DATE)
    struct.pack_into("<H", e, 20, 0)
    struct.pack_into("<H", e, 22, FAT_TIME)
    struct.pack_into("<H", e, 24, FAT_DATE)
    struct.pack_into("<H", e, 26, cluster)
    struct.pack_into("<I", e, 28, size)
    return bytes(e)


def build_fat16(root: dict[str, bytes], sub: dict[str, bytes] | None = None, deleted: dict[str, bytes] | None = None,
                folders: dict[str, dict[str, bytes]] | None = None) -> bytes:
    """A whole-disk FAT16 image: files in the root, a folder SUB with more files, and deleted files (FAT chain freed)."""
    img = bytearray(TOTAL * BPS)
    struct.pack_into("<HBHBHHBHHHII", img, 11, BPS, 1, RESERVED, FATS, ROOT_ENTRIES, TOTAL, 0xF8, FAT_SECTORS, 63, 255, 0, 0)
    img[510:512] = b"\x55\xAA"
    fat = {0: 0xFFF8, 1: 0xFFFF}
    next_cluster = [2]

    def place(data: bytes, chained: bool) -> int:
        n = max(1, -(-len(data) // BPS)) if data else 0
        if n == 0:
            return 0
        first = next_cluster[0]
        next_cluster[0] += n
        for i in range(n):
            c = first + i
            at = (DATA_START + c - 2) * BPS
            img[at:at + BPS] = data[i * BPS:(i + 1) * BPS].ljust(BPS, b"\0")
            if chained:
                fat[c] = c + 1 if i + 1 < n else 0xFFFF
        return first

    def dir_bytes(entries: list[bytes]) -> bytes:
        return b"".join(entries)

    root_entries: list[bytes] = []
    for name, data in root.items():
        root_entries.append(dir_entry(short_name(name), 0x20, place(data, True), len(data)))
    if sub:
        sub_cluster = next_cluster[0]
        next_cluster[0] += 1
        fat[sub_cluster] = 0xFFFF
        sub_entries = [dir_entry(b".          ", 0x10, sub_cluster, 0), dir_entry(b"..         ", 0x10, 0, 0)]
        for name, data in sub.items():
            sub_entries.append(dir_entry(short_name(name), 0x20, place(data, True), len(data)))
        at = (DATA_START + sub_cluster - 2) * BPS
        img[at:at + len(sub_entries) * 32] = dir_bytes(sub_entries)
        root_entries.append(dir_entry(b"SUB        ", 0x10, sub_cluster, 0))
    for dname, files in (folders or {}).items():  # more one-cluster folders (at most 14 files each)
        d_cluster = next_cluster[0]
        next_cluster[0] += 1
        fat[d_cluster] = 0xFFFF
        d_entries = [dir_entry(b".          ", 0x10, d_cluster, 0), dir_entry(b"..         ", 0x10, 0, 0)]
        for name, data in files.items():
            d_entries.append(dir_entry(short_name(name), 0x20, place(data, True), len(data)))
        at = (DATA_START + d_cluster - 2) * BPS
        img[at:at + len(d_entries) * 32] = dir_bytes(d_entries)
        root_entries.append(dir_entry(short_name(dname) if "." in dname else dname.upper().ljust(11).encode(), 0x10, d_cluster, 0))
    for name, data in (deleted or {}).items():
        root_entries.append(dir_entry(short_name(name), 0x20, place(data, False), len(data), deleted=True))

    root_at = (RESERVED + FATS * FAT_SECTORS) * BPS
    img[root_at:root_at + len(root_entries) * 32] = dir_bytes(root_entries)
    for f in range(FATS):
        base = (RESERVED + f * FAT_SECTORS) * BPS
        for c, v in fat.items():
            struct.pack_into("<H", img, base + c * 2, v)
    return bytes(img)


CONTENT = {
    "HELLO.TXT": b"Hello, hfs!\n",
    "PHOTO.JPG": b"\xFF\xD8\xFF\xE0" + bytes(range(256)) * 3,  # a JPEG header followed by 768 bytes
    "FAKE.PNG": b"this text is not a PNG image\n" * 10,       # extension says PNG, content is text
    "EMPTY.DAT": b"",
}
SUB_CONTENT = {"INNER.TXT": b"inner file\n", "BIG.BIN": bytes((i * 7) % 251 for i in range(5000))}
DELETED_CONTENT = {"GONE.TXT": b"this one was deleted\n"}


@pytest.fixture(scope="session")
def image_path(tmp_path_factory) -> Path:
    p = tmp_path_factory.mktemp("img") / "disk.dd"
    p.write_bytes(build_fat16(CONTENT, SUB_CONTENT, DELETED_CONTENT))
    return p


@pytest.fixture()
def case(tmp_path, image_path):
    c = hfs.create(str(tmp_path / "t.hfscase"), name="Test", examiner="Tester")
    c.add_image(str(image_path), label="Disk")
    return c


@pytest.fixture()
def scanned(case):
    case.scan(1)
    return case


def md5(b: bytes) -> str:
    return hashlib.md5(b).hexdigest()


# Optional real evidence: tests that need it are skipped when it is absent.
REAL_CARD = Path(os.environ.get("HFS_TEST_CARD", r"E:\Autopsy training DATA_IMAGE\device2_mediacard.e01"))
REAL_DEMO_CASE = Path(os.environ.get("HFS_TEST_DEMO_CASE", r"J:\CLAUDE SHARED\msp\_work\demo.hfscase"))
needs_card = pytest.mark.skipif(not REAL_CARD.exists(), reason="media card image not available")
needs_demo = pytest.mark.skipif(not REAL_DEMO_CASE.exists(), reason="demo case not available")
