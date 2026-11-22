"""Recycle Bin Records

Category: Windows Artifacts
Mirrors: Forensic Explorer "INFO2 Finder" (the purpose only; this reads the modern `$I` records)

When a file is deleted to the Recycle Bin, Windows (Vista and later) keeps a small `$I` record next to the renamed content
(`$R...`): the file's original full path, its size and the time it was deleted. This lists them. Each record is the
version-1 layout (Vista/7/8: a fixed 520-byte path) or version-2 (Windows 10: a length and then the path). The folder
the record sits in is named for the user's SID. Times are UTC.
"""

import datetime as dt
import struct

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--deleted", action="store_true", help="include $I records that were themselves deleted")
run.parse()
a = run.args


def filetime(ft: int):
    if ft <= 0 or ft > 2650467743999999999:
        return None
    try:
        return dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=ft // 10)
    except OverflowError:
        return None


def parse(data: bytes):
    if len(data) < 24:
        return None
    version, size, ft = struct.unpack_from("<QQQ", data, 0)
    if version == 1:
        path = data[24:24 + 520].decode("utf-16-le", "replace").split("\0")[0]
    elif version == 2 and len(data) >= 28:
        n = struct.unpack_from("<I", data, 24)[0]
        path = data[28:28 + n * 2].decode("utf-16-le", "replace").split("\0")[0]
    else:
        return None
    return version, path, size, filetime(ft)


rows = []
for f in run.files(deleted=None if a.deleted else False, name_like="$I%", min_size=24, max_size=2048):
    if "$recycle.bin" not in f.path.lower():
        continue
    parsed = parse(f.read())
    if not parsed:
        continue
    version, original, size, when = parsed
    parts = f.path.split("/")
    rows.append({"deleted_utc": kit.iso(when), "original_path": original, "size": size, "user_sid": parts[-2] if len(parts) > 1 else "",
                 "record": f.path, "version": version, "record_deleted": f.deleted})
rows.sort(key=lambda r: r["deleted_utc"] or "")
run.report("recycle_bin", rows, title="Files sent to the Recycle Bin")
