"""Windows Prefetch files (`*.pf`): which program ran, how many times, when, and which files and volumes it touched.

Versions 17 (XP/2003), 23 (Vista/7), 26 (8.1) and 30/31 (Windows 10 and 11) are read; Windows 10 and 11 files are
compressed (a `MAM` header and an XPRESS Huffman stream) and are decompressed first. The last-run times are UTC;
versions 26 and later keep the eight most recent runs, older ones only the last.
"""

from __future__ import annotations

import datetime as _dt
import struct
from typing import Any

from .. import HfsError, _native

_EPOCH = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)
# (offset of the first last-run time, how many of them, offset of the run count, size of one volume record)
_LAYOUT = {
    17: (0x78, 1, 0x90, 0x28),
    23: (0x80, 1, 0x98, 0x68),
    26: (0x80, 8, 0xD0, 0x68),
    30: (0x80, 8, 0xC8, 0x60),
    31: (0x80, 8, 0xC8, 0x60),
}


def filetime(v: int) -> _dt.datetime | None:
    """A Windows FILETIME as an aware UTC datetime; None for zero or an implausible value (before 1990 or after 2100)."""
    if v <= 0:
        return None
    try:
        t = _EPOCH + _dt.timedelta(microseconds=v // 10)
    except OverflowError:
        return None
    return t if 1990 <= t.year <= 2100 else None


def _utf16(data: bytes, offset: int, chars: int) -> str:
    return data[offset:offset + chars * 2].decode("utf-16-le", errors="replace").rstrip("\0")


def parse(raw: bytes) -> dict[str, Any]:
    """Read a Prefetch file's bytes. Raises `HfsError` if they are not a Prefetch file or are damaged."""
    data = _native.prefetch_decompress(bytes(raw)) if raw[:3] == b"MAM" else bytes(raw)
    if len(data) < 0x98 or data[4:8] != b"SCCA":
        raise HfsError("not a Prefetch file (no SCCA signature)")
    version = struct.unpack_from("<I", data, 0)[0]
    if version not in _LAYOUT:
        raise HfsError(f"unsupported Prefetch version {version}")
    first_run, n_runs, count_at, vol_size = _LAYOUT[version]
    name = _utf16(data, 0x10, 30).split("\0")[0]
    path_hash = struct.unpack_from("<I", data, 0x4C)[0]
    metrics_off, metrics_n, _chain_off, _chain_n, names_off, names_size, vols_off, vols_n, _vols_size = struct.unpack_from("<9I", data, 0x54)

    runs = [t for i in range(n_runs) if (t := filetime(struct.unpack_from("<Q", data, first_run + 8 * i)[0]))]
    run_count = struct.unpack_from("<I", data, count_at)[0]
    if version >= 30 and not (run_count and run_count >= len(runs)):
        # A later Windows 10 build moved the counter eight bytes on.
        alt = struct.unpack_from("<I", data, count_at + 8)[0]
        if alt >= len(runs) and alt:
            run_count = alt

    # Files the program loaded: each metrics record points at a name in the strings area.
    files: list[str] = []
    entry = 20 if version == 17 else 32
    name_field = 4 if version == 17 else 12
    for i in range(min(metrics_n, 100_000)):
        at = metrics_off + i * entry
        if at + entry > len(data):
            break
        o, n = struct.unpack_from("<II", data, at + name_field)
        if names_off + o + n * 2 <= len(data):
            files.append(_utf16(data, names_off + o, n))

    volumes = []
    for i in range(min(vols_n, 64)):
        at = vols_off + i * vol_size
        if at + 20 > len(data):
            break
        p_off, p_len, created, serial = struct.unpack_from("<IIQI", data, at)
        if vols_off + p_off + p_len * 2 > len(data):
            continue
        volumes.append({"device_path": _utf16(data, vols_off + p_off, p_len), "created": filetime(created), "serial": f"{serial:08X}"})
    return {
        "version": version,
        "executable": name,
        "path_hash": f"{path_hash:08X}",
        "run_count": run_count,
        "last_runs": runs,
        "volumes": volumes,
        "files": files,
        "size": len(data),
    }
