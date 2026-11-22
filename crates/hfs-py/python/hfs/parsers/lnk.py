"""Windows shell links (`.lnk` files): what a shortcut points at, and what that tells you.

A link made when a user opens a file (Recent items) records the target's path, size and its created/accessed/modified
times as they were at that moment, the volume it was on (type, serial number, label), the computer that made it, and the
target's object ID, which for version-1 GUIDs holds the time the object ID was created and the MAC address of the
machine. Layout: the public MS-SHLLINK description. All times are UTC.
"""

from __future__ import annotations

import datetime as _dt
import struct
import uuid
from typing import Any

from .. import HfsError
from .prefetch import filetime

DRIVE_TYPES = {0: "unknown", 1: "no root dir", 2: "removable", 3: "fixed", 4: "network", 5: "CD-ROM", 6: "RAM disk"}
SHOW = {1: "normal", 3: "maximized", 7: "minimized"}
_GREG = _dt.datetime(1582, 10, 15, tzinfo=_dt.timezone.utc)


def _cstr(data: bytes, at: int, unicode_: bool = False) -> str:
    if at <= 0 or at >= len(data):
        return ""
    if unicode_:
        end = at
        while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
            end += 2
        return data[at:end].decode("utf-16-le", errors="replace")
    end = data.find(b"\0", at)
    return data[at:end if end >= 0 else len(data)].decode("cp1252", errors="replace")


def _guid(raw: bytes) -> dict[str, Any]:
    """A droid GUID: its text, and for version 1 the time it was made and the MAC address in it."""
    g = uuid.UUID(bytes_le=raw)
    out: dict[str, Any] = {"guid": str(g)}
    if g.version == 1:
        try:
            out["time"] = _GREG + _dt.timedelta(microseconds=g.time // 10)
        except OverflowError:
            out["time"] = None
        out["mac"] = ":".join(f"{b:02x}" for b in g.node.to_bytes(6, "big"))
    return out


def parse(raw: bytes) -> dict[str, Any]:
    """Read a .lnk file's bytes. Raises `HfsError` if they are not a shell link."""
    d = bytes(raw)
    if len(d) < 0x4C or struct.unpack_from("<I", d, 0)[0] != 0x4C or d[4:20] != bytes.fromhex("0114020000000000c000000000000046"):
        raise HfsError("not a shell link (header)")
    flags, attrs, created, accessed, written, size, icon_index, show, hotkey = struct.unpack_from("<IIQQQIiIH", d, 20)
    unicode_ = bool(flags & 0x80)
    out: dict[str, Any] = {
        "flags": flags, "attributes": attrs, "target_created": filetime(created), "target_accessed": filetime(accessed),
        "target_modified": filetime(written), "target_size": size, "show": SHOW.get(show, str(show)), "hotkey": hotkey,
        "target": "", "volume_label": "", "drive_type": "", "drive_serial": "", "network_share": "",
        "name": "", "relative_path": "", "working_dir": "", "arguments": "", "icon": "",
        "machine": "", "object_id": None, "object_time": None, "object_mac": None, "birth_object_id": None, "birth_time": None,
    }
    pos = 0x4C
    if flags & 0x01:  # a list of shell items: skipped (the link info below carries the readable path)
        pos += 2 + struct.unpack_from("<H", d, pos)[0]
    if flags & 0x02 and pos + 28 <= len(d):
        base = pos
        info_size, hdr_size, info_flags, vol_off, local_off, net_off, suffix_off = struct.unpack_from("<7I", d, pos)
        local_u = suffix_u = 0
        if hdr_size >= 0x24:
            local_u, suffix_u = struct.unpack_from("<2I", d, pos + 28)
        if info_flags & 1 and vol_off:
            v = base + vol_off
            drive_type, serial, label_off = struct.unpack_from("<3I", d, v + 4)
            out["drive_type"] = DRIVE_TYPES.get(drive_type, str(drive_type))
            out["drive_serial"] = f"{serial:08X}"
            label_unicode = label_off == 0x14 and v + 20 <= len(d)
            out["volume_label"] = _cstr(d, v + (struct.unpack_from("<I", d, v + 16)[0] if label_unicode else label_off), label_unicode)
        local = _cstr(d, base + local_u, True) if local_u else _cstr(d, base + local_off) if info_flags & 1 and local_off else ""
        suffix = _cstr(d, base + suffix_u, True) if suffix_u else _cstr(d, base + suffix_off) if suffix_off else ""
        if info_flags & 2 and net_off:
            n = base + net_off
            out["network_share"] = _cstr(d, n + struct.unpack_from("<I", d, n + 8)[0])
        out["target"] = (local + suffix) if local else (out["network_share"] + ("\\" + suffix if suffix else ""))
        pos += info_size
    for bit, key in ((0x04, "name"), (0x08, "relative_path"), (0x10, "working_dir"), (0x20, "arguments"), (0x40, "icon")):
        if flags & bit and pos + 2 <= len(d):
            n = struct.unpack_from("<H", d, pos)[0]
            pos += 2
            width = 2 if unicode_ else 1
            out[key] = d[pos:pos + n * width].decode("utf-16-le" if unicode_ else "cp1252", errors="replace")
            pos += n * width
    if not out["target"] and out["relative_path"]:
        out["target"] = out["relative_path"]
    # Extra data blocks: size, signature, content.
    while pos + 8 <= len(d):
        bsize, sig = struct.unpack_from("<II", d, pos)
        if bsize < 8:
            break
        if sig == 0xA0000003 and bsize >= 0x60 and pos + 0x60 <= len(d):  # tracker data
            out["machine"] = d[pos + 16:pos + 32].split(b"\0")[0].decode("cp1252", errors="replace")
            file_id = _guid(d[pos + 48:pos + 64])
            birth_id = _guid(d[pos + 80:pos + 96])
            out["object_id"], out["object_time"], out["object_mac"] = file_id["guid"], file_id.get("time"), file_id.get("mac")
            out["birth_object_id"], out["birth_time"] = birth_id["guid"], birth_id.get("time")
        elif sig == 0xA0000001 and bsize >= 0x314 and not out["target"]:  # environment-variable path
            out["target"] = d[pos + 8 + 260:pos + 8 + 260 + 520].decode("utf-16-le", errors="replace").split("\0")[0] or _cstr(d, pos + 8)
        pos += bsize
    return out
