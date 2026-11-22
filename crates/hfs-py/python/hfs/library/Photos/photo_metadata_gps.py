"""Photo Metadata and GPS

Category: Photos
Mirrors: Forensic Explorer "Extract Metadata" (photo part), "GoogleEarth KML Create" and "Distance From Coordinates" (the purpose only)

Reads the EXIF block of JPEG pictures: camera make and model, the time the picture was taken, the software that last
wrote it, and the GPS position if the camera recorded one. Writes everything to a table; `--gps-only` keeps pictures that
have a position; `--kml FILE` writes those positions as a Google Earth placemark file; `--near LAT,LON --radius-km N`
keeps pictures taken within that distance of a place. Times in EXIF carry no zone: they are the camera's clock.
"""

import math
import struct
import xml.sax.saxutils as xml

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--gps-only", action="store_true", help="only pictures with a GPS position")
run.parser.add_argument("--kml", help="write the GPS positions to this KML file")
run.parser.add_argument("--near", help="LAT,LON to measure distance from (decimal degrees)")
run.parser.add_argument("--radius-km", type=float, help="with --near: only pictures within this distance")
run.parser.add_argument("--deleted", action="store_true", help="include deleted files")
run.parse()
a = run.args


def exif_of(data: bytes) -> dict:
    """The EXIF fields of a JPEG: {'Make', 'Model', 'Software', 'DateTimeOriginal', 'lat', 'lon', 'alt'} (those present)."""
    out: dict = {}
    if data[:2] != b"\xff\xd8":
        return out
    pos = 2
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        marker, length = data[pos + 1], struct.unpack(">H", data[pos + 2:pos + 4])[0]
        if marker == 0xE1 and data[pos + 4:pos + 10] == b"Exif\0\0":
            return _tiff(data[pos + 10:pos + 2 + length])
        if marker in (0xDA, 0xD9):
            break
        pos += 2 + length
    return out


def _tiff(t: bytes) -> dict:
    out: dict = {}
    if len(t) < 8 or t[:2] not in (b"II", b"MM"):
        return out
    e = "<" if t[:2] == b"II" else ">"
    sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}

    def ifd(offset: int) -> dict[int, tuple[int, int, int]]:
        if offset + 2 > len(t):
            return {}
        n = struct.unpack_from(e + "H", t, offset)[0]
        d = {}
        for i in range(min(n, 500)):
            at = offset + 2 + i * 12
            if at + 12 > len(t):
                break
            tag, typ, count = struct.unpack_from(e + "HHI", t, at)
            d[tag] = (typ, count, at + 8)
        return d

    def raw(entry) -> bytes:
        typ, count, at = entry
        size = sizes.get(typ, 1) * count
        if size > 4:
            at = struct.unpack_from(e + "I", t, at)[0]
        return t[at:at + size]

    def text(entry) -> str:
        return raw(entry).split(b"\0")[0].decode("latin-1", "replace").strip()

    def rationals(entry) -> list[float]:
        b = raw(entry)
        return [struct.unpack_from(e + "II", b, i * 8)[0] / (struct.unpack_from(e + "II", b, i * 8)[1] or 1) for i in range(len(b) // 8)]

    main = ifd(struct.unpack_from(e + "I", t, 4)[0])
    for tag, name in ((0x010F, "Make"), (0x0110, "Model"), (0x0131, "Software"), (0x0132, "DateTime")):
        if tag in main:
            out[name] = text(main[tag])
    if 0x8769 in main:
        sub = ifd(struct.unpack_from(e + "I", t, main[0x8769][2])[0])
        if 0x9003 in sub:
            out["DateTimeOriginal"] = text(sub[0x9003])
    if 0x8825 in main:
        gps = ifd(struct.unpack_from(e + "I", t, main[0x8825][2])[0])
        if all(k in gps for k in (1, 2, 3, 4)):
            def deg(r):
                return r[0] + r[1] / 60 + r[2] / 3600 if len(r) >= 3 else None
            lat, lon = deg(rationals(gps[2])), deg(rationals(gps[4]))
            if lat is not None and lon is not None:
                out["lat"] = round(lat * (-1 if text(gps[1]).upper().startswith("S") else 1), 6)
                out["lon"] = round(lon * (-1 if text(gps[3]).upper().startswith("W") else 1), 6)
        if 6 in gps:
            r = rationals(gps[6])
            if r:
                # Some cameras write a signed number into this unsigned field: a numerator of 4294967274 means -22.
                alt = r[0] if r[0] < 2 ** 31 else r[0] - 2 ** 32
                below = 5 in gps and raw(gps[5])[:1] == b""
                out["alt"] = round(-abs(alt) if below else alt, 1)
    return out


def haversine_km(lat1, lon1, lat2, lon2) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 6371.0088 * 2 * math.asin(math.sqrt(h))


origin = None
if a.near:
    try:
        origin = tuple(float(x) for x in a.near.split(","))
        assert len(origin) == 2
    except (ValueError, AssertionError):
        raise SystemExit("--near needs LAT,LON such as 41.5,-80.1")

rows, with_gps = [], []
for f in run.files(ext=["jpg", "jpeg", "jpe", "jfif"], deleted=None if a.deleted else False, min_size=100):
    try:
        info = exif_of(f.read(max_bytes=1 << 20))
    except OSError:
        continue
    if not info:
        continue
    row = {"path": f.path, "make": info.get("Make"), "model": info.get("Model"), "taken": info.get("DateTimeOriginal") or info.get("DateTime"),
           "software": info.get("Software"), "lat": info.get("lat"), "lon": info.get("lon"), "altitude_m": info.get("alt")}
    if origin and row["lat"] is not None:
        row["km_from_point"] = round(haversine_km(origin[0], origin[1], row["lat"], row["lon"]), 3)
    if (a.gps_only or origin) and row["lat"] is None:
        continue
    if origin and a.radius_km is not None and row["km_from_point"] > a.radius_km:
        continue
    rows.append(row)
    if row["lat"] is not None:
        with_gps.append(row)
run.report("photo_metadata", rows, title="Pictures with EXIF data")
print(f"  {len(with_gps):,} with a GPS position")
if a.kml:
    with open(a.kml, "w", encoding="utf-8") as fh:
        fh.write('<?xml version="1.0" encoding="UTF-8"?>\n<kml xmlns="http://www.opengis.net/kml/2.2"><Document>\n')
        for r in with_gps:
            fh.write(f"<Placemark><name>{xml.escape(r['path'].rsplit('/', 1)[-1])}</name><description>{xml.escape(str(r['taken'] or ''))} {xml.escape(str(r['model'] or ''))}</description>"
                     f"<Point><coordinates>{r['lon']},{r['lat']},{r['altitude_m'] or 0}</coordinates></Point></Placemark>\n")
        fh.write("</Document></kml>\n")
    print(f"  wrote {len(with_gps):,} placemarks to {a.kml}")
