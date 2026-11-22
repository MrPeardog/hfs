"""Files whose content (MD5) appears on more than one evidence item, e.g. a photo copied from a phone to a laptop.

    python -m hfs run duplicates.py --case demo.hfscase [MIN_SIZE_BYTES [EVIDENCE_IDS]]

EVIDENCE_IDS is a comma-separated list (for example `1,2`) limiting the comparison to those evidence items;
the default is all of them. Needs the volumes to have been scanned (`hfs case scan` or `case.scan`). Empty and all-zero files are ignored.
"""

import sys

if case is None:
    sys.exit("usage: python -m hfs run duplicates.py --case CASE [MIN_SIZE_BYTES]")
min_size = int(args[0]) if args else 1024
only = [int(x) for x in args[1].split(",")] if len(args) > 1 else None
scope = f" AND v.evidence_id IN ({', '.join('?' * len(only))})" if only else ""

rows = case.sql(
    """SELECT h.md5, COUNT(DISTINCT v.evidence_id) AS devices, COUNT(*) AS copies, MAX(f.size) AS size,
              group_concat(e.label || ': ' || f.path, char(10)) AS locations
       FROM hashes h JOIN files f ON f.id = h.file_id JOIN volumes v ON v.id = f.volume_id JOIN evidence e ON e.id = v.evidence_id
       WHERE h.stream = '' AND h.md5 IS NOT NULL AND h.status NOT IN ('Empty', 'AllZero') AND f.size >= ? AND NOT f.deleted""" + scope + """
       GROUP BY h.md5 HAVING devices > 1 ORDER BY size DESC""",
    min_size,
    *(only or []),
)
print(f"{len(rows)} contents appear on more than one evidence item (files of at least {min_size} bytes)\n")
for r in rows[:15]:
    print(f"{r.md5[:12]}  {r.size:>9} bytes, {r.copies} copies on {r.devices} items")
    for loc in r.locations.split("\n")[:4]:
        print(f"      {loc[:110]}")
if rows:
    case.save_table("duplicates", [{"md5": r.md5, "size": r.size, "copies": r.copies, "devices": r.devices} for r in rows])
