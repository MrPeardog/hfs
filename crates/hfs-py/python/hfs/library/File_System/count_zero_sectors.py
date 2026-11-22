"""Count Zero Sectors

Category: File System
Mirrors: Forensic Explorer "Count Zero Sectors" (the purpose only)

For each file, how many of its sectors are completely zero. A file that is mostly zeros is blanked, sparse, or was never
fully written; a deleted file whose clusters were wiped shows as all zeros. Reads each file from the image (up to
`--max-mb`; larger files are reported as skipped).
"""

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--sector", type=int, default=512, help="sector size in bytes (default 512)")
run.parser.add_argument("--min-size", type=int, default=0, help="skip files smaller than this many bytes")
run.parser.add_argument("--min-zero-percent", type=float, default=0.0, help="list only files with at least this share of zero sectors")
run.parser.add_argument("--max-mb", type=int, default=256, help="skip files larger than this (default 256 MiB)")
run.parser.add_argument("--deleted", action="store_true", help="include deleted files")
run.parse()
a = run.args

rows, skipped, unreadable = [], 0, 0
for f in run.files(deleted=None if a.deleted else False, min_size=max(a.min_size, 1)):
    if f.size > a.max_mb * 1024 * 1024:
        skipped += 1
        continue
    try:
        data = f.read()
    except OSError:
        unreadable += 1
        continue
    n = -(-len(data) // a.sector)
    zeros = sum(1 for i in range(0, len(data), a.sector) if data[i:i + a.sector].count(0) == len(data[i:i + a.sector]))
    pct = zeros * 100 / n if n else 0.0
    if pct >= a.min_zero_percent:
        rows.append({"path": f.path, "deleted": f.deleted, "size": f.size, "sectors": n, "zero_sectors": zeros, "zero_percent": round(pct, 2)})
rows.sort(key=lambda r: (-r["zero_percent"], -r["size"]))
run.report("zero_sectors", rows, title="Files by share of zero sectors")
if rows:
    print(f"  {sum(r['zero_sectors'] for r in rows):,} of {sum(r['sectors'] for r in rows):,} sectors are zero in these files")
if skipped or unreadable:
    print(f"  {skipped} file(s) over {a.max_mb} MiB skipped, {unreadable} unreadable")
