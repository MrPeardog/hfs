"""Export a Hash List

Category: Hashing
Needs: scan
Mirrors: Forensic Explorer "Hash Flat Set From Case" (the purpose only)

Writes the MD5 of every scanned file in scope to a text file, one per line, sorted and without duplicates. The result is a
hash list the scan can use later (`hfs case scan CASE --known LIST.txt`): build it from a clean install to get a known-good
list, or from the files of interest to get a known-bad one. Empty and all-zero files are left out.
"""

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--out", required=True, help="the list file to write")
run.parser.add_argument("--deleted", action="store_true", help="include deleted files")
run.parser.add_argument("--min-size", type=int, default=1)
run.parse()
a = run.args
if not run.need_scan():
    raise SystemExit(0)
scope, params = run.scope_sql()
rows = case.sql(
    "SELECT DISTINCT h.md5 FROM hashes h JOIN files f ON f.id = h.file_id JOIN volumes v ON v.id = f.volume_id "
    "WHERE h.stream = '' AND h.md5 IS NOT NULL AND h.status NOT IN ('Empty', 'AllZero') AND f.size >= ?"
    + ("" if a.deleted else " AND NOT f.deleted") + scope + " ORDER BY h.md5", a.min_size, *params)
with open(a.out, "w", encoding="ascii", newline="\n") as fh:
    for r in rows:
        fh.write(r.md5 + "\n")
case.log(f"hash list written: {a.out} ({len(rows)} distinct MD5 values, {run.scope_text()})", "export-hashes")
print(f"wrote {len(rows):,} distinct MD5 values to {a.out} ({run.scope_text()})")
