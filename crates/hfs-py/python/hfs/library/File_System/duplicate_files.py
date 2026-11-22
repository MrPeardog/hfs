"""Find Duplicate Files

Category: File System
Needs: scan
Mirrors: Forensic Explorer "Duplicate MD5" (the purpose only)

Groups files that have the same MD5, in the evidence in scope (so a photo copied from a phone to a laptop shows when
both are in scope). Empty and all-zero files are ignored. With `--bookmark`, every copy after the first in each group is
bookmarked (folder "Duplicates") with a comment naming the first copy.
"""

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--min-size", type=int, default=1, help="ignore files smaller than this many bytes (default 1)")
run.parser.add_argument("--deleted", action="store_true", help="include deleted files")
run.parser.add_argument("--bookmark", action="store_true", help="bookmark the extra copies")
run.parse()
a = run.args
if not run.need_scan():
    raise SystemExit(0)

scope, params = run.scope_sql()
dup = "" if a.deleted else " AND NOT f.deleted"
groups = case.sql(
    "SELECT h.md5 FROM hashes h JOIN files f ON f.id = h.file_id JOIN volumes v ON v.id = f.volume_id "
    "WHERE h.stream = '' AND h.md5 IS NOT NULL AND h.status NOT IN ('Empty', 'AllZero') AND f.size >= ?" + dup + scope +
    " GROUP BY h.md5 HAVING COUNT(*) > 1 ORDER BY MAX(f.size) * COUNT(*) DESC",
    a.min_size, *params)
rows, extra_files = [], []
for gi, g in enumerate(groups, 1):
    members = [f for f in run.files(md5=g.md5, deleted=None if a.deleted else False, min_size=a.min_size)]
    members.sort(key=lambda f: (f.evidence_id, f.partition, f.path.lower()))
    for i, f in enumerate(members):
        rows.append({"group": gi, "md5": g.md5, "copy": i + 1, "evidence": f.evidence_id, "path": f.path, "size": f.size, "deleted": f.deleted})
        if i:
            extra_files.append((f, members[0]))
run.report("duplicates", rows, title="Files sharing an MD5", columns=["group", "md5", "copy", "evidence", "path", "size", "deleted"])
print(f"  {len(groups):,} groups, {len(extra_files):,} extra copies, {sum(f.size for f, _ in extra_files):,} bytes in the extra copies")
if a.bookmark:
    n = 0
    for f, first in extra_files:
        case.bookmark(f"duplicate of {first.path}", file=f, folder="Duplicates")
        n += 1
    print(f"  bookmarked {n:,} extra copies (folder 'Duplicates')")
