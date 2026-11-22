"""Bookmark Files by Date

Category: Bookmarks
Mirrors: Forensic Explorer "Bookmark Files by Date" (the purpose only)

Bookmarks every file whose Modified (or Created / Accessed) time falls in a date range, so the files from the days that
matter can be reviewed, reported or exported together. Dates are UTC: `--after 2019-11-04 --before 2019-11-06` covers the
4th and 5th. Bookmarks go in the folder named by `--folder-name` (default "Files by date"). Without `--apply` the script
only lists what it would bookmark.
"""

import datetime as dt

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--after", required=True, help="first date included (YYYY-MM-DD, UTC)")
run.parser.add_argument("--before", required=True, help="first date NOT included (YYYY-MM-DD, UTC)")
run.parser.add_argument("--field", choices=["modified", "created", "accessed"], default="modified")
run.parser.add_argument("--folder-name", default="Files by date", help="bookmark folder to use")
run.parser.add_argument("--deleted", action="store_true", help="include deleted files")
run.parser.add_argument("--apply", action="store_true", help="actually add the bookmarks (default: list only)")
run.parse()
a = run.args
try:
    lo = dt.datetime.strptime(a.after, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
    hi = dt.datetime.strptime(a.before, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
except ValueError:
    raise SystemExit("dates must look like 2019-11-05")
if hi <= lo:
    raise SystemExit("--before must be later than --after")

found = [f for f in run.files(deleted=None if a.deleted else False, order_by="path")
         if (t := getattr(f, a.field)) is not None and lo <= t < hi]
rows = [{"path": f.path, a.field + "_utc": kit.iso(getattr(f, a.field)), "size": f.size, "evidence": f.evidence_id} for f in found]
run.report("files_by_date", rows, title=f"Files with {a.field} time from {a.after} up to {a.before}")
if a.apply:
    n = kit.bookmark_all(case, found, f"{a.field} {a.after} to {a.before}", a.folder_name)
    print(f"  bookmarked {n:,} file(s) in '{a.folder_name}'")
elif found:
    print("  (nothing bookmarked: add --apply to bookmark these)")
