"""Bookmark Hash Set Matches

Category: Bookmarks
Needs: scan with a hash set (`hfs case scan --known LIST`, or the `known=` option of `case.scan`)
Mirrors: Forensic Explorer "Bookmark Files By HashSet Match" (the purpose only)

Bookmarks the files whose MD5 was found in the hash set used during the scan (a list of known-bad or known-good files).
By default the matches are bookmarked in the folder "Hash set matches"; `--unknown` bookmarks the opposite, the files
that were NOT in the set (the usual way to cut a known-good list down to what needs a look). Without `--apply` the script
only lists them.
"""

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--unknown", action="store_true", help="the files that did NOT match instead")
run.parser.add_argument("--min-size", type=int, default=1)
run.parser.add_argument("--apply", action="store_true", help="add the bookmarks (default: list only)")
run.parse()
a = run.args
scope, params = run.scope_sql()
scanned = case.scalar("SELECT COUNT(*) FROM hashes h JOIN files f ON f.id = h.file_id JOIN volumes v ON v.id = f.volume_id WHERE h.known IS NOT NULL" + scope, *params)
if not scanned:
    print("No hash-set results in scope: scan with a hash set first (hfs case scan CASE --known LIST).")
    raise SystemExit(0)
want = 0 if a.unknown else 1
found = [f for f in run.files(deleted=False, min_size=a.min_size, order_by="path") if f.known is not None and int(f.known) == want]
rows = [{"path": f.path, "size": f.size, "md5": f.md5, "evidence": f.evidence_id} for f in found]
label = "not in the hash set" if a.unknown else "in the hash set"
run.report("hash_set_" + ("unknown" if a.unknown else "matches"), rows, title=f"Files {label}")
if a.apply:
    n = kit.bookmark_all(case, found, "not in hash set" if a.unknown else "hash set match", "Hash set unknown" if a.unknown else "Hash set matches")
    print(f"  bookmarked {n:,} file(s)")
elif found:
    print("  (nothing bookmarked: add --apply to bookmark these)")
