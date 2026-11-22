"""Count Files by Type

Category: File System
Needs: scan (for --by type)
Mirrors: Forensic Explorer "Count Files By Type" (the purpose only)

How many files of each kind are in the evidence, and how much space they take. `--by extension` (the default) groups by
the file name's extension; `--by type` groups by what the file's first bytes say it is (from the hash and signature
scan), which finds files whose extension was changed. Deleted files are counted in their own column.
"""

import collections

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--by", choices=["extension", "type"], default="extension")
run.parse()
if run.args.by == "type" and not run.need_scan():
    raise SystemExit(0)

count, deleted, size = collections.Counter(), collections.Counter(), collections.Counter()
for f in run.files(deleted=None):
    key = (f.extension or "(none)") if run.args.by == "extension" else (f.sig_type or "(not scanned)")
    count[key] += 1
    deleted[key] += int(f.deleted)
    size[key] += f.size
total = sum(count.values()) or 1
rows = [{"type": k, "files": n, "deleted": deleted[k], "bytes": size[k], "share_percent": round(n * 100 / total, 2)}
        for k, n in count.most_common()]
run.report("count_by_" + run.args.by, rows, title=f"Files by {run.args.by}")
print(f"  {sum(count.values()):,} files, {sum(size.values()):,} bytes")
