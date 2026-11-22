"""Keyword Count

Category: Search
Mirrors: Forensic Explorer "Keyword Search Count" and "Keywords In Files" (the purpose only)

Counts how often each keyword occurs, in total and per file, in text-like files (UTF-8, UTF-16 with a byte-order mark, or
plain bytes). Keywords are given on the command line (`password secret`) and/or one per line in `--file`. Matching is
case-insensitive and by substring; `--words` matches whole words only. Files up to `--max-mb`.
`--bookmark` bookmarks each file that contains any keyword (folder "Keyword hits").
"""

import collections
import re

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("keywords", nargs="*", help="keywords (no spaces inside one; use --file for phrases)")
run.parser.add_argument("--file", help="a text file with one keyword or phrase per line")
run.parser.add_argument("--words", action="store_true", help="whole words only")
run.parser.add_argument("--ext", help="comma-separated extensions to search (default: any file that looks like text)")
run.parser.add_argument("--max-mb", type=int, default=20)
run.parser.add_argument("--deleted", action="store_true", help="include deleted files")
run.parser.add_argument("--bookmark", action="store_true")
run.parse()
a = run.args
keywords = list(a.keywords)
if a.file:
    with open(a.file, encoding="utf-8-sig") as fh:
        keywords += [ln.strip() for ln in fh if ln.strip()]
if not keywords:
    raise SystemExit("give at least one keyword, or --file")
patterns = {k: re.compile((r"\b%s\b" if a.words else "%s") % re.escape(k), re.IGNORECASE) for k in keywords}
exts = [e.strip().lstrip(".") for e in a.ext.split(",")] if a.ext else None

per_file, totals, files_with, hit_files, searched = [], collections.Counter(), collections.Counter(), {}, 0
for f in run.files(deleted=None if a.deleted else False, ext=exts, min_size=1):
    if f.size > a.max_mb * 1024 * 1024:
        continue
    try:
        data = f.read()
    except OSError:
        continue
    if not exts and not kit.looks_text(data):
        continue
    searched += 1
    text = kit.decode_text(data)
    for k, rx in patterns.items():
        n = len(rx.findall(text))
        if n:
            per_file.append({"keyword": k, "count": n, "path": f.path, "size": f.size})
            totals[k] += n
            files_with[k] += 1
            hit_files[f.id] = f
summary = [{"keyword": k, "occurrences": totals[k], "files": files_with[k]} for k in keywords]
run.args.table = None
run.report("keyword_totals", summary, title=f"Keyword totals ({searched:,} files searched)")
print()
per_file.sort(key=lambda r: (-r["count"], r["path"]))
run.args.table = None
run.report("keyword_hits", per_file, title="Hits per file")
if a.bookmark and hit_files:
    print(f"  bookmarked {kit.bookmark_all(case, hit_files.values(), 'keyword hit', 'Keyword hits')} file(s)")
