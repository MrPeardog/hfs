"""Regular Expression Search

Category: Search
Mirrors: Forensic Explorer "Regex Search" and "Regex Filename Search" (the purpose only)

Searches file names, file contents, or both for a regular expression (Python syntax, case-insensitive unless `--case`).
Contents are read from text-like files (UTF-8, UTF-16 with a byte-order mark, or plain bytes) up to `--max-mb`; each
hit shows the line number and the text around it. Typical patterns: `\\b\\d{3}-\\d{2}-\\d{4}\\b` (numbers shaped like US
social security numbers), `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[a-z]{2,}` (email addresses), `\\b(?:\\d[ -]?){13,16}\\b`.
`--bookmark` bookmarks every file with a hit (folder "Regex hits"). Pattern arguments cannot contain spaces when the
script is started from the Scripts window; use `\\s` instead.
"""

import re

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("pattern", help="regular expression")
run.parser.add_argument("--in", dest="where", choices=["names", "content", "both"], default="content")
run.parser.add_argument("--case", dest="match_case", action="store_true", help="case-sensitive")
run.parser.add_argument("--ext", help="comma-separated extensions to search in (default: any file that looks like text)")
run.parser.add_argument("--max-mb", type=int, default=20, help="skip files larger than this when searching contents")
run.parser.add_argument("--per-file", type=int, default=5, help="hits kept per file (default 5)")
run.parser.add_argument("--deleted", action="store_true", help="include deleted files")
run.parser.add_argument("--bookmark", action="store_true")
run.parse()
a = run.args
try:
    rx = re.compile(a.pattern, 0 if a.match_case else re.IGNORECASE)
except re.error as e:
    raise SystemExit(f"bad regular expression: {e}")
exts = [e.strip().lstrip(".") for e in a.ext.split(",")] if a.ext else None

rows, hit_files, searched = [], {}, 0
for f in run.files(deleted=None if a.deleted else False, ext=exts):
    got = 0
    if a.where in ("names", "both") and (m := rx.search(f.name)):
        rows.append({"path": f.path, "in": "name", "line": None, "text": f.name, "match": m.group(0)})
        hit_files[f.id] = f
        got += 1
    if a.where in ("content", "both") and f.size and f.size <= a.max_mb * 1024 * 1024:
        try:
            data = f.read()
        except OSError:
            continue
        if not exts and not kit.looks_text(data):
            continue
        searched += 1
        text = kit.decode_text(data)
        n = 0
        for lineno, line in enumerate(text.splitlines(), 1):
            m = rx.search(line)
            if m:
                s = max(0, m.start() - 30)
                rows.append({"path": f.path, "in": "content", "line": lineno, "text": line[s:m.end() + 30].strip(), "match": m.group(0)})
                hit_files[f.id] = f
                n += 1
                if n >= a.per_file:
                    break
run.report("regex_hits", rows, title=f"Matches for /{a.pattern}/")
print(f"  {len(hit_files):,} file(s) with a hit; {searched:,} file(s) searched by content")
if a.bookmark and hit_files:
    print(f"  bookmarked {kit.bookmark_all(case, hit_files.values(), 'regex hit: ' + a.pattern[:60], 'Regex hits')} file(s)")
