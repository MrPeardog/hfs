"""Search the contents of text-like files for a regular expression, reading straight from the evidence.

    python -m hfs run find_text.py --case demo.hfscase REGEX [PATH_PREFIX] [EVIDENCE_ID]

Searches files with common text extensions up to 1 MB, case-insensitively, including deleted ones. Every
hit is printed; the files that matched are saved as the table `x_text_hits`.
"""

import re
import sys

if case is None or not args:
    sys.exit("usage: python -m hfs run find_text.py --case CASE REGEX [PATH_PREFIX] [EVIDENCE_ID]")

pattern = re.compile(args[0], re.IGNORECASE)
prefix = args[1] if len(args) > 1 else None
evidence = int(args[2]) if len(args) > 2 else None
TEXT = ["txt", "log", "ini", "cfg", "conf", "csv", "json", "xml", "html", "htm", "md", "bat", "cmd", "ps1", "py", "js"]

hits, searched = [], 0
for f in case.files(evidence, path_prefix=prefix, ext=TEXT, max_size=1_000_000):
    if not f.size:
        continue
    try:
        text = f.read().decode("utf-8", "replace")
    except (OSError, hfs.HfsError):
        continue  # unreadable (blanked or compressed-away data): skip it
    searched += 1
    for number, line in enumerate(text.splitlines(), 1):
        if pattern.search(line):
            hits.append({"evidence": f.evidence_id, "path": f.path, "line": number, "text": line.strip()[:200], "deleted": f.deleted})
            if sum(1 for h in hits if h["path"] == f.path) <= 3:
                print(f"{f.path}:{number}: {line.strip()[:150]}")

print(f"\n{len(hits)} matching lines in {len({h['path'] for h in hits})} files ({searched} files searched)")
if hits:
    case.save_table("text_hits", hits)
    case.log(f"find_text.py: /{args[0]}/ matched {len(hits)} lines in {searched} files searched")
