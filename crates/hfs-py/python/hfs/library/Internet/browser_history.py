"""Browser History, Downloads and Searches

Category: Internet
Mirrors: the browser artifact parsers among Forensic Explorer's Artifacts scripts (the purpose only)

Finds the history databases of Chrome, Edge, Brave, Opera, Vivaldi (the `History` file) and Firefox (`places.sqlite`) in
the evidence and tabulates what they record: pages visited with the time and how the user got there (typed, link,
bookmark...), files downloaded with their source address, and words searched for. Entries still in the database's
write-ahead log are included. Times are UTC. Narrow it with `--contains TEXT` (URL, title or search term),
`--from` / `--to` (YYYY-MM-DD), or `--browser Chrome`. `--also NAME` adds a history database with another file name.
Three tables are saved in the case: `browser_visits`, `browser_downloads`, `browser_searches`.
"""

import datetime as dt

import hfs.kit as kit
from hfs.parsers import browser

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--contains", help="only entries whose URL, title or term contains this (case-insensitive)")
run.parser.add_argument("--from", dest="start", help="first date included (YYYY-MM-DD, UTC)")
run.parser.add_argument("--to", dest="end", help="first date NOT included (YYYY-MM-DD, UTC)")
run.parser.add_argument("--browser", help="only this browser (Chrome, Edge, Firefox, ...)")
run.parser.add_argument("--also", help="comma-separated extra database file names to read")
run.parser.add_argument("--deleted", action="store_true", help="include deleted databases")
run.parse()
a = run.args


def day(text):
    return dt.datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc) if text else None


lo, hi, needle = day(a.start), day(a.end), (a.contains or "").lower()
names = {"history", "places.sqlite"} | {n.strip().lower() for n in (a.also or "").split(",") if n.strip()}
visits, downloads, searches, databases, bad = [], [], [], [], 0
for f in run.files(deleted=None if a.deleted else False, min_size=512):
    if f.name.lower() not in names:
        continue
    try:
        wal_file = case.file(f.path + "-wal", evidence=f.evidence_id, part=f.partition)
        h = browser.read(f.read(), wal_file.read() if wal_file else None, path=f.path)
    except Exception:
        bad += 1
        continue
    if a.browser and a.browser.lower() != h["browser"].lower():
        continue
    databases.append((h["browser"], f.path, len(h["visits"]), len(h["downloads"]), len(h["searches"])))

    def keep(t, *texts):
        if lo and (t is None or t < lo) or hi and (t is None or t >= hi):
            return False
        return not needle or any(needle in (x or "").lower() for x in texts)

    profile = f.path.rsplit("/", 1)[0]
    visits += [{"time_utc": kit.iso(v["time"]), "browser": h["browser"], "url": v["url"], "title": v["title"], "how": v["how"], "visits_of_url": v["visit_count"], "profile": profile}
               for v in h["visits"] if keep(v["time"], v["url"], v["title"])]
    downloads += [{"start_utc": kit.iso(d["start"]), "browser": h["browser"], "saved_as": d["target"], "from_url": d["url"], "referrer": d["referrer"], "bytes": d["total"],
                   "state": d["state"], "profile": profile} for d in h["downloads"] if keep(d["start"], d["target"], d["url"], d["referrer"])]
    searches += [{"time_utc": kit.iso(s["time"]), "browser": h["browser"], "term": s["term"], "url": s["url"], "profile": profile} for s in h["searches"] if keep(s["time"], s["term"], s["url"])]

print(f"{len(databases)} history database(s) read{f', {bad} unreadable' if bad else ''}:")
for b, p, nv, nd, ns in databases:
    print(f"  {b:<14} {nv:>7,} visits {nd:>4} downloads {ns:>4} searches  {p}")
print()
for rows, key in ((visits, "visits"), (downloads, "downloads"), (searches, "searches")):
    rows.sort(key=lambda r: next(iter(r.values())) or "", reverse=True)
    run.args.table = None
    run.args.csv = (a.csv.replace(".csv", f"_{key}.csv") if a.csv else None)
    run.report("browser_" + key, rows, title=key.capitalize())
    print()
