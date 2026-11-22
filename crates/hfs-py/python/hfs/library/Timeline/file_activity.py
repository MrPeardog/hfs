"""File Activity by Time

Category: Timeline
Mirrors: Forensic Explorer "MFT DateTime Activity" (the purpose only)

When was the machine in use? Counts files by the hour of the day, the day of the week and the month of one of their
times (`--field modified|created|accessed|mft_modified`, default modified). A computer used by one person shows a
rhythm; a burst at 03:00 on one day shows an event. Times are UTC. Installed-from-image files all carrying one stamp
(for example 1980-01-01) are left out with `--skip-epoch`.
"""

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--field", choices=["modified", "created", "accessed", "mft_modified"], default="modified")
run.parser.add_argument("--skip-epoch", action="store_true", help="ignore times before 1990 (system-stamped files)")
run.parser.add_argument("--deleted", action="store_true", help="include deleted files")
run.parse()
a = run.args
scope, params = run.scope_sql()
col = {"modified": "f.modified", "created": "f.created", "accessed": "f.accessed", "mft_modified": "f.mft_modified"}[a.field]
base = (f" FROM files f JOIN volumes v ON v.id = f.volume_id WHERE NOT f.is_dir AND {col} IS NOT NULL"
        + ("" if a.deleted else " AND NOT f.deleted") + (f" AND {col} >= 631152000" if a.skip_epoch else "") + scope)
total = case.scalar("SELECT COUNT(*)" + base, *params) or 0
print(f"{total:,} files with a {a.field} time - {run.scope_text()}")
if not total:
    raise SystemExit(0)
names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
for title, expr, label in (
    ("By hour of day (UTC)", "CAST(strftime('%H', {c}, 'unixepoch') AS INTEGER)", lambda k: f"{k:02d}:00"),
    ("By day of week", "(CAST(strftime('%w', {c}, 'unixepoch') AS INTEGER) + 6) % 7", lambda k: names[k]),
    ("By month", "strftime('%Y-%m', {c}, 'unixepoch')", lambda k: k),
):
    q = case.sql(f"SELECT {expr.format(c=col)} AS k, COUNT(*) AS n" + base + " GROUP BY k ORDER BY k", *params)
    peak = max(r.n for r in q)
    rows = [{"period": label(r.k), "files": r.n, "share_percent": round(r.n * 100 / total, 2), "bar": "#" * max(1, round(r.n * 40 / peak))} for r in q]
    run.args.table = None
    run.report("activity_" + title.split()[1].lower(), rows, title=title)
    print()
