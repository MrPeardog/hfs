"""Timeline to CSV

Category: Timeline
Needs: load_journal (optional, for change-journal events)
Mirrors: Forensic Explorer "Timeline To CSV" (the purpose only)

One time-ordered list of everything with a time: each file's Created, Modified, Accessed and MFT-changed times and, when
the change journal was loaded, every journal event. Times are UTC. Use `--from` and `--to` (YYYY-MM-DD or
YYYY-MM-DD HH:MM) to window it: an unwindowed timeline of a whole volume has hundreds of thousands of rows. Always writes
the CSV (`timeline.csv` unless `--csv` names another file).
"""

import datetime as dt

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--from", dest="start", help="earliest time (UTC)")
run.parser.add_argument("--to", dest="end", help="latest time, exclusive (UTC); a bare date covers the whole day before it")
run.parser.add_argument("--no-files", action="store_true", help="journal events only")
run.parser.add_argument("--no-journal", action="store_true", help="file times only")
run.parser.add_argument("--deleted", action="store_true", help="include deleted files")
run.parse()
a = run.args
a.csv = a.csv or "timeline.csv"


def when(text: str | None):
    if not text:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return dt.datetime.strptime(text, fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            pass
    raise SystemExit(f"cannot read the time {text!r}: use YYYY-MM-DD or YYYY-MM-DD HH:MM")


start, end = when(a.start), when(a.end)
events = []
if not a.no_files:
    for f in run.files(deleted=None if a.deleted else False):
        for label, t in (("Created", f.created), ("Modified", f.modified), ("Accessed", f.accessed), ("MFT changed", f.mft_modified)):
            if t and (not start or t >= start) and (not end or t < end):
                events.append((t, "File time", label, f.path))
if not a.no_journal:
    for e in case.journal(run.evidence, run.part, since=start, until=end):
        path = e.path
        if run.folder and not path.lower().startswith(run.folder.lower() + "/"):
            continue
        events.append((e.time, "Journal", "|".join(e.reasons), path))
events.sort(key=lambda x: (x[0], x[1], x[3]))
rows = [{"time_utc": kit.iso(t), "source": s, "event": ev, "path": p} for t, s, ev, p in events]
run.report("timeline", rows, title="Timeline")
