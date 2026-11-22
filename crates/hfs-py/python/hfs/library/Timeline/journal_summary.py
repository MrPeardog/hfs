"""Change Journal Summary

Category: Timeline
Needs: load_journal (NTFS change journal)
Mirrors: Forensic Explorer "Journal Parser" (the purpose only)

What the NTFS change journal says happened: how many events of each kind (create, delete, rename, data change,
security change...), the folders with the most activity, and the files that were created and then deleted again
(short-lived files, often temporary copies or tools that cleaned up). Use `--reason` to list the events of one kind
(for example `--reason FILE_DELETE`), `--from`/`--to` to window by UTC date.
"""

import collections
import datetime as dt

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--reason", help="list events whose reasons include this (e.g. FILE_DELETE, RENAME_NEW_NAME)")
run.parser.add_argument("--from", dest="start", help="earliest date (YYYY-MM-DD, UTC)")
run.parser.add_argument("--to", dest="end", help="latest date, exclusive (YYYY-MM-DD, UTC)")
run.parse()
a = run.args


def day(text):
    return dt.datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc) if text else None


events = [e for e in case.journal(run.evidence, run.part, since=day(a.start), until=day(a.end))
          if not run.folder or e.path.lower().startswith(run.folder.lower() + "/")]
if not events:
    print("No change-journal records in scope. Load one with Process > Load change journal (NTFS).")
    raise SystemExit(0)
print(f"{len(events):,} journal events, {kit.iso(min(e.time for e in events if e.time))} to {kit.iso(max(e.time for e in events if e.time))} UTC - {run.scope_text()}\n")

if a.reason:
    rows = [{"time_utc": kit.iso(e.time), "reasons": "|".join(e.reasons), "path": e.path} for e in events if a.reason.upper() in "|".join(e.reasons)]
    run.report("journal_events", rows, title=f"Events with {a.reason.upper()}")
    raise SystemExit(0)

by_reason = collections.Counter(r for e in events for r in e.reasons if r != "CLOSE")
run.args.table = None
run.report("journal_by_reason", [{"reason": r, "events": n} for r, n in by_reason.most_common()], title="Events by reason")
print()
by_folder = collections.Counter(e.parent_path or "(root)" for e in events)
run.report("journal_busy_folders", [{"folder": p, "events": n} for p, n in by_folder.most_common()], title="Busiest folders")
print()
created, deleted_at, last_name = {}, {}, {}
for e in events:
    key = (e.evidence_id, e.partition, e.file_record, e.file_seq)
    last_name[key] = e.path
    if "FILE_CREATE" in e.reasons:
        created.setdefault(key, e.time)
    if "FILE_DELETE" in e.reasons:
        deleted_at[key] = e.time
short = [{"created_utc": kit.iso(created[k]), "deleted_utc": kit.iso(t), "lived_seconds": int((t - created[k]).total_seconds()), "path": last_name[k]}
         for k, t in deleted_at.items() if k in created and t and created[k]]
short.sort(key=lambda r: r["lived_seconds"])
run.report("journal_short_lived", short, title="Created and then deleted (shortest-lived first)")
