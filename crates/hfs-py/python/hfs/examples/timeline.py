"""What happened to a file? Show its NTFS change-journal history, with moves called out.

    python -m hfs run timeline.py --case demo.hfscase NAME_PATTERN [EVIDENCE_ID]

NAME_PATTERN is an SQL LIKE pattern on the file name (for example `DontOpen%`). The journal must have been
loaded with `hfs case usn` (or `case.load_journal`).
"""

import sys

if case is None or not args:
    sys.exit("usage: python -m hfs run timeline.py --case CASE NAME_PATTERN [EVIDENCE_ID]")

evidence = int(args[1]) if len(args) > 1 else None
events = case.journal(evidence=evidence, name_like=args[0])
if not events:
    sys.exit(f"no journal records for names like {args[0]!r} (is the journal loaded?)")

previous = None
for ev in events:
    note = ""
    if "RENAME_OLD_NAME" in ev.reasons:
        note = "   <- leaves this name"
    elif "RENAME_NEW_NAME" in ev.reasons and previous and previous.path != ev.path and "RENAME_OLD_NAME" in previous.reasons:
        note = f"   <- moved here from {previous.parent_path or '(volume root)'}/"
    # Show each state change once rather than the CLOSE echo that follows it.
    if previous and ev.reasons == previous.reasons + ("CLOSE",) and ev.path == previous.path and not note:
        previous = ev
        continue
    print(f"{ev.time:%Y-%m-%d %H:%M:%S}  {','.join(r for r in ev.reasons if r != 'CLOSE'):<44} {ev.path}{note}")
    previous = ev
print(f"\n{len(events)} journal records")
