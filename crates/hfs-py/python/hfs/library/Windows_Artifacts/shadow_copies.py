"""Locate Volume Shadow Copies

Category: Windows Artifacts
Mirrors: Forensic Explorer "Shadow Copy Locate" (the purpose only)

Windows keeps restore points and previous versions of files as shadow-copy snapshots. On the volume they show up in
`System Volume Information` as files named with two GUIDs in braces (`{GUID}{GUID}`), plus the tracking files `Tracking.log`
and `MountPointManagerRemoteDatabase`. This lists them with sizes and times, so you know whether older versions of
files may be recoverable from the image. (This tool lists them; reading the snapshots themselves is not done here.)
"""

import re

import hfs.kit as kit

GUID = r"\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}"
SNAPSHOT = re.compile(GUID + GUID + "$")

run = kit.Run(case, __doc__.splitlines()[0])
run.parse()
rows = []
for f in run.files(path_like="System Volume Information/%", deleted=None):
    kind = "snapshot store" if SNAPSHOT.match(f.name) else ("tracking" if f.name.lower() in ("tracking.log", "mountpointmanagerremotedatabase") else None)
    if kind:
        rows.append({"kind": kind, "name": f.name, "size": f.size, "created_utc": kit.iso(f.created), "modified_utc": kit.iso(f.modified),
                     "deleted": f.deleted, "evidence": f.evidence_id, "partition": f.partition})
run.report("shadow_copies", rows, title="Shadow copy files")
stores = [r for r in rows if r["kind"] == "snapshot store"]
print(f"  {len(stores)} snapshot store file(s), {sum(r['size'] for r in stores):,} bytes")
