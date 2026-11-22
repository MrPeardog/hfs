"""Shortcut (LNK) Files

Category: Windows Artifacts
Mirrors: the LNK artifact parsers among Forensic Explorer's Artifacts scripts (the purpose only)

A `.lnk` file records what it points to: the target's path, size and its created/accessed/modified times as they were when
the link was made, the volume it was on (fixed disk, removable, network; serial number; label), the computer that made
it and the target's object ID (whose time and MAC address identify the machine and when the object was created). Links in
`Recent` appear when a user opens a file, so they show files that were opened, including from USB sticks and network
shares, even after the file is gone. This reads every `.lnk` in scope and tabulates them. `--recent` keeps only the
`Recent` folders; `--target TEXT` keeps links whose target contains TEXT; `--removable` keeps links to removable media.
"""

import hfs.kit as kit
from hfs.parsers import lnk

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--recent", action="store_true", help="only links in Recent folders")
run.parser.add_argument("--target", help="only links whose target contains this text")
run.parser.add_argument("--removable", action="store_true", help="only links to removable or network volumes")
run.parser.add_argument("--deleted", action="store_true", help="include deleted links")
run.parse()
a = run.args

rows, bad = [], 0
for f in run.files(ext="lnk", deleted=None if a.deleted else False, min_size=76, max_size=1 << 20):
    if a.recent and "/recent/" not in "/" + f.path.lower():
        continue
    try:
        l = lnk.parse(f.read())
    except Exception:
        bad += 1
        continue
    if a.target and a.target.lower() not in (l["target"] or "").lower():
        continue
    if a.removable and l["drive_type"] not in ("removable", "network"):
        continue
    rows.append({
        "link_modified_utc": kit.iso(f.modified), "link": f.path, "target": l["target"], "target_size": l["target_size"],
        "target_created_utc": kit.iso(l["target_created"]), "target_modified_utc": kit.iso(l["target_modified"]), "target_accessed_utc": kit.iso(l["target_accessed"]),
        "drive_type": l["drive_type"], "drive_serial": l["drive_serial"], "volume_label": l["volume_label"], "network_share": l["network_share"],
        "arguments": l["arguments"], "working_dir": l["working_dir"], "machine": l["machine"], "object_mac": l["object_mac"], "object_time_utc": kit.iso(l["object_time"]),
    })
rows.sort(key=lambda r: r["link_modified_utc"] or "", reverse=True)
run.report("lnk_files", rows, title="Shortcut files")
vols = {}
for r in rows:
    if r["drive_serial"]:
        vols.setdefault((r["drive_serial"], r["drive_type"], r["volume_label"]), 0)
        vols[(r["drive_serial"], r["drive_type"], r["volume_label"])] += 1
if vols:
    print("\n  Volumes the links point to (serial, type, label: links):")
    for (serial, typ, label), n in sorted(vols.items(), key=lambda x: -x[1]):
        print(f"    {serial}  {typ:<10} {label or '-':<20} {n}")
if bad:
    print(f"  {bad} file(s) with a .lnk name were not shortcut files")
