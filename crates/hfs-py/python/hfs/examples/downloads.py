"""Where did downloaded files come from?

Windows marks files fetched from the Internet with a `Zone.Identifier` alternate data stream that records
the page and URL they came from. This reads every such stream in the case, saves the results as the table
`x_downloads`, and prints a summary by site.

    python -m hfs run downloads.py --case demo.hfscase
"""

from urllib.parse import urlparse

rows = []
streams = case.sql(
    """SELECT v.evidence_id AS evidence, v.idx AS part, f.record, f.path, f.deleted
       FROM streams s JOIN files f ON f.id = s.file_id JOIN volumes v ON v.id = f.volume_id
       WHERE s.name = 'Zone.Identifier' ORDER BY f.path"""
)
for s in streams:
    text = case.volume(s.evidence, s.part).read(s.record, "Zone.Identifier", max_bytes=16384).decode("utf-8", "replace")
    fields = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    host = fields.get("HostUrl") or fields.get("ReferrerUrl") or ""
    rows.append({
        "evidence": s.evidence,
        "path": s.path,
        "deleted": bool(s.deleted),
        "zone": fields.get("ZoneId"),
        "site": urlparse(host).netloc,
        "referrer": fields.get("ReferrerUrl"),
        "host_url": fields.get("HostUrl"),
    })

if not rows:
    print("no Zone.Identifier streams found (has a volume with a loaded file listing been added?)")
else:
    case.save_table("downloads", rows)
    case.log(f"downloads.py: {len(rows)} files with a download mark")
    print(f"{len(rows)} files carry a download mark; saved as x_downloads\n")
    by_site = {}
    for r in rows:
        by_site.setdefault(r["site"] or "(no URL recorded)", []).append(r)
    for site, group in sorted(by_site.items(), key=lambda kv: -len(kv[1])):
        print(f"{len(group):3}  {site}")
        for r in group[:3]:
            print(f"       {r['path']}{'  (deleted)' if r['deleted'] else ''}")
        if len(group) > 3:
            print(f"       ... and {len(group) - 3} more")
