"""Export Files by Type

Category: File System
Needs: scan (for --sig-type)
Mirrors: Forensic Explorer "Export File Types" (the purpose only)

Copies all the files of the chosen kinds out of the evidence into a folder, with the hash manifest `Case.export`
always writes (nothing already in the folder is overwritten). Choose by extension (`--ext jpg,png`) and/or by what the
file's first bytes say it is (`--sig-type JPEG` matches the detected type name containing that text, so it also finds
pictures whose extension was changed). Files keep their folder structure under `--out`.
"""

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--out", required=True, help="folder to export into")
run.parser.add_argument("--ext", help="comma-separated extensions, e.g. jpg,png")
run.parser.add_argument("--sig-type", help="detected type name contains this text (needs the scan), e.g. JPEG")
run.parser.add_argument("--deleted", action="store_true", help="include deleted files")
run.parse()
a = run.args
if not a.ext and not a.sig_type:
    raise SystemExit("choose what to export with --ext and/or --sig-type")
exts = [e.strip().lstrip(".") for e in a.ext.split(",")] if a.ext else None
if a.sig_type and not run.need_scan():
    raise SystemExit(0)

chosen = {}
for f in run.files(deleted=None if a.deleted else False):
    by_ext = bool(exts) and f.extension in exts
    by_sig = bool(a.sig_type) and a.sig_type.lower() in (f.sig_type or "").lower()
    if by_ext or by_sig:
        chosen.setdefault((f.evidence_id, f.partition), []).append(f.path)
total = sum(len(v) for v in chosen.values())
print(f"{total:,} file(s) match - {run.scope_text()}")
if not total:
    raise SystemExit(0)
done = {"files": 0, "bytes": 0, "failed": 0}
for (ev, part), paths in sorted(chosen.items()):
    r = case.export(ev, paths, a.out, part=part, deleted=a.deleted, full_paths=True)
    for k in done:
        done[k] += r[k]
    manifest = r["manifest"]
print(f"exported {done['files']:,} file(s), {done['bytes']:,} bytes, {done['failed']} failed, to {a.out}")
print(f"manifest: {manifest}")
