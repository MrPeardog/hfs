"""Entropy Analysis

Category: File System
Needs: scan (to choose files automatically; otherwise every file of 4 KiB or more is tested)
Mirrors: Forensic Explorer "Entropy Analysis" (the purpose only)

Which files look encrypted? Tests the files in scope that have high entropy (see the Encryption tab for the same results
in the program) and lists the ones that are uniform from end to end (`possible encryption`) or high but uneven. Encrypted
data is statistically uniform; so is well-compressed data with no recognisable header, so treat the list as leads.
`--all` shows every tested file; `--min-size` skips small ones (small files give weak results).
"""

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--min-size", type=int, default=65536, help="test only files of at least this many bytes (default 64 KiB)")
run.parser.add_argument("--all", action="store_true", help="list every tested file, not just the suspicious ones")
run.parser.add_argument("--deleted", action="store_true", help="include deleted files")
run.parse()
a = run.args
if run.evidence is None:
    evidences = [e["id"] for e in case.evidence()]
else:
    evidences = [run.evidence]

paths = [run.folder] if run.folder else None
for ev in evidences:
    for v in case.volumes(ev):
        if (run.part is not None and v["index"] != run.part) or v["file_count"] is None:
            continue
        r = case.entropy_files(ev, v["index"], paths=paths, deleted=a.deleted, min_size=a.min_size)
        print(f"  evidence {ev} partition {v['index']}: {r['tested']:,} files tested {r['by_verdict']}")

rows = []
for r in case.entropy_results(run.evidence, run.part):
    if r.path is None:
        continue
    if run.folder and not r.path.lower().startswith(run.folder.lower() + "/"):
        continue
    if not a.all and r.verdict not in ("encrypted", "not-uniform"):
        continue
    rows.append({"verdict": r.verdict, "confidence": r.confidence, "entropy": round(r.entropy, 4), "chi_p": round(r.chi_p, 3),
                 "random_blocks": f"{r.random_blocks}/{r.blocks}", "size": r.size, "evidence": r.evidence, "path": r.path})
run.report("entropy_analysis", rows, title="Files with high entropy")
