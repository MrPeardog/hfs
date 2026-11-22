"""Program Executions from Prefetch

Category: Windows Artifacts
Mirrors: the Prefetch artifact parsers among Forensic Explorer's Artifacts scripts (the purpose only)

Windows records which programs ran in `Windows\\Prefetch\\NAME.EXE-HASH.pf`: the program, how many times it ran, the
times of its most recent runs (the last eight on Windows 8 and later; one before), the volumes it used, and every file
it loaded in its first ten seconds. This lists one row per recorded run, newest first. Windows 10/11 files are
compressed and are decompressed for you. `--exe NAME` keeps programs whose name contains NAME; `--files` lists the files
a program loaded instead (filter them with `--contains`). A Prefetch file's own creation time is about when the program
first ran, and its modified time is about the last run.
"""

import hfs.kit as kit
from hfs.parsers import prefetch

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--exe", help="only programs whose name contains this (case-insensitive)")
run.parser.add_argument("--files", action="store_true", help="list the files the programs loaded instead of the runs")
run.parser.add_argument("--contains", help="with --files: only paths containing this text")
run.parser.add_argument("--deleted", action="store_true", help="include deleted Prefetch files")
run.parse()
a = run.args

runs, loaded, summary, bad = [], [], [], 0
for f in run.files(ext="pf", deleted=None if a.deleted else False, min_size=100):
    try:
        p = prefetch.parse(f.read())
    except Exception:
        bad += 1
        continue
    if a.exe and a.exe.lower() not in p["executable"].lower():
        continue
    vols = "; ".join(f"{v['device_path']} ({v['serial']})" for v in p["volumes"])
    summary.append({"executable": p["executable"], "run_count": p["run_count"], "last_run_utc": kit.iso(p["last_runs"][0]) if p["last_runs"] else None,
                    "first_recorded_utc": kit.iso(p["last_runs"][-1]) if p["last_runs"] else None, "files_loaded": len(p["files"]),
                    "pf_created_utc": kit.iso(f.created), "pf_modified_utc": kit.iso(f.modified), "version": p["version"], "prefetch_file": f.path})
    for i, t in enumerate(p["last_runs"]):
        runs.append({"run_utc": kit.iso(t), "executable": p["executable"], "run_number": p["run_count"] - i if p["run_count"] >= len(p["last_runs"]) else None,
                     "run_count": p["run_count"], "volumes": vols, "prefetch_file": f.path})
    for path in p["files"]:
        if not a.contains or a.contains.lower() in path.lower():
            loaded.append({"executable": p["executable"], "file_loaded": path, "prefetch_file": f.path})
if a.files:
    run.report("prefetch_files_loaded", loaded, title="Files loaded by programs")
else:
    runs.sort(key=lambda r: r["run_utc"], reverse=True)
    run.report("prefetch_runs", runs, title="Recorded program runs", columns=["run_utc", "executable", "run_number", "run_count", "volumes", "prefetch_file"])
    run.args.table = "prefetch_programs"
    summary.sort(key=lambda r: r["last_run_utc"] or "", reverse=True)
    print()
    run.report("prefetch_programs", summary, title="Programs (one row per Prefetch file)")
if bad:
    print(f"  {bad} file(s) could not be read as Prefetch data")
