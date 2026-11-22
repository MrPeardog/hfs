"""Signature Mismatches

Category: File System
Needs: scan
Mirrors: Forensic Explorer "Signature Analysis" (the purpose only)

Files whose name says one kind of file and whose first bytes say another (a `.jpg` that is really a zip, a `.txt`
that is an executable). Needs the hash and signature scan. Files whose extension implies a type that is absent are
listed too, since that is how renamed or damaged files and hidden containers show. `--bookmark` bookmarks them
(folder "Signature mismatches").
"""

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--deleted", action="store_true", help="include deleted files")
run.parser.add_argument("--bookmark", action="store_true")
run.parse()
a = run.args
if not run.need_scan():
    raise SystemExit(0)

found = list(run.files(status="MISMATCH", deleted=None if a.deleted else False, order_by="path"))
rows = [{"path": f.path, "extension": f.extension, "found_to_be": f.sig_type, "size": f.size, "entropy": round(f.entropy, 3) if f.entropy is not None else None, "evidence": f.evidence_id}
        for f in found]
run.report("signature_mismatches", rows, title="Extension and content disagree")
if a.bookmark and found:
    print(f"  bookmarked {kit.bookmark_all(case, found, 'signature mismatch', 'Signature mismatches')} file(s)")
