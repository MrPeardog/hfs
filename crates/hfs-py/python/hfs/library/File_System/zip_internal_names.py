"""Names Inside Archives

Category: File System
Mirrors: Forensic Explorer "Zip Internal File Names" (the purpose only)

Lists the files inside ZIP archives and the formats built on ZIP (docx, xlsx, pptx, odt, jar, apk, epub), without
extracting anything: name, size, packed size, date and whether the entry is encrypted. `--contains TEXT` keeps entries
whose name includes the text (case-insensitive), which finds, say, a document hidden inside an archive. Archives are read
up to `--max-mb`.
"""

import io
import zipfile

import hfs.kit as kit

ZIPLIKE = ["zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "jar", "apk", "epub", "xlsm", "docm", "pptm"]

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--contains", help="only entries whose name contains this text")
run.parser.add_argument("--max-mb", type=int, default=64, help="skip archives larger than this (default 64 MiB)")
run.parser.add_argument("--deleted", action="store_true", help="include deleted archives")
run.parse()
a = run.args
needle = (a.contains or "").lower()

rows, archives, bad, skipped = [], 0, 0, 0
for f in run.files(ext=ZIPLIKE, deleted=None if a.deleted else False, min_size=22):
    if f.size > a.max_mb * 1024 * 1024:
        skipped += 1
        continue
    try:
        zf = zipfile.ZipFile(io.BytesIO(f.read()))
    except (zipfile.BadZipFile, OSError):
        bad += 1
        continue
    archives += 1
    for i in zf.infolist():
        if needle and needle not in i.filename.lower():
            continue
        rows.append({"archive": f.path, "entry": i.filename, "size": i.file_size, "packed": i.compress_size,
                     "modified": "%04d-%02d-%02d %02d:%02d:%02d" % i.date_time, "encrypted": bool(i.flag_bits & 1)})
run.report("archive_entries", rows, title="Entries inside archives")
print(f"  {archives:,} archive(s) read, {bad} unreadable or damaged, {skipped} over {a.max_mb} MiB skipped")
