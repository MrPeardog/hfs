"""Find Encrypted Files

Category: File System
Mirrors: Forensic Explorer "Encrypted Files" (the purpose only)

Looks inside files for the markers that formats put there when their content is encrypted, which is stronger evidence
than entropy alone:

* ZIP and the Office/OpenDocument/JAR formats built on it: an entry flagged as encrypted (general-purpose flag bit 0);
* old Office files and encrypted OOXML packages (OLE containers holding an `EncryptedPackage` or `EncryptionInfo` stream);
* PDF: an `/Encrypt` entry in the trailer;
* disk encryption containers: BitLocker (`-FVE-FS-`), LUKS, and VeraCrypt/TrueCrypt cannot be recognised by a header, so
  those are left to the entropy test (`entropy_analysis.py`).

Files are read in full up to `--max-mb`. `--bookmark` bookmarks what it finds (folder "Encrypted files").
"""

import io
import zipfile

import hfs.kit as kit

ZIPLIKE = {"zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "jar", "apk", "epub", "xlsm", "docm", "pptm", "vsdx"}

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--max-mb", type=int, default=64, help="skip files larger than this (default 64 MiB)")
run.parser.add_argument("--deleted", action="store_true", help="include deleted files")
run.parser.add_argument("--bookmark", action="store_true")
run.parse()
a = run.args


def indicators(f, data: bytes) -> list[tuple[str, str]]:
    found = []
    head = data[:8]
    if data[:4] == b"PK\x03\x04" or f.extension in ZIPLIKE:
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
            enc = [i.filename for i in zf.infolist() if i.flag_bits & 1]
            if enc:
                found.append(("ZIP entry encrypted", f"{len(enc)} of {len(zf.infolist())} entries, e.g. {enc[0]}"))
        except zipfile.BadZipFile:
            # Damaged or truncated archive: fall back to the first local header's flag.
            if data[:4] == b"PK\x03\x04" and len(data) > 8 and data[6] & 1:
                found.append(("ZIP entry encrypted", "first entry (archive otherwise unreadable)"))
    if head == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        for name in ("EncryptedPackage", "EncryptionInfo", "\x06DataSpaces"):
            if name.encode("utf-16-le") in data:
                found.append(("OLE container holds encrypted content", name.strip("\x06")))
                break
    if data[:5] == b"%PDF-" and b"/Encrypt" in data[-65536:] + data[:65536]:
        found.append(("PDF encrypted", "/Encrypt in the trailer"))
    if data[3:11] == b"-FVE-FS-":
        found.append(("BitLocker volume", "boot sector signature -FVE-FS-"))
    if data[:6] == b"LUKS\xba\xbe":
        found.append(("LUKS container", "header signature"))
    return found


rows, hits, skipped = [], [], 0
for f in run.files(deleted=None if a.deleted else False, min_size=16):
    if f.size > a.max_mb * 1024 * 1024:
        skipped += 1
        continue
    try:
        data = f.read()
    except OSError:
        continue
    for what, detail in indicators(f, data):
        rows.append({"path": f.path, "size": f.size, "indicator": what, "detail": detail, "deleted": f.deleted})
        hits.append(f)
run.report("encrypted_files", rows, title="Files carrying an encryption marker")
if skipped:
    print(f"  {skipped} file(s) over {a.max_mb} MiB were not examined (use --max-mb)")
if a.bookmark and hits:
    print(f"  bookmarked {kit.bookmark_all(case, hits, 'encryption marker', 'Encrypted files')} file(s)")
