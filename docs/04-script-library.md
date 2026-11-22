# Script library: Python equivalents of Forensic Explorer's stock scripts

Forensic Explorer ships about 346 Pascal scripts (`Scripts.en`, all written by GetData). The user asked for Python
equivalents that ship inside this program. They are in `crates/hfs-py/python/hfs/library/` and appear in the Scripts window
under "Library".

## How they were made (and why not a translation)
The stock scripts are GetData's work, and the copy used for study is marked "not for redistribution" in
`01-discovery.md`; this project's rule is clean-room and behavioural. A line-by-line translation would be a derivative of
that code, and shipping it in the program would be distributing it. So each library script is **written from scratch to do
the same job**, using only the script's name and what the User Guide says it is for, public file-format knowledge
(ZIP, OLE, PDF, EXIF/TIFF, `$I` Recycle Bin records) and the `hfs` engine. No code, comments or text were copied; the
`Mirrors:` line in each script's header names the Forensic Explorer script whose *purpose* it matches. Where the program already
had a better tool (carving, the entropy tester, the timeline tab) the script is a thin wrapper over it.
If GetData's licence allows redistributing translations, a literal conversion would be possible; that is a decision for the
project owner after reading the licence, and it was not done.

## What is in the library (23 scripts)
| Category | Script | Purpose | Mirrors (purpose only) |
|---|---|---|---|
| File System | `count_files_by_type.py` | files, deleted files and bytes by extension or by detected type | Count Files By Type |
| File System | `count_zero_sectors.py` | share of all-zero sectors per file | Count Zero Sectors |
| File System | `duplicate_files.py` | groups of identical MD5, optional bookmarks of the extra copies | Duplicate MD5 |
| File System | `entropy_analysis.py` | files that look encrypted (uses the entropy tester) | Entropy Analysis |
| File System | `encrypted_files.py` | encryption markers in ZIP/Office/PDF/BitLocker/LUKS files | Encrypted Files |
| File System | `signature_mismatches.py` | extension and content disagree | Signature Analysis |
| File System | `zip_internal_names.py` | names inside ZIP-based files, with a search | Zip Internal File Names |
| File System | `export_by_type.py` | copy out files by extension and/or detected type, with a manifest | Export File Types |
| Search | `regex_search.py` | regular expression over names and/or contents, optional bookmarks | Regex Search, Regex Filename Search |
| Search | `keyword_count.py` | keyword totals and per-file counts | Keyword Search Count, Keywords In Files |
| Bookmarks | `bookmark_by_date.py` | bookmark files in a date range (lists first, `--apply` to bookmark) | Bookmark Files by Date |
| Bookmarks | `bookmark_hash_set_matches.py` | bookmark files in (or not in) the scan's hash set | Bookmark Files By HashSet Match |
| Hashing | `export_hash_list.py` | write a flat MD5 list usable as a hash set | Hash Flat Set From Case |
| Timeline | `timeline_to_csv.py` | file times and change-journal events in one CSV | Timeline To CSV |
| Timeline | `file_activity.py` | activity by hour, weekday, month | MFT DateTime Activity |
| Timeline | `journal_summary.py` | journal events by reason, busy folders, short-lived files | Journal Parser |
| Photos | `photo_metadata_gps.py` | EXIF make/model/time/GPS, KML for Google Earth, distance from a point | Extract Metadata (photos), GoogleEarth KML Create, Distance From Coordinates |
| Windows Artifacts | `recycle_bin_records.py` | `$I` records: original path, size, deletion time (v1 and v2) | INFO2 Finder |
| Windows Artifacts | `prefetch_executions.py` | every recorded program run (last eight on Win 8+), run counts, volumes, files loaded | the Prefetch artifact parsers |
| Windows Artifacts | `lnk_files.py` | shortcut targets with the target's times, drive type/serial/label, machine name, object-ID MAC and time | the LNK artifact parsers |
| Windows Artifacts | `wifi_profiles.py` | saved Wi-Fi networks: SSID, security, auto-join, key stored (not decrypted), profile times | the Windows Wi-Fi profile parser |
| Internet | `browser_history.py` | Chrome/Edge/Brave/Opera/Vivaldi and Firefox history: visits, downloads, searches, WAL included | the browser artifact parsers |
| Windows Artifacts | `shadow_copies.py` | volume shadow copy files in System Volume Information | Shadow Copy Locate |

Every script takes `--evidence`, `--part`, `--folder` (default: what you were looking at in the program), `--csv`,
`--limit` and `--table`; run with `-h` (the **Options** button in the Scripts window) for the rest. Results are printed,
saved in the case as `x_<name>`, and optionally written to CSV. The shared helper is `hfs.kit`.

## What was not converted, and why
| Stock folder (scripts) | Status |
|---|---|
| RamDisk (15), Evidence "CLI launcher", Live_Boot (1), Backup (3), Reference_Library (2), Email (1), Excel (4), Scripts (3: GUI creator, custom filter) | **Not applicable here.** They launch third-party tools from a RAM disk, drive Forensic Explorer's own GUI forms, build Excel charts through Excel, or deploy a VirtualBox VM. The Scripts window and `hfs run` cover the scripting ground; the engine's own export, Python and CSV cover reporting. |
| File_System: Disk_View colour scripts (7), Metadata column show/hide, Clear_Columns | GUI-state scripts (they colour the disk view or toggle columns): the GUI's sortable, filterable columns replace them. |
| File_System: File_Carver, Custom_Hashing, Hash_Files, Signature_Analysis, Expand_Compound_Files | Done natively in the program (carving incl. your own signatures, scan, hash sets). |
| File_System: ESE_Parse_To_CSV, Thumbcache, Video thumbnails, Skin tone, Fuzzy hash (ssdeep), PhotoDNA, differential hash | Need parsers or algorithms not written yet (ESE database, thumbcache, ssdeep, PhotoDNA is licensed). Candidates for a later batch (ESE and thumbcache are public formats; ssdeep is a published algorithm). |
| File_System: CEM / child-exploitation search scripts, CAM, Classification, CETS category bookmarks | Depend on category hash lists supplied by law-enforcement programmes; the generic parts exist (`bookmark_hash_set_matches.py`, regex and keyword search, bookmark folders). |
| Artifacts (80), Quick_Reference (94) | Mostly regex and parser scripts for browsers, chat, mobile, Windows artifacts. **Done: browser history, Prefetch, LNK** (the parsers are reusable: `hfs.parsers`). Next: jump lists (OLE/CFB with embedded LNK streams), Chrome logins/cookies metadata, Firefox downloads in newer profiles, chat/mobile databases, then a Windows registry hive reader. |
| Registry (5), Triage (5) | Need a registry hive (regf) parser, not written yet; triage scripts are compositions of those. |
| Bookmarks: Add folders (illicit images/videos), Create_Bookmark_Folders, Bookmark by device | Bookmark folders exist as plain names; a folder-template script is easy and not yet written. |
| iTunes backup, Investigator notes, Highlighted file information, GPS (others) | iTunes backup parsing and note-taking forms not written. |

## Checks
`tests/test_library.py` (22 tests, 81 in the suite) runs **every** script for real through `python -m hfs run` on a disk
image built in pure Python with known content (a real ZIP, a ZIP with the encrypted flag set, a PDF with `/Encrypt`, JPEGs
with hand-built EXIF and GPS, `$I` records of both versions, duplicates, a zero-filled file, a random file) and checks the
results against what was put in. Two scripts were also run on the real laptop image: the encrypted-files script found the
password-protected Word document on the user's Desktop and in Downloads (an `EncryptedPackage` stream) and the photo script
read four phone photos with GPS; that run exposed a bug (an altitude of 4,294,967,274 m: the camera wrote a signed value in an
unsigned field) which is fixed. The timeline script's counts for one minute of the laptop volume equal independent SQL counts of
the journal and file-time rows.

## Browser history, Prefetch and LNK (second batch)
Parsers live in `hfs/parsers/` (`prefetch.py`, `lnk.py`, `browser.py`) so scripts and your own code share them. Formats come from public descriptions (MS-SHLLINK, libscca's Prefetch notes, the Chromium and Firefox schemas); nothing was copied.
- **Prefetch:** versions 17, 23, 26, 30/31; Windows 10 files are an XPRESS Huffman stream behind a `MAM` header, decompressed by the engine's own decoder (`hfs_fs::wof`), which needed two fixes found on real files: the stream is **one block, not 64 KiB chunks**, matches longer than 65,535 bytes use a **32-bit length**, and the final match may run past the stated size (cut off there; the strict WOF path is unchanged). All 418 Prefetch files in the two Windows images decompress and their own size field and `SCCA` signature agree (before the fixes only 293 did); every one parses with plausible values. For VeraCrypt the run count (5), the five last-run times, the Prefetch file's creation (first run + 10 s) and modified (last run + 10 s) times agree with each other.
- **LNK:** target path, size and times, drive type/serial/label, relative path, arguments, working directory, tracker block (machine name, object-ID GUID with its creation time and MAC). A test with a hand-built link exposed a real bug (the machine name came back empty on real files too; fixed). The laptop's Recent links name **two different computers** (`desktop-jei7853`, `desktop-d9rv5sp`) and two removable volumes (serials 52FCEE23 "SUPERSECURE", AEC7B1A7 "ARG-BRICK").
- **Browsers:** the database is copied to a temp file with its `-wal` (rows still only in the log are included), visits with how the user arrived (typed, link, bookmark...), downloads with the source URL chain, search terms. Checked on the real laptop: Chrome visit count equals SQLite's own `COUNT(*)` on the exported file (371), the installer download starts at the installer file's own creation time (17:31:09), the search `veracrypt` precedes it by 11 s, and Prefetch then shows the installer running at 17:31:34.
Tests: 16 in `tests/test_artifacts.py` (97 in the suite): hand-built links, Prefetch of every version, Chromium/Firefox/WAL databases, the three scripts on a built image, and (when the demo case is present) all real Prefetch files plus the VeraCrypt story across the three artifacts.
Limits: deleted history rows (SQLite free pages) are not carved; Safari, Chrome cookies and passwords are not read; LNK shell-item lists (ID lists) are skipped, so a link with no link-info block gets only its relative path; Jump Lists (which embed LNK streams) are not parsed; Prefetch volume records for versions other than 30 come from the documented sizes and are covered only by synthetic files.

## Contributed script not shipped
`pyScripts/Operating System Artifacts.py` (supplied by the project owner) is a partial line-for-line Python port of GetData's `Operating_System.pas`: the same column tables, constants and Pascal-style names, only helpers and tables with no code that reads evidence. It was **not** added to the library, for the redistribution reason above. Its Prefetch part is covered by `prefetch_executions.py`; its Wi-Fi part by the new original `wifi_profiles.py` (written from the public profile XML layout; tested with built profiles, including a malformed file and the rule that the encrypted key is never printed; the two real images hold no Wi-Fi profiles).
