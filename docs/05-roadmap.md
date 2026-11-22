# 05 - Roadmap: upgrades and features

Source: the public FEX v5 change log (getdataforensics.com download page, v5.1.2.9028 of Oct 2019 to v5.6.8.7154 of Sep 2026, about 210 entries), compared with what `hfs` has now. The change log is used only as a **list of capabilities users expect**; implementations stay clean-room (public format specs, our own test evidence). Where the log names a third-party tool (Zimmerman tools, ClamAV, Yara, Tesseract-style OCR), the plan is to use the open-source project directly or write our own parser, never GetData's code.

Priority: **P1** core examiner value, builds on what exists; **P2** common casework; **P3** specialist or large; **Skip** deliberately not done.
Size: S = days, M = 1-2 weeks, L = a month or more.

## A. Already covered (for reference)
E01 reading, NTFS/FAT/exFAT, GPT/MBR, hash scan + signature analysis, USN journal, per-evidence time zone (ch.21 / v5.6.8.4340), unallocated space + carving (ch.24), custom carving signatures, timeline, bookmarks, SQL view, CSV export, file/folder export with manifest, tamper-evident log, entropy / encryption pointer, Python scripts + 22-script library (browser, Prefetch, LNK, Recycle Bin $I, photo GPS, shadow copies), column sort/filter, Cancel.

## B. Evidence formats and file systems
| Pri | Item | Change-log hint | Size |
|---|---|---|---|
| P1 | Raw/dd, split raw, VHD/VHDX, VMDK, VDI images | VMDK, VHDX, VDI entries | M |
| P1 | Ex01, L01/Lx01 logical, AFF4, AD1 | Ex01/L01/AFF4/AD1 entries | M each |
| P1 | Verify images against stored acquisition hashes (E01 done; add others) | L01/Ex01/AFF4 verify | S |
| P1 | Physical device / write-blocked disk preview | physical device serial no. | M |
| P2 | ext2/3/4 | (spec item) | M |
| Out of scope | APFS, HFS+, FileVault (Apple products are excluded for now) | - | - |
| P2 | BitLocker (password, recovery key, key file), credentials stored with case | BitLocker/FileVault repository | L |
| P2 | XFS, BTRFS, LVM2, RAID 5/6 reconstruction, Linux sparse | XFS, BTRFS, LVM2, RAID6 | L |
| P2 | Recover Folders (rebuild directories from lost MFT/FAT), orphan folders, FAT recovered folders | Recover Folders entries | M |
| P2 | Logical containers: ZIP/TAR/7z/RAR as evidence | Phone Archive profile | M |
| P3 | DVR file systems (Hikvision, Logitech LVF), QNX | Hikvision, QNX | M each |
| P3 | MBR/partition recognition updates (hybrid, Apple, dynamic disks) | MBR recognition | S |

## C. Processing and search
| Pri | Item | Size |
|---|---|---|
| P1 | **Hash sets**: DONE (NSRL 2/3, Project VIC, custom sets from case files; see 03-progress). Open: EnCase/HashKeeper formats, external-sort import of the full NSRL | M |
| P1 | **Full-text index search** (replace dtSearch with Tantivy; metadata tabs, unallocated clusters, encrypted-file log, hit highlighting in view) | L |
| P1 | **Keyword search**: DONE in step 2 (saved lists, GREP, UTF-16, zip documents, hits as bookmarks; see 03-progress). Open: code pages, nested archives, PDF and email text, unallocated space | M |
| P1 | Evidence Processor: one dialog that chains add, hash, signature, expand archives, index, carve, thumbnails, artifacts; saved profiles; CLI parity | M |
| P1 | Unknown-file signature review and a larger signature table (STL, G-Code, KTX, CR3, LevelDB, SQLite encrypted, crypto wallets, SEGB) | S-M |
| P2 | Expand compound files: ZIP/RAR/7z (with known-password list), TAR/GZ, OLE, PST/OST/EML/MBOX/MSG, OOXML parts, Zip64 | L |
| P2 | Carving additions: OLE2, RAR, GZIP, TIFF, ICO, Office, USN-journal carving, "byte (fast)" mode, search-URL carving, file slack, fragment joining, isCarved column and source columns | M each |
| P2 | Regex search script and column search (AND/OR/NOT), saved filters, custom column layouts | S |
| P2 | Duplicate detection and file-type filters, category tree (All, Documents, Graphics, Video, cloud, VM) | S |
| P3 | OCR on images and PDFs (Tesseract), searchable results | M |
| P3 | Yara rule scanning with bookmarking and logging | M |
| P3 | ClamAV scan (files and email) | S-M |

## D. Viewers and analysis panes
| Pri | Item | Size |
|---|---|---|
| P1 | **Gallery view** (thumbnails, zoom, filters, cache, red border when filtered), video key-frames / storyboard | M |
| P1 | File metadata tab (EXIF, Office, PDF, video, XMP, LNK) with copy and export to text / JSON | M |
| P1 | Hex data inspector (integers, FILETIME, Unix, GUID, etc.), copy as hex/text, selection to bookmark | S |
| P1 | Display view for DOCX/XLSX/PPTX/ODT/PSD/WebP/HEIC/KTX/SQLite tables | M |
| P2 | Disk view (cluster map by type) and Byte Plot / entropy graph (entropy bar chart exists) | M |
| P2 | Hex editor hand-off (external) | S |
| P2 | NTFS permissions / security descriptor viewer, user SID mapping | M |
| P3 | Image classification (Interpol baseline, Project VIC categories, CSAM hash match colours) | M |
| P3 | Graphics Analysis: face / object / weapon detection (needs local ML model; check licensing) | L |

## E. Artifacts (Windows first, then others)
Plan: one parser per artifact in `hfs.parsers`, a script in the library, results saved into an `artifacts` table and shown in an Artifacts tab grouped by device (v5.6.8.6962).

| Pri | Item |
|---|---|
| P1 | Registry hive reader (offline, transaction logs) with user/system quick views: Run/RunOnce, installed programs, USB devices, UserAssist, ShellBags, MRU, network, time zone, shutdown time, AmCache, ShimCache, SAM users |
| P1 | Event logs (.evtx) with filter presets (RDP, scheduled tasks, logons, services) |
| P1 | Jump Lists, thumbcache, Windows 10 Timeline (ActivitiesCache), $I/$R pairing, Windows Search index, Program Compatibility Assistant, Office backstage / MRU |
| P2 | Email: PST/OST, EML/EMLX/MBOX/MSG/EDB/DBX, headers tab, attachments, threads, contacts/calendar, Google Takeout, relationship diagram, export to PDF |
| P2 | Browsers: Chrome/Edge/Brave/Firefox/Safari/Opera (history, downloads, autofill, bookmarks, cookies, cache), URL summary |
| P2 | Cloud: OneDrive, Google Drive, Box, Dropbox |
| Out of scope | Phone and tablet artifacts (iOS, Android) and their backups are excluded for now | - |
| P3 | PC chat and desktop apps: Discord, Teams, Skype, Slack, Signal Desktop, Telegram Desktop, WhatsApp Desktop |
| P3 | Location/GPS: map view (OpenStreetMap), KML/GPX export, date-range filter (photo GPS/KML exists) |
| P3 | Memory forensics via Volatility 3 runner |
| Out of scope | macOS artifacts (excluded with the other Apple products) |
| P3 | Crypto wallets detect, deepfake / AI browsing |

## E2. Eric Zimmerman (EZ) tools integration (user request)
Goal: run the EZ tools from inside the program on the evidence the examiner has selected, and bring their output back into the case. The change log shows the original program does the same (MFTECmd for `$J`, AmCache/AppCompatCache, RBCmd, JLE, ShellBag Explorer, ThumbsViewer).

| Tool | What it parses | How we would use it |
|---|---|---|
| PECmd | Prefetch | Run on exported or streamed .pf files; compare with our own `hfs.parsers.prefetch` |
| MFTECmd | `$MFT`, `$J`, `$Boot`, `$SDS`, `$I30` | Run on `$MFT` / `$UsnJrnl:$J` extracted from the volume; cross-check our NTFS and USN parsers |
| RECmd and Registry Explorer | Registry hives | Batch-file runs (RECmd) feed the Artifacts tab; Registry Explorer opened on exported hives plus logs |
| JLECmd and JumpList Explorer | Jump Lists | Per-user AutomaticDestinations / CustomDestinations |
| ShellBags Explorer / SBECmd | ShellBags in NTUSER/UsrClass | Same hand-off as Registry Explorer |
| LECmd | LNK files | Cross-check `hfs.parsers.lnk` |
| AmcacheParser, AppCompatCacheParser | Amcache.hve, ShimCache | Artifacts rows |
| RBCmd | Recycle Bin `$I` | Cross-check our script |
| EvtxECmd | Event logs | Feeds the evtx filter presets |
| SrumECmd, WxTCmd, SQLECmd, bstrings | SRUM, Windows 10 Timeline, SQLite maps, strings, CSV viewing | Later |

Design (to settle before building):
1. **Tool manager**: Settings page with the folder holding the tools, detected versions, and a Download/Update button (the official `Get-ZimmermanTools` route, the user confirms) so we do not ship the binaries ourselves. They need the .NET runtime (current builds use .NET 9); the page checks for it.
2. **Licence check first**: the command-line tools are published under MIT; the GUI tools (Registry Explorer, ShellBags Explorer, JLE) are free but not open source, so confirm redistribution terms before bundling anything. Default plan: do not bundle, hand off to the user's own copy.
3. **Run as a separate process on a staged copy**: export the needed files from the image (never touch the evidence), hash them, write to a work folder, run the tool, capture its CSV/JSON, import into case tables, and log in the audit trail: tool name, version, command line, input file SHA-256, output SHA-256 (same pattern as `script-start`).
4. **GUI**: right-click a file or folder > "Open with" > a tool list (Registry Explorer on a hive and its `.LOG1/.LOG2`, PECmd on the Prefetch folder, MFTECmd on `$MFT`); a "Run EZ tools" job in the Process menu; results shown in sortable tables and bookmarkable. Command line: `hfs case eztool CASE TOOL [--evidence N] [--part N]`. Python: `hfs.eztools.run(...)`.
5. **Own parsers stay**: they keep working without .NET and serve as an independent check. Differences between our output and the EZ output are reported (a useful validation oracle for both).
Priority: P1 for the hand-off and audit trail with PECmd, MFTECmd, RECmd and Registry Explorer, JLE, ShellBags Explorer; P2 for the rest. Size M for the framework, S per extra tool.

## F. Case management, reporting, workflow
| Pri | Item | Size |
|---|---|---|
| P1 | Reports: HTML/PDF/XLSX/DOCX **Quick Report** (case details, evidence, bookmarks with comments, file list with no export cap, MAC triage, TOC, logo), report templates, investigator details | M |
| P1 | Bookmark folders, comments, icons, tags (including Project VIC categories), bookmark-aware export | S-M |
| P1 | Multi-select in the file table, copy cell(s), right-click menus | S |
| P1 | GUI button for the log check; head-hash note | S |
| P2 | Backup Case, portable case (read-only viewer, "FEX Viewer" equivalent), case merge, evidence groups | M |
| P2 | Scripting: script output into a result table, progress, in-GUI editor with highlighting, scripts shared by GUI and CLI | M |
| P2 | Command-line: every GUI job as a `hfs case` command, default time zone UTC | S-M |
| P2 | Export: Bates numbering, Relativity/load files, Cellebrite-style exports, export with slack, JSON metadata export | M |
| P3 | Timeline upgrades: Excel/chart timeline, sub-second ordering, correlation with artifacts | M |
| P3 | Remote and network: imaging servlet, remote preview, multi-user case server | L |
| P3 | Localisation (translatable GUI strings), high-DPI and multi-monitor polish | M |

## G. Integrity, performance, quality
- P1: tests against **independent oracles** for every new decoder (see the repo rule); keep a regression corpus (`_work`).
- P1: parallel hashing already exists; add multi-volume scheduling, memory caps for huge cases, SQLite batching (J: is slow).
- P2: UI-thread queries move to background (Timeline worst case freezes a few seconds).
- P2: Case-format decision still open (single SQLite file vs folder with sidecars); settle before reports/portable cases.
- P2: Code signing and Defender false-positive handling for `hfs.exe` (user decides exclusions).

## H. Skip, on purpose
- Phones, tablets and Apple products (iOS, Android, macOS, APFS, HFS+): out of scope for now, by the user's decision of 2026-10-22; keep them out of plans until the user says otherwise.
- CodeMeter / dongle licensing, activation, License Manager: not needed.
- Reverse-engineering or unpacking the commercial executable: declined (see project notes).
- dtSearch engine: replaced by Tantivy.
- Live Boot (booting an image in a VM): possible later as a thin wrapper for VirtualBox/VMware (P3), but credential-bypass features (Hello PIN recovery, password reset) are not planned.
- Copying GetData's stock script code, templates or help text: our scripts stay original.

## I. Suggested order
1. **Release 1 (examiner basics)**: hash sets + NSRL, keyword/full-text search, Gallery + metadata + hex inspector, multi-select, Quick Report, more image types (raw, VHD(X), VMDK, Ex01).
2. **Release 2 (Windows artifacts)**: EZ tools hand-off (section E2), registry hive reader and quick views, evtx, jump lists, thumbcache, Timeline/ActivitiesCache, email (PST/EML/MBOX), Artifacts tab by device.
3. **Release 3 (more storage)**: BitLocker, APFS/HFS+, ext4, Recover Folders, archive expansion, more carving.
4. **Release 4 (cloud, PC apps and analysis)**: cloud sync folders, desktop chat apps, location map (photo GPS), OCR, Yara/ClamAV. Phones, Android and Apple products are out of scope for now (decision 2026-10-22).
5. **Later**: image classification, Graphics Analysis, memory, remote, localisation.

## J. Notes on the change-log source
- The page lists about 210 entries; the 2026 entries (v5.6.8.6814 to 7154) are the newest seen; one is dated inconsistently (19 Jan 2025 vs 2026) and a few entries repeat.
- Release notes PDF for v5: https://getdataforensics.com/wp-content/uploads/2020/06/forensic-explorer-v5-release-notes.pdf (not fetched yet; could add detail for the v5.0 base feature set).

## Beta 1 feedback (2026-10-28)
The examiner's notes from installing and using beta 1 are in `docs/07-beta-feedback.md` (ids B1-nn, answers to their questions, suggested order). It supersedes the order above for the next release: quick wins (wildcards, filter by selection, remembered examiner, saved indicator, check column, visible signature analysis), then bookmarks and flags everywhere, then the Cases folder wizard, then DOCX/PDF reports, then KAPE/RegRipper/Python-in-installer.

## Parity target (2026-10-28)
The examiner supplied a list of the 20 essential features of commercial forensic suites and wants HFS to match them as closely as possible over time. `docs/08-commercial-feature-parity.md` maps each one to HFS's status and gives the release plan (Beta 2, Release 2 remainder, Release 3 storage and integrity, Release 4 apps/cloud/memory/AI). It sets the order of the roadmap from here on.

## PST work parked (2026-11-14)
The examiner moved all remaining PST/OST work to the back of the wish list. Parked items:
- Outlook-made test PSTs via `_work\make_pst_test.ps1` (COM route: items were not committed to the PST file with the examiner's managed Outlook; the script was reworked to build each PST in a child process, untested), and `_work\make_pst_vhd.ps1` (built once from empty PSTs; must be rebuilt).
- Comparing `hfs pst` and deleted-item recovery against `_work\pst_made\truth_*.json` (truth files exist; the PSTs are empty shells).
- The end-to-end `hfs case add` + `hfs case mail` test on the VHD, and updating `docs/12-pst.md` with the results.
- Optional `hfs mbox2pst` writer (MBOX in, Unicode PST out) for large-file and deleted-item tests. Caveat: a writer and reader by the same author share blind spots; one Outlook-made PST is still the independent check.
What already works: `hfs pst` reads PST/OST, `hfs mail` reads EML/MBOX, and both are in beta 11.
