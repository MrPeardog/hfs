# Beta feedback log

Feedback from testing the installed beta. Each item has an id (`B1-nn` = beta 1), a size (S = hours, M = a day or two, L = several days) and a status. Source: the examiner's notes "HFS BETA TEST 1" (installed in `C:\Users\rjpea\AppData\Local\Programs\HFS`, version 0.1.0 beta1), dated 2026-10-28.

## Answers to the questions in the notes

| Question | Answer |
|---|---|
| Does the case auto-save? | Effectively yes: the case is one SQLite file and every action (bookmark, scan, job result) is committed when it happens, so there is no unsaved state to lose except a job that is still running (which keeps what it finished). The window does not say so. **B1-33**: say it (title bar / File menu "Saved automatically"), and show the last commit time. |
| Wildcard `*` in Search does not work | Confirmed gap, not a bug in one place: the column filters understand `=`, `!`, `>` and `a\|b` but not `*`/`?`, and file search is a plain substring match. **B1-12** adds `*` and `?` (and extension forms like `*.docx`) everywhere a filter or search box takes text. |
| Python in the installer | Possible. Python's embeddable package is about 10 MB and our bridge is a single abi3 wheel that runs on any Python 3.8+, so the installer can offer an optional "Scripting (Python)" component that unpacks both next to HFS and registers them for the Scripts window. **B1-34**. |
| KAPE integration for triage | KAPE is Kroll's tool with its own licence; HFS would hand off to the user's own copy the same way as the Zimmerman tools (audit-logged, copies of the evidence files only). Separately HFS can have its own "Triage" action (a target list of high-value paths, collected into a folder with a hashed manifest), which needs no third party. **B1-30**. |
| RegRipper: convert to Python or Rust first? | Recommend neither first. Step 1 is a hand-off like Zimmerman (Send to > RegRipper on a hive copy, output into Tool Results; its Windows build `rip.exe` needs no Perl). Step 2 is native Rust views for the plugins that matter most (many are already covered by our registry views: system, USB, networks, UserAssist, BAM, Amcache, ShimCache, ShellBags, MRUs), written from the behaviour of the plugins and the registry format, plugin by plugin. A mass translation of Perl is the slowest route and copies code whose licence has to be checked first. **B1-40**. |

## Items

### A. Start and case management
| Id | Item | Size | Status |
|---|---|---|---|
| B1-09 | New case dialog: remember the examiner (drop-down of previous names) | S | new |
| B1-11 | First run: ask for a **Cases folder**; every case lives in a sub-folder named by case name or number (case file, index, thumbnails, tool runs together). A short wizard: case number, name, examiner, evidence | M | new |
| B1-33 | Say that the case saves itself; show the last save time | S | new |

### B. Bookmarks and flags (the biggest group)
| Id | Item | Size | Status |
|---|---|---|---|
| B1-04 | Bookmark a **selected portion of text** inside a file (text/hex pane): right-click > Bookmark selection (file, offset range, the text, a comment) | M | new |
| B1-05 | A check-box column in the File System table (and other tables) to bookmark without the bar | S | new |
| B1-06 | Bookmark the **metadata** of an image (the Metadata tab) | S | new |
| B1-07, B1-28 | Bookmark **carved files** (right-click in Carved Files) | S | new |
| B1-08, B1-26 | **Gallery** right-click: bookmark / flag / go to in file system / export; right-click on a picture | S | new |
| B1-25 | Gallery: **space bar** flags/bookmarks the current picture and advances to the next | S | new |
| B1-21 | **Flag types** besides plain bookmarks (for example Follow up, Interesting, Relevant, Exculpatory, Reviewed - not relevant), each with a colour; filter and report by flag | M | new |
| B1-22 | Flag a file for follow-up; **auto-flag/colour high-entropy files** | S | new |
| B1-23 | Right-click an encrypted-looking (high entropy) file: go to it in the file system / bookmark / flag | S | new |
| B1-31 | Bookmark the output of the Zimmerman tools (Tool Results rows) for reporting | S | new |
| B1-33b | Keyword Search: bookmark the hit **with its context** and the file; put **every keyword searched** into the case's bookmarks/report so the search record is part of the case | M | new |

### C. Filtering and search
| Id | Item | Size | Status |
|---|---|---|---|
| B1-13 | Artifacts (and every table): right-click a cell (for example a user name) > **Filter by selection** (and exclude selection) | S | new |
| B1-12 | `*` and `?` wildcards in filters and search; filter all files by name or extension (an "Extension" column, quick buttons for pictures, documents, archives, ...) | S | new |
| B1-35 | **File signature analysis** as a visible feature: run, show mismatches (extension vs header) in a view and a filter. (The engine and a Signature column exist; the beta user did not find it.) | S | new |

### D. Reporting
| Id | Item | Size | Status |
|---|---|---|---|
| B1-20 | Reports in **PDF and DOCX** (today: HTML + CSV). Plan: DOCX written directly (zip of XML), PDF through the installed browser's headless print (no new dependency), both from the same report model | M | new |
| B1-15 | Examining a hive with Registry Explorer or other Zimmerman tools: a way to **record that it was examined in HFS** and to bring selected output into the report (audit-log entry "opened in <tool>" exists; add a note/bookmark path for what the examiner found) | S | new |

### E. Integrations
| Id | Item | Size | Status |
|---|---|---|---|
| B1-30 | KAPE hand-off and/or HFS's own Triage collection (see answers) | M | new |
| B1-40 | RegRipper hand-off, then native plugin views | M + ongoing | new |
| B1-34 | Optional Python component in the installer | S-M | new |

## Suggested order
1. **Quick wins that remove friction** (about two days): B1-12 wildcards, B1-13 filter by selection, B1-09 remember examiner, B1-33 "saved" indicator, B1-05 check column, B1-35 make signature analysis visible.
2. **Bookmarks and flags** (B1-04, 06, 07/28, 08/26, 21, 22, 23, 25, 31, 33b): one design (a flag type + colour on every bookmark, a right-click "Bookmark / Flag" menu in every table and in the Gallery), then the individual places. Needs one schema step (flag column).
3. **Cases folder wizard** (B1-11).
4. **Reporting in DOCX/PDF** (B1-20, B1-15).
5. **Integrations** (B1-30, B1-34, B1-40).

## Next beta
Beta 2 = groups 1 and 2 above. Rebuild with `installer\build.ps1` after bumping the version in `Cargo.toml` and `AppBeta` in `installer\hfs.iss`.

## Progress (2026-10-28, paused by the examiner; resume here)
**Done (group 1, quick wins) - in the source, not yet in an installer:** B1-12 wildcards `*`/`?` in every column filter and the file-name search (`a|b` alternatives) plus a Quick filter menu (pictures, documents, archives, programs, email, audio/video, databases/logs); B1-13 right-click "Filter by this row" (keep only / hide this value) in the File System, Artifacts, Events, Email and Tool Results tables; B1-09 remembered examiners (`%APPDATA%\hfs\examiners.txt`, recent-names drop-down, latest pre-filled); B1-33 "Saved automatically, last change ..." on the Evidence tab; B1-05 Mark check column in the File System table (tick = bookmark, untick = remove); B1-35 "Signature analysis" menu (mismatches, no extension, unknown, all zeros, errors). Tests green: hfs-case 63, hfs-gui 44.

**Started (group 2, bookmarks and flags):** case schema v15 with table `bookmark_details` (flag, what, excerpt, offset, length); `hfs-case/src/flags.rs` (six flags with colours: Follow up, Interesting, Relevant, Exculpatory, Not relevant, Do not review; `set_flag`, `flag_files`, `bookmark_file_excerpt`, `bookmark_snapshots` for carved files / tool-result rows / keyword searches, `file_flags`); `bookmark_*_flagged` variants for timeline/artifacts/events; `BookmarkRow` carries flag/what/excerpt. All tested in hfs-case.

**Next (GUI part of group 2, nothing of it written yet):** a `flagui` helper (colour dot, "Flag" menu); `data::BookmarkItem` + query with the new fields; flag combo in the shared bookmark bar and the Timeline bar (use the `_flagged` calls); flag column and "Set flag" in the Bookmarks tab; coloured Mark column and right-click Flag in the file table and the selection bar; text-selection bookmark in the Text pane (use `TextEdit::show` cursor range); Metadata tab "Bookmark metadata"; Carved Files right-click; Gallery right-click and space-bar flag-and-advance; Encryption tab right-click (go to / bookmark / flag) and auto-colour of high-entropy files; Tool Results row bookmarks; Keyword Search hit-with-context bookmark and "every keyword searched" recorded as a bookmark; report sections for flags and excerpts. Then group 3 (Cases folder wizard), group 4 (DOCX/PDF reports), group 5 (KAPE, RegRipper, Python in the installer), and a beta 2 installer (`installer\build.ps1` after bumping the version).

## Progress (2026-10-28, later: flags in the GUI, first slice)
**Done:** `hfs-gui/src/flagui.rs` (colour, dot, `picker` drop-down, right-click `menu`); `data::BookmarkItem` has flag/what/excerpt; flag drop-down in the shared bookmark bar (Artifacts, Events) and the Timeline bar (use the `_flagged` calls); Bookmarks tab has a Flag column (first) and "Set flag" in the toolbar, excerpt shown on hover; File System table: Mark column shows the flag dot, right-click > Flag sets/clears it for the selected rows (`flag_files`). `data::bookmarked_files` now returns file id -> flag. Checked by screenshot on a copy of the demo case (hook `HFS_GUI_TAB=bookmarks`, lowercase tab names).

**Still to do in group 2:** text-selection bookmark (Text pane), Metadata tab button, Carved Files right-click, Gallery right-click + space-bar flag-and-advance, Encryption tab right-click + auto-colour of high-entropy files, Tool Results row bookmarks, Keyword hit-with-context + "every keyword searched", flag/excerpt sections in the report, an `hfs case flag` CLI. Then groups 3-5 and the beta 2 installer.

## Progress (2026-10-28, group 2 finished in source)
**Done:** flags/bookmarks in every place the notes asked for:
- Carved Files: right-click Bookmark / Bookmark and flag (folder "Carved files", kind `carved`).
- Gallery: right-click (Bookmark, Bookmark and flag, Show in File System; acts on the whole selection when the picture is in it), flag dot on thumbnails (gold = bookmarked only), **space bar** flags the current picture (or selection) with the flag picked next to "Space bar:" (default Follow up) and moves to the next picture; carved pictures are bookmarked too.
- Encryption tab: right-click (Go to in File System, Bookmark, flag), flag dot in the Verdict column, "Flag possible encryption" button (`flag_encrypted_files`, Follow up).
- Tool Results: right-click or detail-pane "Bookmark" for a row (folder "Tool results", kind `tool-result`, the row's fields kept as the detail).
- Keyword Search: right-click a hit = bookmark with its context (`bookmark_file_excerpt`, what `keyword`, offset, folder "Keyword hits: <search>"); "Record all searches" bookmarks every search in "Keyword searches" (kind `keyword-search`).
- Text pane: select text, "Bookmark selection" (what `selection`, byte offset/length, folder "Text selections"). Offsets for UTF-8 are exact when the file has no invalid bytes; UTF-16 assumes no surrogate pairs.
- Metadata pane: "Bookmark metadata" (folder "Metadata").
- Quick Report: flag badge (colour), excerpt block (selection / metadata / keyword hit), CSV gets Flag, Part, Excerpt columns at the end.
- CLI: `hfs case bookmark CASE flag NAME|none ID...`, `... flags`.
- Tests: hfs-case 64, hfs-gui 44, hfs-cli 3 pass. Screenshot-checked only the Bookmarks tab; the new menus, the Gallery space bar and the Text selection have not been looked at in a running window.

**Not done / notes:** Hex pane bookmark still stores a comment only (no offset range via `bookmark_file_excerpt`); Gallery has no Export on right-click; Python bridge (`hfs-py`) not rebuilt/tested for schema v15. Next: group 3 (Cases folder wizard), 4 (DOCX/PDF reports), 5 (integrations), beta 2 installer.

## Beta 2 built (2026-10-28)
Installer `installer\Output\HFS-Setup-0.1.0-beta2.exe`, title bar shows "0.1.0 beta 2" (the user noticed beta 2's first build still said only 0.1.0; fixed). Awaiting the user's beta 2 feedback; then groups 3-5.

## Beta 2 feedback (2026-10-29, from `HFS BETA 2.txt`) - ids B2-nn
| Id | Note | Status |
|---|---|---|
| B2-01 | Carved Files: right-click Bookmark gave no sign it worked | **Fixed in source**: new Mark column (flag dot, or "Bookmarked") |
| B2-02 | Gallery: Space bookmarks and advances but no arrow keys to skip pictures; selection box lost after Space | **Fixed in source**: arrow keys (Shift extends); selection kept (the bookmark refresh no longer reloads the whole gallery) |
| B2-03 | After installing a new copy the tool folders had to be set again | **Open, not reproduced**: Zimmerman tools folder (`%APPDATA%\hfs\eztools.txt`) and python.exe choice are stored outside the install folder and the installer does not touch them. Need to know which setting was lost |
| B2-04 | Right-click is sensitive, sometimes does not act on the row under the pointer | **Open**: need the tab and an example |
| B2-05 | Font size selection, dark mode | **Done in source**: View menu, Dark/Light and 5 text sizes, saved in `%APPDATA%\hfs\look.txt` |
| B2-06 | Hex and Text panes: no highlight while sweeping the cursor (the right area is still reported) | **Not reproduced**: hex selection colour made stronger, text selection colour forced; needs a check in a running window |
| B2-06b | Quick Report "Choose file" wording | **Fixed**: "Report name and location..." |
| B2-07 | Artifacts: right-click lacks Bookmark | **Fixed in source** (also Events): Bookmark / Bookmark and flag; acts on the selection if the row is in it |

Tests: hfs-gui 45 pass. Not yet in an installer (would be beta 3).

## B2-03 resolved (2026-10-29): Zimmerman tools from zips
Cause: the user's tools folder (`E:\Ziimmerman Tools`) is mostly `.zip` files; HFS only looked for unpacked `.exe`s. Now `hfs-case/src/eztools.rs`: `unpack_tools` extracts each zip once into `%APPDATA%\hfs\tools\<zip name>` (`$HFS_TOOLCACHE`; marker file = zip size+mtime; zip-slip refused), `find_exe` also looks there, `status` = Ready / InZip / Missing. GUI: File > Zimmerman tools... (`hfs-gui/src/tools_ui.rs`: folder, Choose, Unpack now, per-tool status, Get-ZimmermanTools.ps1 note); unpacks in the background at start and after choosing a folder. CLI: `hfs eztools unpack`, `list` shows "in a zip". Checked on all 26 zips (MFTECmd runs from the cache). Also: `tools` / `ZimmermanTools` folder beside the program is used when nothing is saved. Plan from the user: the final instruction to users is to run Get-ZimmermanTools.ps1 to standardise the download (text is in the window; also add it to the installer notes / BETA-README).

## Cases folder wizard (B1-11) done in source (2026-10-29)
New case window: Cases folder (remembered in `%APPDATA%\hfs\cases.txt`), case number (meta `number`, `Case::set_number`, shown in the Evidence heading), name, examiner, optional image to add at once. Creates `<cases folder>\<number - name>\<name>.hfscase`; the index, thumbnails and tool results sit beside it in that folder. Refuses an existing case file. Open case starts in the Cases folder. Hook `HFS_GUI_NEWCASE=1` for screenshots. Not done: change the Cases folder outside the New case window; number in report/title bar. Next: group 4 (DOCX/PDF reports), 5 (KAPE, RegRipper, Python in installer), beta 3 installer (bump `Cargo.toml`, `BETA` in hfs-gui main.rs, hfs-cli string, `AppBeta` in installer/hfs.iss).

## Group 4 (B1-20) DOCX/PDF reports and group 5 (B1-30) KAPE, done in source (2026-10-29)
**Reports:** `hfs-case/src/report_doc.rs`: the report is a list of blocks; renderers for HTML (master), DOCX (written directly as a zip of XML, stored entries, pictures embedded) and PDF (the HTML printed by Edge/Chrome headless with a throw-away profile, `$HFS_BROWSER` to override). `ReportOptions` has `html/docx/pdf`; the name given gets each extension (a name with its own dots keeps them); never overwrites; every file's SHA-256 goes into the audit log. CLI `--format html,docx,pdf`; GUI Quick Report has format check boxes and an Open button per file. Checked: DOCX opens in Word 8 pages / 11 tables with a picture and flag; PDF printed (202 KB; page images not viewed, no renderer here). Unit tests: zip parts, escaping, JPEG size.
**KAPE:** `hfs-case/src/kape.rs`. Decision: HFS does NOT run kape.exe (needs administrator rights and a mounted drive). It reads the examiner's KAPE folder (`%APPDATA%\hfs\kape.txt`, `$HFS_KAPE`): targets (`.tkape`, compound expanded, path/mask/recursive rules matched against the file listing, copied out through the hashed/audited export into `in\C\...`) and modules (`.mkape`: only programs in `Modules\bin`, variables `%sourceDirectory% %destinationDirectory% %kapeDirectory% %sourceFile%` (FileMask, `|` alternatives); live-system, volatility and user-variable modules are skipped with the reason). Run folder `<case>.hfsout\eztools\<time>-KAPE-<target>\{in,out,log.txt,run.json}` so Tool Results lists it; `out` also has `collection-rules.csv` (files per rule) and `collection-manifest.csv`. CLI `hfs kape set-dir|targets|modules|rules T|plan M`, `hfs case kape CASE TARGET --modules A,B --evidence N --part N`; GUI File > KAPE targets and modules... (`kape_ui.rs`, job `Job::Kape`). Real test with the user's KAPE 1.3.0.2 (`E:\KAPE`, 313 targets, 390 modules): target Prefetch + module PECmd on the clean Windows install = 182 files, same count as the earlier PECmd validation. Not done: running per-user modules (`%user%`), `!SANS_Triage` end to end (large), VSS, GUI run not exercised by a click (only the window was screenshot-checked), no HFS-own triage-pack (use compound targets).

## Beta 3 built (2026-10-29)
`installer\Output\HFS-Setup-0.1.0-beta3.exe` (11.3 MB, SHA-256 5C3280F1E77CFD3BCB22AC70695495E595C2651F1D537BF0E3DA32C35B77F96A, unsigned). Silent install + `hfs --version` ("beta 3") + silent uninstall checked. Contains: B2 fixes, View menu, Zimmerman zip unpacking, Cases folder wizard, DOCX/PDF reports, KAPE. Awaiting the user's beta 3 feedback.

## Recent cases (2026-10-29, user request after beta 3)
File > Recent cases (latest first, 15 kept in `%APPDATA%\hfs\recent_cases.txt`; hover shows the full path; missing cases greyed with right-click "Remove from the list"; "Clear the list"). Any case opened or created is added. In source only (not in the beta 3 installer).

## VMDK "The system cannot find the file specified" (2026-10-29, beta 3 test)
Cause (most likely, user's file not seen yet): the descriptor names an extent file (`-flat.vmdk`, `-s001.vmdk`, snapshot parent) that is not beside it, and the bare OS error did not say which. Fix in source (`hfs-image/src/vmdk.rs` `find_extent`): looks for the named file as written, then by bare name (ESXi/Windows paths in the descriptor), then ignoring case; otherwise the error names the file and says to copy the whole disk set into one folder. Checked with a descriptor naming `/vmfs/volumes/ds1/Win10-flat.vmdk`: missing = clear message; `WIN10-FLAT.VMDK` beside it = opens. Not in the beta 3 installer. User will test another VMDK.

## B3-01 Remove an evidence item (user idea, 2026-10-29; not started)
User: removing evidence may cause problems; maybe flag the evidence or strike out everything that came from it. Recommendation: **soft removal, no deleting**. Schema step: `evidence.removed_at` + `removed_reason` (+ who). "Remove from case..." asks for a reason, writes an audit-log line, and the item (and its volumes) is greyed/struck through and left out of every view, search, timeline, artifacts, hash matching and new reports by default (a "Show removed evidence" switch brings it back; "Restore" undoes it). Bookmarks that point into it stay, drawn struck through, and reports list them under "From evidence removed from the case" so nothing silently disappears. Hard delete (purge the rows to shrink the case) only as a separate, confirmed action later, after the soft removal. Work: one filter on the evidence/volume lists that the rest of the GUI already goes through, plus the bookmark/report marking.

## B3-02 "Show in Timeline" from any list (user idea, 2026-10-29): done in source
Right-click > "Show in Timeline (1 hour either side)" in Artifacts and Events (uses the row's time; greyed when a row has none) and in the File System table (submenu: Modified, Created, Accessed, MFT changed). It switches the Timeline to that moment (an hour before to an hour after) with the right source switched on, via the existing `focus_time`. Not yet: Carved Files, Email, Keyword hits, Gallery.

## ext2/3/4 and Linux disks (user: Ubuntu VMDK gave "unknown file system", 2026-10-29): in progress
Done in source: `hfs-fs/src/ext4.rs` (read-only ext2/3/4: extents + block maps, htree/linear dirs, inline data, times incl. crtime, names of deleted files from directory slack when the inode is in the deleted state, free space from block bitmaps); `FsKind::Ext`; whole-disk ext; MBR **extended/logical partitions** (numbered from 4). Checked against 7-Zip on the 2 GB /boot ext4 of `E:\HalLinuxForensics\LinuxForensicsLabVM\LinuxForensics.vmdk`: 380 files identical SHA-256, sizes and inode numbers, times agree (7-Zip prints local time); also lists the 186 GB `LinuxForensics-images.vmdk` partition in 0.4 s. Deleted-name recovery has no real test yet (no ext image with deletions). **Not done: LVM** (Ubuntu server and Metasploitable3 keep the root file system in an LVM logical volume inside a 0x8E partition; CentOS lab VM too): plan = parse the PV label + VG metadata, expose linear logical volumes as extra volumes. Also not yet: GUI/ingest run on an ext volume, btrfs/xfs.

## B3-03 Scroll bar drawn over table text (user screenshot, Tool Results, 2026-10-29): fixed in source
egui's default floating scroll bars are drawn over the last visible row. `prefs::apply_look` now makes every scroll bar solid (its own strip). Also found: the saved Dark/Light choice could be overridden by the system theme (`set_visuals` only styles the current theme); it now uses `set_theme` so the choice always wins. Checked by screenshot on the Tool Results table.

## LVM (Metasploitable 3 Ubuntu 14.04, user's failing disk) done in source (2026-10-29)
`hfs-volume/src/lvm.rs` (PV label, metadata text parser, linear LVs; striped/thin/snapshot/other-PV volumes skipped with the reason), `hfs-image` `SegmentImage`, `Partition.segments`; logical volumes appear as volumes 100+ (`LVM volume (ubuntu-vg/root)`), `Evidence::volume_image` returns `Arc<dyn ImageSource>`. Real result: `ubuntu-vg/root` = ext4, 173,129 entries listed in 54 s; `etc/lsb-release` = Ubuntu 14.04.6 LTS. Content check against the packages' own md5sums lists was started. Carve offsets printed for an LVM volume are volume-relative only.

## Beta 4 built (2026-10-29)
`installer\Output\HFS-Setup-0.1.0-beta4.exe` (11.3 MB, SHA-256 91687422D9FCE7702B0DC2B766CCCE0A8DB6E1DE7C0FF984B32B66B93C543AE1, unsigned). New: ext2/3/4, extended partitions, LVM, VMDK extent messages, Show in Timeline, Recent cases, solid scroll bars, theme fix.
**Installer behaviour (user note: it let them install before the uninstaller ran):** Inno upgrades in place with the same AppId and never ran the old uninstaller. Now `PrepareToInstall` runs the earlier version's own uninstaller first (silent, waits until it is really gone; cases, hash sets, keyword lists and AppData settings are outside the program folder and untouched), then installs; `[InstallDelete]` clears `{app}\docs`. If the registry entry is missing it falls back to `{autopf}\HFS\unins000.exe`. Tested in a scratch folder: beta 3 -> beta 4 over it removed the old copy (new uninstall key/log created), a stale docs file went, a user file in the folder stayed. The missing-registry-entry fallback is untested.
**Side effect I caused (tell the user):** my earlier silent install/uninstall tests of beta 2/3 used the same AppId, so the user's "Apps & features" entry for their real install (`%LOCALAPPDATA%\Programs\HFS`, beta 2 files) was removed; the files are intact and beta 4 setup will find them via the fallback. Lesson: test installers in a VM or with a different AppId; in Git Bash use MSYS_NO_PATHCONV=1 for Inno switches (`/VERYSILENT` got turned into a path and the setup waited on a dialog).
**hfs cat** re-lists the whole volume for each call (55 s on the Ubuntu LVM volume): worth caching or resolving the path directly.

## Beta 5 to-do list (agreed 2026-10-29)
1. **Remove evidence from a case (B3-01):** soft removal, struck through, reason + audit log, Restore, bookmarks kept and struck through, reports list them separately; purge only later.
2. **`hfs cat` / `hfs ls` speed:** resolve a path without listing the whole volume (55 s per call on the Ubuntu LVM volume).
3. Test the installer's "missing registry entry" fallback (an earlier copy found through `{autopf}\HFS\unins000.exe`).
4. Verify ext4 file contents more widely (the Ubuntu md5 comparison was cancelled; only `bin/ls` and the 380-file /boot comparison are done); test deleted-name recovery on a real image with deletions.
5. "Show in Timeline" for Carved Files, Email, Keyword hits and Gallery.
6. Still open from before: Python in the installer (B1-34), right-click sensitivity (B2-04), Hex/Text selection highlight (B2-06, unverified), LUKS/btrfs/xfs, striped/thin LVM.
7. **Map pictures with GPS (user idea, 2026-10-29):** the metadata engine already reads EXIF GPS (Gallery has a GPS field). Add: right-click a picture (Gallery, File System, Metadata pane) > "Show on map" opening Google Maps in the browser (`https://www.google.com/maps?q=LAT,LON`); "Export GPS pictures to KML" for Google Earth (works offline, one placemark per picture with name, time, hash, and the thumbnail); a Gallery filter "has GPS"; optional report section listing GPS pictures. Examiner notes: opening an online map sends the coordinates to Google, so make it a deliberate click with a one-line notice (and log it in the audit log); KML needs no network.
8. **Word wrap in a table column (user idea, 2026-10-29):** start with the Bookmarks tab's Comment column (long comments are cut off). Options: a "Wrap" toggle on a column header menu (rows grow to fit, so the row height must be measured per row, not fixed 20 px as in `TableBuilder::body.rows`; use `body.heterogeneous_rows` with wrapped heights); expand the selected row only; or hover/detail pane (the comment text box under the table already shows the full comment). Do it in the shared `columns.rs` so every table (Artifacts detail, Events summary, Tool Results) can wrap a chosen column.

## Beta 5 feedback (user, 2026-11-01) - B5-01..07
- **B5-01 Index Search: Keyword column empty** for a single query (only saved-list runs filled it): fixed in source, the column now shows the query text.
- **B5-02 Index hits had no right-click menu:** fixed in source: "Go to containing file" (File System tab) and Bookmark / Bookmark and flag, which stores the hit's text (the snippet without highlight marks, plus offset when known) in folder "Index hits: <query>". Hits in unallocated space are not files, so the menu says they cannot be bookmarked here.
- **B5-03 MBOX:** the Email tab already reads .eml and mbox (schema v14; verified on the user's 118-message Takeout). Not done: the full-text index and Keyword Search do not split an mbox into messages, so a search hit lands on the whole mbox file; PST/OST, MSG table, EDB/Windows Mail still open. FUTURE: index per message (part = message subject/date), Email bookmarks/Timeline source.
- **B5-04 Remove evidence:** user confirmed reason is required, "Show evidence removed" box works (info + Restore button), removed evidence is gone from the File System. (Closes the "not clicked in a window" gap for these.)
- **B5-05 Carved Files kept showing removed evidence:** fixed in source (`data::carved` joins evidence and skips removed items). The tab now lists carved files of all evidence at once, with new **Evidence** and **Volume** columns, an **Evidence** drop-down (All evidence / one item), column funnels for filter in/out, and "Bookmark all N shown" (with flags) to act on a whole piece of evidence. Selection is still one row at a time; multi-select in Carved Files is not built.
- **B5-06 File signature analysis button (File System tab):** done in source. Runs the hash and signature scan of the current volume, then flags every MISMATCH file: **Mismatch RED** (a program, or one recognised kind of file under another kind's extension) or **Mismatch YELLOW** (everything else: unrecognised content under an extension that implies a type, or a known kind under an extension nobody claims). Two new flags with those colours; a flag the examiner set earlier is not overwritten; rerunning does not duplicate bookmarks; flagged files become bookmarks in "My Bookmarks"; audit line `flag-signature-mismatches`. The existing "Signature analysis" drop-down lists the files. Test: `mismatches_are_coloured_red_or_yellow_and_your_own_flags_survive`. Not checked in a running window. Open question for the user: is the RED/YELLOW split right?

## Beta 5 feedback, round 2 (user, 2026-11-01) - B5-07..09
- **B5-07 Console window opens with HFS:** fixed in source: `hfs-gui` is now a Windows-subsystem program (`#![cfg_attr(not(test), windows_subsystem = "windows")]`; checked in the exe header: subsystem 2). Command-line tools the GUI starts (Zimmerman tool runs and version check, KAPE, `cmd /C start` for opening files) get `hfs_case::no_window` (CREATE_NO_WINDOW) so they do not flash their own console. The `hfs` CLI is unchanged (it needs its console). Side effect: stdout from the GUI is gone (screenshot hooks write files, not stdout).
- **B5-08 GPS "Show on map" works but is "hinky":** unspecified; asked the user what felt wrong. Candidates: the browser start via `rundll32 url.dll,FileProtocolHandler`, the Google `?q=lat,lon` URL landing on a search page, status line wording, needing a click per picture.
- **B5-09 Automatic metadata when the Gallery opens:** done in source: first time the Gallery is shown in a session, if any ingested volume (of evidence still in the case) has no metadata run, a background Metadata job reads just those volumes (cancellable, note in the Gallery); "Update metadata" still redoes everything. Asked once per session so a stopped job does not loop.

## B2-04 right-click only works on the lower third of a row (user, 2026-11-01): fixed in source, unverified in a window
User finding: a row that is already selected (left-clicked) opens its menu anywhere; an unselected row only in the lower third. Cause (likely): egui labels are text-selectable by default, so a label in a table cell captures the right-click over its text; only the empty strip under the text reached the row's context menu. Fix: `prefs::apply_look` sets `interaction.selectable_labels = false` for every style; the panes that need copyable text already use `Label::selectable(true)` and keep it. Not reproduced here (no pointer simulation); needs the user's check in beta 6: right-click an unselected row near the middle of its text in File System, Gallery list, Bookmarks, Artifacts.

## B5-10 Adding a Linux VMDK failed: "UNIQUE constraint failed: files.volume_id, files.record" (user, 2026-11-01): fixed in source
Reported for `E:\Virtual Machines\Kali Linux March 2026\Kali Linux March 2026.vmdk` and again for an Ubuntu.vmdk. Cause: on ext2/3/4 `Entry.record` is the inode number, and hard links (several names, one inode; also deleted names whose inode is still in use) gave the same record twice, which the case table forbids (`UNIQUE (volume_id, record)`). The earlier Metasploitable/ext4 checks read single paths and never ingested a whole volume, so this was not seen. Fix (`hfs-fs/src/ext4.rs`, `Ext::entries`): live names keep the real inode; each further name of the same inode gets the inode in the low 32 bits and an alias counter above bit 32; `Ext::inode` masks it off so every name still reads the same data; a second live name for one *folder* inode (damage, not a link) is dropped. Result: Kali partition 0 (57 GB ext4) now ingests, 475,251 entries in 8 s, 13 hard-link names (e.g. `usr/bin/perl` / `perl5.40.1`). Not tested: the Ubuntu.vmdk itself (path not known; same ext4 code); the GUI reading an aliased name's bytes; Kali partitions 1 and 4 are "unknown" (partition 4 type 0x82 is Linux swap, 1 is 0x0F extended; no file system to read).

## B5-11 Remove "Test whole volume" (user, 2026-11-01): done in source
The button on the Encryption tab and the same entry in the evidence/volume menu are gone ("confusing and not needed"). The engine (`whole_volume`, `hfs case entropy` and the `entropy|ev|part|volume` test hook) is kept, so it can come back if wanted.

## B5-12 Re-order, hide and show columns (user, 2026-11-01): done in source
Every table (File System, Change Journal, Carved Files, Encryption, Artifacts, Events, Email, Timeline, Keyword hits, Index hits, Hash Sets, Bookmarks, SQL results, Tool Results) now goes through one shared layer (`columns.rs`: `ColumnView.order/hidden`, `Cells`, `header_cells`, `add_columns`). How to use: the **Columns** button above each table (shows "Columns *" when changed) opens a chooser with a tick per column and ^ / v to move it; right-click a column title for Move left / Move right / Hide this column and the same chooser. CSV export follows what is shown. Hiding a column drops its filter and sort; the last visible column cannot be hidden; the Mark column of File System stays first. Layouts are remembered **per table, per user, for every case** in `%APPDATA%\hfs\columns.txt` (SQL and Tool Results have changing columns, so theirs last only until the table is rebuilt). Tests: `columns_move_hide_and_come_back_only_when_a_frame_ends`, `a_layout_is_remembered_by_name_and_a_wrong_one_is_ignored`; screenshot-checked on File System (Size before Name, Created and Type hidden). Not done: drag-and-drop of headers, a per-case layout, remembering column widths. Also fixed on the way: the Carved Files table was created with 7 filter slots for its 10 columns (MD5, Entropy and Hash set filters did nothing).

## B5-13 Timeline right-click menu (user, 2026-11-01): done in source, not clicked in a window
The Timeline had no row menu. Now: **Go to file in File System** (file and change-journal rows; others are greyed with the reason), **Bookmark this row** (same as Ctrl+B; selects the row first when it is not selected), and **Open with** / **Send to** the Zimmerman programs and tools for the row's file (the selected file rows of that volume when the row is selected, else just that row; runs on a copy, audit-logged like the File System tab; makes the row's volume current first). The two sub-menus are now one shared piece (`toolmenu.rs`) used by File System and Timeline. Artifact and event rows have no file path, so they only get Bookmark.

## Beta 6 feedback (user) - B6-nn
- **B6-01 Defender flagged the installed `hfs.exe` (2026-11-02, DEFERRED by the user):** `Trojan:Win32/Bearfoos.A!ml` on `%LOCALAPPDATA%\Programs\HFS\is-U5F8U3OU3P.tmp` (Inno's temp name for `hfs.exe`) at 2:56:50 PM during the beta 6 install; the installed `hfs.exe` is now blocked from reading. `hfs-gui.exe` is intact (hash equals the build). Same ML family as the 2026-10-18 detection of the release `hfs.exe`; not related to the Python component. No Defender setting changed. Options given: Microsoft false-positive submission, exclusion, GUI only, code signing. Open question: does the GUI ever start `hfs.exe`? User said hold off for now.

## Beta 6 feedback, round 1 (user, 2026-11-02) - B6-02..07
- **B6-02 Right-click (B2-04): confirmed** "more responsive" in beta 6.
- **B6-03 Signature analysis: too many PE mismatches, noisy (otherwise OK):** fixed in source, needs the signature scan re-run on a volume to apply. Causes found on the demo case (3,668 MISMATCH rows, 945 of them content = PE): Windows servicing copies named `x.dll_9c499789` / `x.mui_0da4e682` (extension + `_` + 8 hex digits; now compared as `dll` / `mui`, `hfs-analyze/src/lib.rs::check_extension`), PE files with extensions the table lacked (`vdm`, `msstyles`, `com` added), and `.mof` wrongly listed as a PE extension (it is text; 875 Text-vs-PE mismatches). Simulated on the stored rows: PE mismatches 945 -> 19 (left: `.iec .odf .fil .lex .ds .bin .lkg .tmp .pri`), 875 `.mof` rows gone. A PE under another kind's extension (`.jpg`) is still RED, also with a hash tail. Test: `windows_servicing_names_and_more_program_extensions_are_not_mismatches`. Other noise seen but NOT changed: `.etl`/`.tmp` files starting 00 00 01 00 detected as "Windows icon" (46+31 rows; the icon header check is only 4 bytes), `.gz` and `.dll` high-entropy "unrecognised" files in the laptop image (blanked/overwritten data, YELLOW).
- **B6-04 File System: could only Flag, not Bookmark, from the right-click menu:** fixed in source: "Bookmark file(s)" and "Remove bookmark of file(s)" (acts on all ticked rows, greyed when not applicable) above Flag, folder "My Bookmarks". The Mark column tick still works. Send to PECmd with a .pf file confirmed working by the user; Open with menu present.
- **B6-05 Columns work; user wants to drag a column header to move it:** done in source (`columns.rs`): drag a title onto another column; a blue bar shows where it lands; click still sorts; every table with the shared layer. Test: `dragging_a_header_onto_another_column_puts_it_there`. Not checked in a running window (no pointer simulation here).
- **B6-07 Hex pane sweep highlight and bookmarking a hex selection: confirmed working** (closes B2-06).
- Checked OK by the user in beta 6: Python component (1), items 2, 3 (apart from PE noise), 4, 5, 7.

## Triage (user request 2026-10-31, started 2026-11-02 before beta 7)
Step 1 of `09-triage.md` is built: Process > Triage (one click) and `hfs case triage`; see the "Step 1 done" section there for what it writes, the findings rules and what is still "not yet". Needs the user's check in a running window (menu click, Tool Results view, whether the findings feel useful or noisy on their own cases).
