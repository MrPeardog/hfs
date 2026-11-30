HFS - Hurst Forensic Suite   BETA 35 (version 0.1.0)
=====================================================
(** PLEASE VALIDATE EVERYTHING **)
Thank you for testing. This is a working beta, not a finished product. It is a
clean-room forensic tool in the style of the commercial forensic suites; it is
meant to be used on COPIES of evidence images, in a test lab, while we collect
usability suggestions.

IMPORTANT
- Use it on forensic image copies and test cases. Do not rely on it for a
  live matter yet.
- HFS only READS evidence images. Everything it makes (case file, thumbnails,
  tool output) is written next to the case file or under %APPDATA%\hfs.
- The programs are not code-signed. Windows SmartScreen may say "unknown
  publisher" (More info > Run anyway), and an antivirus may flag a new
  unsigned Rust program as suspicious (a false positive was seen once on a
  carving test). Nothing is changed on your system by HFS; you decide on any
  exclusion.

WHAT IS IN THE BOX
- HFS (hfs-gui.exe): the main program. Start menu > HFS.
- hfs.exe: the same engine on the command line (type  hfs --version  or just  hfs
  for the list of commands). The installer can add it to your PATH.
- docs\: design notes, progress log (03-progress.md lists what each feature
  was checked against), roadmap and GUI plan.

QUICK START
1. File > New case..., give it a name and your name as examiner.
2. Evidence > Add image... : E01 / Ex01, raw/dd (also split .001), VHD, VHDX, VMDK.
   Each partition is listed; click "browse" (or Reload) to load its file listing.
3. Tabs, left to right:
   File System   browse, sort and filter every column, hex/text/picture/metadata
                 panes, right-click a file: Send to / Open with (see below).
   Change Journal, Timeline (all file times, artifacts, events and the journal
                 in one graph; bookmark rows).
   Carved Files  carve deleted data; you choose the file types, and you can teach
                 it your own signatures from sample files.
   Gallery, Encryption (entropy test), Artifacts (registry, ShimCache,
   ShellBags, MRUs, Jump Lists, shortcuts, Recycle Bin, Thumbnail cache,
   Windows Timeline), Events (Windows event logs with presets), Email (.eml and
   mbox files, including deleted ones), Tool Results, Keyword Search, Index
   Search, Hash Sets, Bookmarks, SQL (query the case database directly).
4. Process menu: hash/scan, carve, read artifacts/events, keyword search, index.
5. Bookmarks tab: make a Quick Report (HTML + CSV).
6. Every action is written to a hash-chained audit log (hfs case log --verify).

ERIC ZIMMERMAN'S TOOLS (optional)
HFS does not include or download them. Get them with Eric Zimmerman's own
PowerShell script, Get-ZimmermanTools.ps1 (from his GitHub page): run it
yourself, with -Dest pointing at one folder (e.g. C:\Tools\Zimmerman). That
gives every tool in the same, current form. Then in HFS use File > Zimmerman
tools... > Choose... and pick that folder. HFS unpacks the zip files itself
(into its own folder in AppData; your folder is not changed) and shows which
tools are ready. The tools need the .NET runtime.
 - Send to: runs PECmd, MFTECmd, JLECmd, LECmd, RBCmd, EvtxECmd, AmcacheParser,
   AppCompatCacheParser, SBECmd, RECmd on a COPY of what you selected; results
   appear in the Tool Results tab.
 - Open with: opens a copy in Registry Explorer, JumpList
   Explorer, MFT Explorer or ShellBags Explorer.

WHAT IS NEW IN BETA 35 (since beta 34)
- Zone.Identifier ("Mark of the Web"): a new Zone.Identifier column in the file list shows the security zone and where a
  file was downloaded from (the page and the file's address, when the browser recorded them). The Details pane has the
  same line. Read in the background when a case is opened and after an image is added or reloaded; the column can be
  sorted and filtered like the others.
- Recycle Bin items now appear in the folder they were deleted from, under the name they had, tagged [Recycle Bin] in
  orange (for example a downloaded zip that was later deleted). The original path comes from the paired $I file; Details
  shows where it was deleted from and when. Inside $Recycle.Bin the raw $R names are still shown.
- The window title shows the current beta number.

WHAT WAS NEW IN BETA 34 (since beta 33)
- Evidence tab: fixed beta 33, where a tall divider pushed the disk layout and "Find shadow copies" off the bottom
  of the screen. The whole-disk layout (partitions with their types plus Unallocated lines) is visible again, and
  the "Image details" panel sits to the right of the image information.

WHAT WAS NEW IN BETA 33 (since beta 32)
- Evidence tab: the image's partitions are now shown as a whole-disk layout in sector order, like other forensic
  tools: every partition with its type (Basic data, EFI system, Microsoft reserved, Windows recovery, Linux...),
  first and last sector and size, plus an "Unallocated" line for each stretch of the disk no partition covers
  (before the first partition, between partitions, and the end of the disk). Logical partitions in an extended
  partition are indented under it. Unallocated lines are display-only for now.

WHAT WAS NEW IN BETA 32 (since beta 31)
- Files > File System: new "File Types" button (next to Filter) and "File Types" tab in the side pane. It counts
  files by extension (for example .jpg 100, .mpg 11) or by detected signature (what the file's first bytes say;
  needs Process > Scan). Each row shows count and size; click one to list those files. It follows the selected
  folder / whole volume and "show deleted".
- Evidence tab: new "Image details" panel to the right of the image size and hashes. It shows everything stored in
  the E01: case, evidence number, examiner, description, notes, acquisition software and OS, acquisition and system
  dates, media type, sector count, compression, GUID, stored MD5/SHA1, acquisition read errors, source-device block,
  segment files. For images already in a case, press "Re-read from image" to fill it in.

WHAT WAS NEW IN BETA 31 (since beta 30)
- Colours (dark theme): windows and panels are navy blue, the menu bar, tab bar and ribbon are forest green.
- Tool Results > "Add to Timeline...": times with no zone now start as the evidence item's time zone instead of
  UTC (shown as a +hh:mm offset you can still change). Daylight saving is pinned to the CSV's first time.
- Case Notes: a pasted picture (or a save) now shows in the Audit log straight away instead of only after the
  case is refreshed.

WHAT WAS NEW IN BETA 30 (since beta 29)
- Results > Tool Results: right-click a row and every cell that is a time (Prefetch LastRun, PreviousRun0...)
  gets "Show ... in Timeline (1 hour either side)". It opens the Timeline on that moment, keeping the
  sources you have chosen, so you can see what else happened around it. Times in HFS's own sheets are read
  in the evidence item's time zone; a time with no zone from another tool is read as UTC.
- Case Notes: paste a screenshot from the clipboard (Ctrl+V, or the "Paste picture" button). The picture is
  saved as a PNG in a folder next to the case (<case>.notes-images), hashed (SHA-256) and logged, and a line
  naming it goes into the notes at the cursor. Thumbnails show under the text. Copy that folder with the case.

WHAT WAS NEW IN BETA 29 (since beta 28)
- Gallery: the "Carved pictures" tick box is now a button, "Add carved pictures (N)", showing how many
  carved pictures the case has (greyed out with a hint when there are none: run Process > Carve first).
  Click it to add them to the Gallery, click again ("... - remove") to take them out.
- Gallery: carved pictures are easy to tell apart: a purple frame, a CARVED badge on the thumbnail,
  purple name text, and a note in the preview panel saying it was recovered from the raw data of the
  volume (no name, folder or dates).

WHAT WAS NEW IN BETA 28 (since beta 27)
- File System: long lists are now in pages of 20,000 rows. When a list has more (include subfolders,
  search, filters, user files, signature lists), the heading shows "rows 1-20,000 of 143,512" and
  page buttons (first, previous, "page 1 of 8", next, last). Nothing is cut off any more.
- File System: new "Export list..." button on the heading line. It saves EVERY row of the list
  (all pages, not just the 20,000 shown) to a CSV file, in the background, with progress shown.
  Times are in UTC; column filters on the screen are not applied.

WHAT WAS NEW IN BETA 27 (since beta 26)
- File System: new "files only" checkbox (beside "include subfolders", on by default). With
  subfolders included, only files are listed, not the folder entries. Untick it to see the
  folders too.

WHAT WAS NEW IN BETA 26 (since beta 25)
- File System: "all volumes", "include subfolders" and "show deleted" moved to the heading line
  under the toolbar, so "show deleted" is no longer cut off in a narrow window. The toolbar now
  wraps onto a second line when the window is too narrow for all its buttons.

WHAT WAS NEW IN BETA 25 (since beta 24)
- Filters (Filter menu and the side pane Filter tab) now look only in the selected folder and its
  subfolders, and the counts follow the folder you click. Tick "whole volume" to filter the whole
  volume as before. At [root], or with "all volumes", they cover everything.
- The list heading names the folder, for example "Filter: Pictures in /Users/Bob".

WHAT WAS NEW IN BETA 24 (since beta 23)
- File System: new "include subfolders" checkbox above the file list. With it on, the selected
  folder lists every file below it, all levels deep, with the Path column (up to 20,000 rows).
- File System: the viewer's tab row has Maximize (viewer and side pane fill the whole tab; click
  Restore to go back) and Separate (viewer and side pane move into their own window, which can be
  dragged to another screen; Bring back or closing that window returns them).
- Filter menu and side pane Filter tab: built-in filters with file counts.
- The title bar now shows the right beta number (it said beta 16 in betas 17-23).

WHAT WAS NEW IN BETA 23 (since beta 22)
- "What is ...?" now covers every artifact category HFS writes (registry, web, files, events,
  email, keyword hits, carved files), every Eric Zimmerman tool it runs, and every sheet the
  triage run writes (logons, failed logons, account changes, Remote Desktop, services,
  PowerShell, process creation, logs cleared, Defender, USB, USN bursts, timestamp candidates,
  programs in user-writable places, findings and more). About 60 definitions in all.

WHAT WAS NEW IN BETA 22 (since beta 21)
- "What is ...?" now also appears when you right-click a row in a Tool Results table that has a
  category cell (for example ShimCache in 25-artifacts-shimcache.csv), and on the artifact
  checkboxes in the Timeline filter.

WHAT WAS NEW IN BETA 21 (since beta 20)
- Tool Results: right-click a row > "Show file in evidence: <path>" opens that file in the File
  System tab. Every cell that names a file gets an entry. Works on any tool CSV. The detail
  pane at the bottom has the same action. If the exact path is not found, HFS looks for a file
  of the same name and says how many there were.
- Tool Results: a star column (first column) marks rows you have bookmarked.
- "What is ...?" on right-click (Artifacts category list, artifact rows, Tool Results runs and
  rows): a plain-language definition of ShimCache, Amcache, BAM, UserAssist, Prefetch,
  Shellbags, Jump Lists, LNK, MRU, USB, Recycle Bin, web categories, $MFT, USN and more:
  what it is, where it comes from, what it is good for, what to keep in mind. The text was
  written from general forensic knowledge: please tell us what is wrong or missing.
- The "Web history" ribbon icon now opens Analysis > Internet History (all browsers' visits,
  downloads and searches together). It reads the browsers first only if nothing was read yet.

WHAT WAS NEW IN BETA 20 (since beta 19)
- Files tab: the viewer panel at the bottom could squeeze the file list down to nothing on a
  short window, so a folder showed "6 of 6 visible" but no rows. The viewer now always
  leaves room for the list. (The Ribbon button hides the ribbon to give the list more room.)

WHAT WAS NEW IN BETA 19 (since beta 18)
- Fixed a crash in the Files tab when a document was selected (the new footer under the file
  list and the Bookmark pane could use a row number left over from the previous list).

WHAT WAS NEW IN BETA 18 (since beta 17)
- RIBBON: under the tabs, one row of large icon + label buttons in labelled groups
  for the tab you are on (Files: Volume, Protect, Export and carve; Analysis:
  Triage, Protect; and so on). Every button does what the menu item of the same
  name does; the menus stay. A button that cannot be used now (no case, no volume,
  a job running) is greyed out. The "Ribbon" button at the right of the tab row
  hides or shows it, and HFS remembers your choice. The icons are drawn by HFS itself.
- FILE LIST FOOTER: counts of rows shown, highlighted and checked, with their sizes.
- FILTER ROW: a "Filter row" switch on the table header puts a filter box under
  every column title. Ranges such as 100..500 work in number columns.
- Not yet clicked through by hand: the ribbon buttons and the footer were checked
  by tests and screenshots only. Tell us what misbehaves.

WHAT WAS NEW IN BETA 17 (since beta 16)
- TRIAGE WIZARD (Process > Windows triage > Triage Wizard...): say what kind of
  case it is (software piracy, email harassment, ... from a fixed list; more than
  one is allowed). HFS also SUGGESTS a type from what it sees, with its reasons;
  you decide. The type re-ranks the findings and adds indicators typical of it,
  marked Targeted. It never hides a finding: 01-findings-general-order.csv has the
  same rows in the plain order, and the audit log records the type used. The
  indicator lists are first drafts; please tell us what is missing or too noisy.
  Command line: hfs case type CASE show|list|set|suggest, hfs case triage ... --case-type.
- FINDINGS VIEW: the findings sheet (Results > Tool Results, opened after a
  triage) now has severity colours, High / Medium / Info boxes with counts, an Area
  list, a words box and "Targeted only". These only filter the view.
- GO TO EVIDENCE: select a finding and press Go to evidence (or double-click it).
  It opens the event, artifact row or file the finding is about, selected and
  scrolled into view. Findings that sum up many rows open the nearest list.
  01-findings.csv has four new trailing columns (Target kind, Target id, Volume,
  Target path); older readers ignore them.
- FILE SYSTEM TAB LAYOUT: a side pane at the lower right with Details (path,
  size, times in the evidence zone and UTC, hashes, signature, antivirus,
  bookmarked), Bookmark (folder, comment, bookmark or remove for the selected
  items) and a Filter placeholder. "Side pane" shows or hides it. "Lock" freezes
  the viewer on one file while you click through the list. Viewer tabs that need
  file contents are greyed out for folders. Panel sizes and the side pane's state
  are remembered between runs (%APPDATA%\hfs\layout.txt).
- Native PDF / RTF export and right-click Export (built after beta 15): please
  look at the output and tell us what is wrong.
- Not yet clicked through by hand: the new buttons were checked by tests and
  screenshots only. Tell us what misbehaves.

WHAT WAS NEW IN BETA 10
- PDF reports: fixed "Edge was unable to generate a PDF" when the report's path
  contained a # or % (for example a case called "Case #12") or other special
  characters. If the PDF still cannot be made, the message now includes the
  browser's own reason.
- PDF-only reports: when you ask for a PDF without the HTML, the temporary page
  used for printing is now kept in a TMP folder beside the case file, and is
  deleted afterwards (the TMP folder is removed too if it is empty).

WHAT WAS NEW IN BETA 9
- NTFS $LogFile (Artifacts, category "NTFS log"): reads the file system's own
  transaction log: files created and freed, names added and removed, journal
  records that may no longer be in the change journal, alternate streams and
  encryption. Checked against the case journal and file listing on two images.
  Times between journal records are approximate and marked so. Triage reports
  it under "File system metadata".
- $SI / $FN timestamp check (possible time stomping) in Triage, with the
  weaker cases kept out of the findings.
- Cloud storage: OneDrive, Dropbox and Google Drive accounts, sync folders and
  log dates (registry and files). The OneDrive reader is checked on real data;
  the Dropbox and Google readers are NOT tested on real data.
- Local accounts: SAM password policy and account flags in Triage.
- Internet history by user and browser (one CSV each) in Triage.
- Firefox: bookmarks (with folder), search-bar and form history, cookies (site,
  name and times only, never the values) and saved-login records (site and
  times; user names and passwords are not read). Checked against sqlite3 on a
  real profile; Firefox downloads and saved logins are tested only on made-up
  data so far. Open-tabs (sessionstore) is not read yet.
- Command line: hfs logfile FILE reads a $LogFile on its own.

WHAT WAS NEW IN BETA 8
- ANTIVIRUS (ClamAV): the setup has an optional component "Antivirus (ClamAV)"
  (ticked in the Full installation, about 25 MB). It puts the ClamAV 1.5.4
  engine in <install folder>\av. It is free software under the GPL and HFS runs
  it as a separate program. Virus definitions are NOT included: after
  installing, open a case and choose File > Update antivirus definitions (or
  run "hfs av update"); the first download is about 200 MB and needs internet.
  Then pick a volume and choose Process > Antivirus scan (ClamAV). Infected files show in
  red with [MALWARE]; files are streamed to the engine and never written to
  disk. Exporting flagged files shows a warning (export anyway / leave out).
  A clean result is NOT proof that a file is safe. Triage lists each hit.
- TABS TIDIED: the 16 tabs are now 6 major tabs (Evidence, Files, Analysis,
  Search, Results, Advanced) with a second row of sub-tabs; each remembers the
  sub-tab you used last. The Process menu is grouped into submenus (Scan the
  volume, Windows triage, Antivirus, Export and carving).
- Quick Report: tick the bookmarks to include. Email: Bookmark this email.
  Gallery: volume-coloured borders. Signature scan no longer bookmarks every
  mismatch. Fewer false signature mismatches (WinSxS, .rsrc, .mof, ...).

WHAT WAS NEW IN BETA 7
- TRIAGE (Process > Triage (one click), or "Triage, reading artifacts and events
  again"): pick a Windows volume and HFS reads its registry artifacts and event
  logs, then writes a set of CSV files to the Tool Results tab and opens the
  FINDINGS sheet: rule-based pointers on what to look at first (failed-logon
  bursts, new accounts and admin-group changes, risky PowerShell, new services
  and tasks, cleared logs, Defender detections, mass deletions in the change
  journal, programs run from AppData/Temp, browser-flagged downloads). They are
  pointers, not conclusions; each says where it came from. The summary sheet
  lists every step and which ones are not built yet. The first run takes about
  20 seconds, later runs about 5. Also: hfs case triage CASE --evidence N --part N.
- NEW READERS (written in Rust, inside the Artifacts tab and the timeline):
  Prefetch (one row per recorded run), scheduled tasks (author, triggers, command,
  account), Amcache (compile time, drivers, "file still on this volume?"), and
  web browser history, downloads and search terms for Chrome, Edge and Firefox.
  Tell me if any of the numbers disagree with PECmd / AmcacheParser / your other tools.
  The Windows 7/8 Amcache layout is written but not yet tested on a real image.
- File signature analysis: far fewer false RED mismatches on Windows programs
  (servicing copies such as name.dll_1a2b3c4d, .mof files, .vdm/.msstyles/.com).
  Run the signature scan again on an existing case to apply this.
- File System tab: right-click now has Bookmark file(s) and Remove bookmark.
- Columns: drag a column title to move it (a blue bar shows where it will land).

Not in this beta yet: RegRipper hand-off; triage steps for $SI/$FN times,
$LogFile, cloud-sync data, the SAM password policy, browser cookies/logins.

WHAT WAS NEW IN BETA 6
- PYTHON SCRIPTING IS IN THE INSTALLER: the setup has an optional component
  "Scripting (Python)" (ticked in the Full installation, about 28 MB). It puts
  the official Python 3.14 runtime and the hfs package in <install folder>\python,
  so Scripts > Run works without installing Python yourself. HFS uses this copy
  first (after a python.exe you chose yourself, or HFS_PYTHON). The Scripts
  window shows "Python: ... (from installed with HFS)". Choose "Program only"
  to leave it out. Your own scripts live in %APPDATA%\hfs\scripts.
- Adding a Linux VMDK with hard links (Kali, Ubuntu) no longer fails with
  "UNIQUE constraint failed"; each extra name of a hard-linked file is listed.
- Index Search: Keyword column filled; right-click hits: Go to containing file,
  Bookmark / Bookmark and flag.
- Carved Files: all evidence at once, Evidence and Volume columns, Evidence
  drop-down, "Bookmark all N shown"; removed evidence no longer shows.
- File System tab: "File signature analysis" button flags mismatches RED (a
  program, or one kind of file under another kind's extension) or YELLOW (other
  mismatches). Tell me if the RED/YELLOW split is right.
- No console window opens with HFS or with the tools it starts.
- GPS: right-click a picture > Show on map / export KML.
- Gallery runs the metadata scan itself the first time it is opened.
- Every table: Columns button (and right-click a column title) to move, hide
  and show columns; the layout is remembered.
- Timeline: right-click a row for Go to file, Bookmark, Open with / Send to.
- Right-click on an unselected row should now work anywhere on the row (please
  check File System, Gallery list, Bookmarks and Artifacts).
- The "Test whole volume" button on the Encryption tab was removed.

WHAT IS NEW IN BETA 15
- Thumbnails tab (bottom pane, beside Native). Select thumbcache_*.db,
  iconcache_*.db or Thumbs.db in Files and the pictures inside it show as a
  grid with identifier or original name, size and hash. Click a picture for
  details, "Bookmark this picture" to bookmark it (folder "Thumbnails"), and
  "Export all pictures..." to write them to a folder with a manifest.
  A Thumbs.db picture that the Catalog no longer lists is shown and marked.
  To test: open a user's AppData\Local\Microsoft\Windows\Explorer folder
  and try thumbcache_256.db; find a Thumbs.db in an old or network folder.
- Hex pane: Bookmark now records the ASCII text of the selected bytes (and the
  UTF-16 text when they look like it) with the offset and hex, so the Bookmarks
  tab and reports show readable text.
- Artifacts tab: horizontal scroll bar so every column can be reached; the
  scroll bars stay visible.

WHAT IS NEW IN BETA 14 (case notes, yellow Timeline row)
- Top toolbar > "Case Notes": a small always-on-top notes window. Notes are
  saved automatically (and when it closes) to <case>.notes.txt next to the
  case file. Every version is hashed (SHA-256) and recorded in the case; on
  open and close the file is checked against the hash of record and the
  result is shown and written to the audit log. Case files upgrade to
  schema 19 on first open (older HFS versions cannot open them afterwards).
- Quick Report: tick "Case notes" to add the notes, their hash of record and
  whether the file still matches (command line: --case-notes).
- Timeline: opening it from a file or a bookmark keeps that row in yellow
  ("Clear highlight" removes it).
- Please try: type notes, close and reopen the window, edit the .txt in
  Notepad and reopen (it should warn of a hash mismatch), then make a report.

WHAT IS NEW IN BETA 13 (see documents as they look)
- New "Native" tab in the bottom pane of the Files tab, beside Hex and Text:
  Word (.docx), Excel (.xlsx), RTF and PDF files are drawn with their
  formatting (bold, colours, lists, tables, sheet grids), not as control codes.
  Older .doc/.xls/.ppt show their text. Tracked changes, hidden text, hidden
  sheets, comments, headers and footers, and document properties are shown;
  macros, embedded objects and external links are reported, never run.
  PDFs show text only (no page layout or pictures).
- Files tab > "User files" button (and "Types" menu): lists only files people
  usually make or save (pictures, video, audio, documents, email; archives
  optional) with the full path, leaving out Windows, Program Files,
  ProgramData and AppData. Preview, bookmark and Show in Timeline from there.
- Bookmarks tab: the Item column now wraps and shows the bookmarked text or
  details under the name.
- Please try: the Native tab on real DOCX/XLSX/RTF/PDF files (tell me what
  looks wrong), and User files on a real image.

WHAT IS NEW IN BETA 12 (the Timeline, finished)
- Drag across the graph to choose a range; handles on its edges resize it. Hold
  Shift (or use the right or middle button) and drag to move the view.
- More things on the Timeline: web activity, email (at each message's date),
  keyword hits (off by default), carved files (off by default: they have no time
  of their own, so they sit at the moment they were carved) and tool CSVs.
  Tick them under "Build the timeline from...".
- Tool Results tab > open a CSV > "Add to Timeline...": pick the time column and
  how zone-less times are read, and the rows plot on the same graph as the rest.
- "Saved filters, relative time, grouping and export" (a section under the
  controls): save the current filter by name; show the last N days/hours/...
  before the newest event (or the selected row); group the list by category,
  source, day, hour, folder or same item; export only the bookmarked rows to CSV.
- The Timeline reads its data in the background, so big cases no longer freeze
  the window ("Reading the timeline..." shows while it works).
- Command line: hfs case <case> timeline export|imports|delete-import|filters.
- Please try: the drag-select and handles by mouse, grouping on a big case,
  and importing a CSV from one of the tools (tell me which column it guessed).

WHAT WAS NEW IN BETA 2 (from your beta 1 notes)
- Filters: * and ? wildcards in every column filter and the file-name search
  (a|b for alternatives); a Quick filter menu (pictures, documents, archives...);
  right-click a cell > Filter by this row (keep only / hide this value).
- Signature analysis menu in the File System tab (mismatches, no extension...).
- New case: remembers examiner names. The Evidence tab says the case saves
  itself and when it last changed.
- Mark column in the File System table: tick to bookmark.
- FLAGS: Follow up, Interesting, Relevant, Exculpatory, Not relevant, Do not
  review, each with a colour. Pick a flag next to "Bookmark selected" (Timeline,
  Artifacts, Events), right-click > Flag in the File System table, Set flag in
  the Bookmarks tab (Flag column).
- Bookmark from more places: Carved Files, Gallery (right-click; space bar flags
  the picture and moves to the next - choose the flag next to "Space bar:"),
  Encryption (also "Flag possible encryption"), Tool Results rows, Keyword Search
  hits with their context ("Record all searches" keeps every search in the
  bookmarks), selected text in the Text pane, picture/file Metadata.
- Quick Report shows flags in colour, and the selected text / metadata / keyword
  context; the CSV has Flag, Part and Excerpt columns.
- Command line: hfs case bookmark CASE flag NAME|none ID...
Note: cases made with beta 1 are upgraded automatically when opened (keep a
copy of important cases first).

WHAT IS NEW IN BETA 4
- LINUX DISKS: ext2, ext3 and ext4 file systems are read (Ubuntu, CentOS,
  Debian...), including names of deleted files where the directory still holds
  them. Extended/logical MBR partitions are found, and LVM: each logical volume
  of an LVM disk (for example Ubuntu's ubuntu-vg/root) is listed as its own
  volume, numbered from 100. Striped, snapshot and thin LVM volumes are skipped.
  Not yet: btrfs, xfs, encrypted (LUKS) volumes.
- VMDK: when a disk's extent file (-flat, -s001... or a snapshot parent) is
  missing, the message names the file; extents named with another path or
  letter case are found beside the descriptor.
- Show in Timeline: right-click an artifact, event or file > "Show in Timeline
  (1 hour either side)".
- File > Recent cases.
- Scroll bars no longer draw over the last row of a table.
- The Dark/Light choice is no longer overridden by the Windows theme.
- The installer now removes an earlier HFS version first (your cases, hash
  sets and settings are not touched), then installs.

WHAT WAS NEW IN BETA 3 (from your beta 2 notes)
- Carved Files: a Mark column shows what is bookmarked / flagged.
- Gallery: arrow keys step through the pictures (Shift extends the selection);
  the selection stays after the space bar flags a picture.
- Artifacts and Events: right-click > Bookmark / Bookmark and flag.
- View menu: Dark or Light colours and five text sizes (kept between runs).
- Hex and Text panes: stronger selection colour (tell me if sweeping text still
  shows no highlight).
- Zimmerman tools: File > Zimmerman tools... shows which tools are ready. HFS
  unpacks the .zip files in your tools folder itself (into its own AppData
  folder; your folder is not changed) so a folder of zips works. Get them with
  Eric Zimmerman's Get-ZimmermanTools.ps1 (see above).
- New case wizard: a Cases folder (asked once), case number, name, examiner and
  an optional image. Each case gets its own folder with the case file, index,
  thumbnails and tool results together. File > Open case starts in that folder.
- Reports: Quick Report writes HTML, Word (.docx) and/or PDF (the PDF is printed
  by Edge or Chrome, which must be installed). "Report name and location...".
- KAPE: File > KAPE targets and modules... Point it at your KAPE folder, pick a
  target (what to collect from the volume you are looking at) and optionally
  modules (what to run on it). HFS reads KAPE's own target/module files and does
  the work itself on a copy of the evidence, so kape.exe and administrator
  rights are not needed. Results go to the Tool Results tab. Modules that need
  the live system or per-user variables are skipped with the reason shown.
  Command line: hfs kape ... and hfs case kape CASE TARGET --modules A,B
Not in this beta yet: RegRipper hand-off.

KNOWN LIMITATIONS (beta 4)
- Not yet: PST/OST and Outlook .msg mail, Windows Mail database (ESE), cloud
  and chat apps. Phones, Android, and all Apple formats are out of scope for now.
- Email: HTML is shown as text only (never rendered, by design).
- Time zones: set per evidence item (Evidence tab). FAT times have no zone.
- Large cases are slow on slow disks; keep the case file on a fast disk.
- The Python component is a plain runtime without pip; extra packages for
  your scripts need your own Python (choose it in the Scripts window).

HOW TO GIVE FEEDBACK  (this is the point of the beta)
Please note, as you go:
 - the task you were trying to do and what you expected to happen,
 - anything that took too many clicks, was hard to find, or was confusing,
 - wrong or surprising results (note the evidence, tab, and what you saw),
 - features you reached for and did not find,
 - the exact text of any error message (the status bar at the bottom of the
   window shows the last one).
A short list per session is perfect. Screenshots help (Windows+Shift+S).

WHERE THINGS ARE
 Case file          wherever you save it (.hfscase) + <case>.hfsindex,
                    <case>.hfsthumbs, <case>.hfsout\ (tool runs) beside it
 Your settings      %APPDATA%\hfs   (keyword lists, hash sets, signatures,
                    Zimmerman tools folder)
 Uninstall          Windows Settings > Apps > HFS. Uninstalling leaves your
                    cases and %APPDATA%\hfs untouched.
