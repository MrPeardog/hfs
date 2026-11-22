# 06 - GUI plan: Timeline (done) and the dashboard main screen (planned)

Origin: two reference screenshots the owner supplied from a commercial tool's public tutorial video (2026-10-24): the case dashboard
and the Timeline with its calendar. They are used for **behaviour and layout ideas only**; names, wording, icons and colours are our
own. Functions come from the vendor's public documentation (Timeline: one chronological list of artifact and file-system
timestamps, a time graph with zoom/pan/paging and a bucket size from years to minutes, click a bar to jump, a calendar to choose a
range, categories, a details pane, CSV export).

## 1. Timeline v2 (done, `hfs-gui/src/timeline_ui.rs`, `tl_data.rs`, `calendar.rs`)
What it does, and what the reference suggested that was kept or changed:

| Reference idea | In HFS |
|---|---|
| One list of all timestamps | File times (created, modified, accessed, MFT changed), change-journal records, **every timed Artifacts row** (registry, ShimCache, ShellBags, MRUs, Jump Lists, shortcuts, Recycle Bin, USB, network, accounts) and **event-log events**; an item with several times appears once per time |
| 14 fixed categories | 9 of our own: File system, Program execution, File/folder opening, Deleted file, Device, Network, Account, System, Event log. Artifact categories map to them in one SQL `CASE` (`tl_data.rs`) |
| Time graph, bucket years..minutes, zoom, pan, page, hover, click | Same controls: stacked bars by category (height is a square root, so a day of 100,000 file times does not hide the rest), wheel zoom around the pointer, drag to pan, page buttons, slider, `-`/`+` for the bucket (automatic until chosen), hover tooltip with the counts per category, click a bar to start the list there, double-click to see everything. Weeks start on Monday |
| Calendar to choose a range | `calendar.rs`: two month grids (start and end), typed dates (`Jan 1, 2002` or `2002-01-01`), range highlighted, Cancel / OKAY / View all dates. Day arithmetic checked against facts visible in the reference (January 2002 starts on a Tuesday, December 2028 on a Friday) |
| Category column in colour, details pane | Colour chips, legend chips that also filter, right-hand pane with `ARTIFACT / FILE / CHANGE JOURNAL / EVENT INFORMATION` and `EVIDENCE INFORMATION` (evidence, partition, source) |
| Export CSV | The shared table export (the listed rows) |

**Choosing what the timeline is built from** ("Build the timeline from..." section, collapsed by default; `Filter` in `tl_data.rs`):
each of the four file times (Created, Modified, Accessed, MFT changed), the change journal, **each artifact category separately**
(with its row count) and event logs can be switched on or off, with presets (Created + modified = default, All four file times,
File system only, User activity = artifacts + events, Everything). Every choice adds one row per timestamp, and the Source
column names the time type, so a file with three times appears three times. Accessed and MFT-changed are off by default (there
are very many; Windows may not update access times). The counts are per volume when a volume is chosen. The graph, the list and
the status line all follow the choices; the summary line under the section says what is in. Category chips (the legend) still
hide whole categories on top of this. Category names are bound as SQL parameters (tested with an injection string).

**Bookmarking from the timeline** (the owner called it essential; case schema v12, `hfs-case/src/timemarks.rs`):
- *Select*: click a row, Ctrl+click to add or remove, Shift+click for a range in the order shown (like the file table). The details pane shows the one clicked last.
- *Bookmark*: the bar above the list has a folder (typed, or pick an existing one with the arrow), an optional comment and **Bookmark selected** (also **Ctrl+B**). Any kind of row can be bookmarked: a file time (Created, Modified, ...), a change-journal record, an artifact, an event. The same row in the same folder is bookmarked once; **Remove bookmark** takes the selected rows' bookmarks out in every folder.
- *What is stored*: an ordinary row of `bookmarks` (folder, comment, date) plus a `bookmark_items` row with a **snapshot** (kind, volume, time, category, source, name, the detail text), so the bookmark still reads correctly after artifacts or events are read again (their ids change). A bookmarked file time also sets `bookmarks.file_id`, so it behaves as a file bookmark everywhere else (hash sets from bookmarks, the Bookmarks tab, the report).
- *See them*: a gold star in the first column (a star drawn as shapes: the star character is not in the GUI font), a gold marker on the graph at each bookmarked moment with a tooltip, a **Bookmarked only** button (filters the star column; the funnel on that column does the same), and a star on every time row of a file that was bookmarked as a file elsewhere.
- *Come back to it*: double-click a timeline bookmark in the **Bookmarks tab** (new columns: Time, Kind, Item) to open the Timeline an hour either side of that moment with the row selected; the source it came from is switched on if it was off.
- *Quick Report and CSV*: bookmarked timeline rows get their own details in the report (category and source, time in the evidence zone and in UTC, what the row said); the bookmarks CSV gained trailing columns (Item kind, Item time (evidence zone), Item time (UTC), Item category, Item source, Item name, Item detail). `hfs case bookmark list` and Python `case.bookmarks()` show the item (`item_*` keys).
- Hooks for screenshots: `HFS_GUI_TLBOOKMARK="0,1,2|folder|comment"` ticks those list positions and bookmarks them.
- Exporting the bookmarked rows on their own as a timeline CSV: done in beta 12 (section 4).

**Bookmark folder manager and bookmarking from the Artifacts and Events tabs** (case schema v13; `hfs-case/src/bookmark_edit.rs`, `hfs-gui/src/{bookmarks_ui,bookmark_bar,selection}.rs`):
- *Bookmarks tab*: a **Folders** list on the left (All bookmarks, then each folder with its count). Pick a folder to see only it; **Rename...** (an existing name merges the two folders; a bookmark that would then be there twice is dropped) and **Delete folder...** (asks first; the files and artifacts themselves are untouched). Above the table, for the selected rows (click, Ctrl, Shift): **Move** to a folder (typed or picked; a new name makes a new folder; one the folder already holds is left where it is), **Set comment** (replaces it; empty clears it; the box fills with the first selected bookmark's comment), **Delete selected...** (asks first). A folder exists as long as a bookmark is in it.
- *Artifacts and Events tabs*: click rows (Ctrl or Shift for several), then the same bookmark bar as the Timeline (folder, comment, **Bookmark selected**, Ctrl+B; default folders "Artifacts" and "Events"). A gold star shows on bookmarked rows. Rows are stored exactly as the Timeline stores them, so they are starred in the Timeline too and the report and CSV treat them alike.
- *Rows with no time*: many artifacts have none (installed programs, accounts, some MRU/ShimCache rows). Schema v13 makes `bookmark_items.time` optional so these can be bookmarked; they have no place on the Timeline or its graph, and double-clicking one in the Bookmarks tab opens the Artifacts tab on its category instead.
- *Elsewhere*: `hfs case bookmark <case> artifact|event ID...`, `move`, `comment`, `delete`, `rename`, `delete-folder`; Python `bookmark_artifacts`, `bookmark_events`, `move_bookmarks`, `set_bookmark_comment`, `delete_bookmarks`, `rename_bookmark_folder`, `delete_bookmark_folder`. Hooks: `HFS_GUI_BMFOLDER`, `HFS_GUI_BMROWS="0,1"`.
- Known limit: two time-less artifacts with the same category and name (the same program installed for two users) count as one bookmark.

**Around the selected row** (the "events around this moment" filter): a bar under the bookmark bar. Click a row, type an amount (whole number) and a unit (seconds, minutes, hours, days) and press **Show events around it**, or use the quick buttons (1 min, 5 min, 1 hour, 1 day). The list narrows to that much time either side of the row (UTC), the graph zooms to it, and the row stays selected. The sources chosen under "Build the timeline from..." are not touched (unlike opening a bookmark, which switches its source on), so the result is "what else happened on the things I am looking at". **Show whole timeline** (shown while a range is set) removes the range. The tooltip on the button shows the exact range. Hook: `HFS_GUI_TLAROUND="row|seconds"`.

Notes: dates in the calendar and range label are **UTC**; the list shows each row in its evidence item's zone. The list holds the
earliest 100,000 rows of the chosen range (say so in the status line); the graph counts everything in its window. Queries run on
the UI thread: about 0.7 s for 1.9 million events on the demo case (debug build); move them to a worker if a case ever needs it.
Double-clicking a file-system row opens it in the File System tab. Hooks for screenshots: `HFS_GUI_TIMELINE="volume|from|to|text|digits|sources"`
(digits 0-8 = categories shown; sources = letters C M A F J E, `+` opens the section), `HFS_GUI_TLPICKER=1`, `HFS_GUI_TLROW=n`.

Beta 12 finished the wish list above except a per-evidence time-zone choice for the calendar; see section 4.

## 2. Dashboard main screen (planned, not started)
The reference's home screen has three columns. Proposed HFS equivalent, built from data the case already holds:

| Column | Cards |
|---|---|
| **Case overview** | *Case summary notes* (examiner, free text; kept in `meta`, printed in the Quick Report); *Case processing details* (what was run on each evidence item: file listing, hashes, artifacts, index, carving, with dates, from the audit log); *Case information* (case file path and size, schema version, audit-log check result with a button, open log) |
| **Evidence overview** | One card per evidence item: label, path, format, size, acquisition hashes and whether they verified, time zone, partitions with file system and file count, a picture slot (optional), **View evidence for this source only** (sets the volume filter everywhere), **Add new evidence** button |
| **Places to start** | *Artifact categories* with a bar per category and counts, an evidence-source filter, link to the Artifacts tab; *Tags and comments* (bookmark folders with counts); *Keyword matches* and *Index search* (saved lists with hit counts); *Hash set matches* (known good / known bad counts); *Media* (Gallery counts, GPS pictures); *Encryption* (high-entropy files); *Timeline* (a mini graph that opens the Timeline) |

Build order when this is started: (1) a Dashboard tab that is the first tab and the landing page of an opened case, with cards
that collapse (state saved per case), (2) the evidence cards (replace most of today's Evidence tab), (3) the Places to Start cards
reading counts with one query each, (4) case summary notes and processing history, (5) make the existing tab strip a "view
switcher" like the reference's drop-down next to the home button. The existing tabs stay as they are.

## 3. Timeline graph: drag-select and range handles (2026-11-13, source only, beta 12 candidate)
- **Drag across the bars** to choose a range (shown live with start, end and length; the list narrows when the mouse is released; a drag shorter than 4 px is treated as a click).
- **Handles**: a grip on each edge of the chosen range (on the graph and on the bar under it) resizes it; the bar under the graph moves the whole range. A handle cannot pass the other one (`edit_range`, unit-tested).
- **Moving the view** is now Shift+drag, or drag with the right or middle button (a plain drag used to pan). Scroll still zooms; double-click shows everything.
- Calendar, "around the selected row" and bookmarks are unchanged and set the same range. The screenshot hook shows the band and handles; real mouse dragging has not been tried by hand yet.

## 4. Timeline wish list finished (2026-11-14, beta 12)
All seven open items, in `tl_data.rs`, `tl_work.rs` (new: worker thread and the pure helpers), `timeline_ui.rs`, `results_ui.rs` and `hfs-case/src/timeline_extra.rs` (case schema 18).
- **More sources** (categories grew from 9 to 14; `tl_data::NG`): *Web activity* (the browser artifacts, which used to fall under System), *Email* (each message at its Date header, or the mbox From-line date when there is none; messages with neither are left out), *Keyword hit* (one row per hit, placed at the hit file's modified time; off by default), *Carved file* (placed at the moment HFS carved it, because carved files carry no times of their own: analysis time, not evidence time; off by default, the Details pane says so), *Imported (tool CSV)*. Each is a checkbox under "Build the timeline from..." with its row count and a legend chip; the presets know them. Rows bookmark like any other (`bookmark_items.kind` also holds `email`, `keyword`, `carved`, `import`) and a bookmark of one opens the Timeline with its source switched on. Keyword-hit rows can be sent to the File System tab like file rows. Imported rows belong to no volume, so choosing a volume leaves them out.
- **CSV timeline for Tool Results**: Tool Results tab > open a CSV > **Add to Timeline...**. HFS guesses the time column (a header that says time/date/created/... whose cells read as times, else any column of times) and the name column; you can change both, name the import, and say how times with no zone are read (UTC or +hh:mm; a time that says Z or +hh:mm keeps its own). Understood forms: ISO 8601 with up to 7 fraction digits, `yyyy-mm-dd hh:mm:ss`, `m/d/yyyy h:mm:ss AM`, Unix seconds or milliseconds, Windows FILETIME. Every other filled column goes in the row's detail as `Column: value`. Rows with no readable time are counted and left out. Stored in the case (`timeline_imports`, `timeline_import_rows`); remove one under "Build the timeline from..." (asks first) or `hfs case timeline <case> delete-import ID`. Only the rows the tab loaded (first 250,000) are added; it says so when the file was longer.
- **Grouping**: "Saved filters, relative time, grouping and export" section > *Group the list by*: category, source, day (UTC), hour (UTC), folder, or same item. Each group is one line (arrow, first time, row count, name and last time); click to open or close, Expand all / Collapse all. Groups follow the order the table is sorted and filtered in; Shift-click selects across the rows as drawn; opening a bookmark opens its group. The layout is rebuilt only when rows, sort, filter or open groups change.
- **Saved filters**: name the current filter and save it in the case (volume, text, categories, sources, dates). A filter saved with a relative range stays relative. Apply or delete from the same bar. `hfs case timeline <case> filters` lists them. Imported CSVs are saved by name, not id.
- **Relative-time filter**: "Show the N minutes/hours/days/weeks/months/years before|after the newest event / the earliest event / the selected row / now", plus quick buttons (1 hour ... 1 year before the newest event). A month is 30 days, a year 365.25. Measured from the data or the clock it is kept relative (shown in the section title and saved with a filter); measured from the selected row it becomes an ordinary range.
- **Worker thread**: the list, the span, the per-source counts and the graph's counts are read on a worker thread (`tl_work::Worker`); the window stays responsive and shows "Reading the timeline..." while the old rows stay on screen. Only the newest request of each kind is answered; stale answers are dropped by a request number; a pending span/source request is never lost when a newer rows request supersedes it. Marks (stars) and a single row's details are still read on the UI thread (a few milliseconds). Tests run without a worker and get the same answers at once.
- **Export bookmarked rows only**: "Export bookmarked rows..." writes a CSV (UTC time, evidence-zone time, zone, category, source, kind, item, detail, folder, comment, flag, evidence, bookmarked at) in time order; never overwrites unless you confirmed it in the save dialog. `hfs case timeline <case> export --out FILE.csv`.
- Screenshot hooks: `HFS_GUI_TIMELINE` categories are now the digits 0-9 and letters a-d (14 categories), sources add `L` email, `K` keyword hits, `R` carved.
- Limits: the list still holds the earliest 100,000 rows of the range; carved files have no time of their own; keyword-hit rows can be very many; the per-evidence zone for the calendar is not done. Real clicking through the new bars and the grouped list has not been tried by hand (the logic is unit-tested).
