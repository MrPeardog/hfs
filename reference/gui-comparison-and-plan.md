# GUI comparison (EnCase 8, Forensic Explorer 5, HFS) and build plan

Written 2026-11-20. A planning document only: no code was changed.
Sources: `EnCase8\ui-reference-encase8.md`, `ForensicExplorer\ui-reference-forensic-explorer.md` (both black-box UI observation,
clean-room), a read-only review of `crates\hfs-gui\src` (egui/eframe), and HFS's own `docs\06-gui-plan.md`, `docs\09-triage.md`.
Line references come from that code review and were not re-verified one by one; check them before editing.

User preferences this plan serves (saved in memory):
1. **Three-panel layout**: upper-left drives upper-right; bottom shows what was clicked; bottom splits about 3/4 + 1/4 with the
   lower-right for tagging / bookmarking / specific details.
2. **Forensic Explorer's look**: large labeled icons grouped in a ribbon, consistent icons, typed glyphs in grids (original artwork only).
3. **Guided investigation** (EnCase "Pathways"): wizard-like pages with phases and steps; HFS should improve on them with status.

---

## 1. Side-by-side

| Area | EnCase 8 | Forensic Explorer 5 | HFS today |
|---|---|---|---|
| Top-level structure | Menu bar + closable tabs (Home, Evidence); views opened from the View menu | Ten fixed workflow tabs (Evidence, File System, Artifacts, Keyword Search, Index Search, Email, Registry, Bookmarks, Reports, Scripts) with a ribbon under each | Two-row tab bar in 6 groups (Evidence; Files; Analysis; Search; Results; Advanced) |
| Main layout | Tree (upper-left), Table/Timeline/Gallery tabs (upper-right), viewer (bottom-left), Condition/Filter/Tag pane (bottom-right) | **Same skeleton on every data tab**: tree, list with inline filters, bottom viewer, Data Inspector (lower-right) | 3-pane only on Files > File System (tree left, table center, full-width detail below). Every other tab has its own ad-hoc layout |
| List switching | Table / Timeline / Gallery are sub-tabs of the same pane | File List / Gallery / Video / Disk View / Category Graph sub-tabs | Timeline and Gallery are separate top-level tabs with their own state |
| Bottom viewer | Fields, Report, Text, Hex, Doc, Transcript, Picture, Console, File Extents, Permissions, Hash Sets, Attributes + Lock toggle; tabs grey out when n/a | Hex, Text, Info, Bookmark, Byte Plot, Display, Filesystem Record, File Metadata, File Extent, Permissions | Info, Hex, Text, Picture, Native, Metadata (+ Thumbnails when relevant) |
| Lower-right pane | Condition / Filter / EnScript / Decode / Tag (tag list with live item counts) | Data Inspector (value interpreter) | **None.** Bookmark comment box and buttons are scattered across detail tabs, table Mark column and context menu |
| Tagging / bookmarking | 4 colored triage buttons in the table header (Review/Report/Follow Up/Ignore), Alt-1..4, Tag pane with counts, Bookmark submenu (note, item, folder, table view, raw text, keyword hit, transcript) | Add Bookmark from any context menu; Bookmarks tab with comment, investigator, Bates #, folders ("My Bookmarks") | Mark checkbox, context menu, per-tab bookmark bar (Timeline/Artifacts/Events), Bookmarks tab with folder manager, schema supports many item kinds |
| Filtering | Condition tree, Filter pane, "Selected N/M" counter | **Inline per-column filter row**, categorized Filter combo with live counts | Inline in table header/toolbar (`columns.rs`, `TableState`), funnel on columns; saved filters on Timeline only |
| Counts / footer | "Selected 0/11836" | "6 of 6 Visible [3.75 GB] · 1 Highlighted · 6 Checked [3.75 GB]" + selected path | Status bar panel exists; per-list footer not confirmed |
| Processing | Processor Options dialog: scope radios with counts, task grid with warning glyphs, presets (Save/Load/Defaults), "previous options" panel | Processor dialog: **task tree with dependencies and parallel groups**, gear per task, presets, time zone in same dialog | Job-based processing (hash, signatures, artifacts, index, carve, triage) launched from menus/buttons; no single "what to process" dialog |
| Guided workflow | **Pathways**: Preview/Triage and Full Investigation pages (phases, one-click presets), user-creatable | Triage ribbon button; (not captured) | One-click Triage job -> Tool Results (`09-triage.md`); **Dashboard / "Places to start" planned, not started** (`06-gui-plan.md` s.2) |
| Time zone | Case/evidence option; Full Investigation has "Determine the Time Zone" step | Chosen at processing; "Modify time setting…" later | Per-evidence zone stored; calendar per-evidence zone not done |
| Session persistence | Panel layout kept by the app | Layout menu in app menu | **Panel sizes not persisted** (no eframe persistence; fixed default sizes each launch) |
| Look and feel | Flat, muted blue/grey, small icons, dense | **Large colorful ribbon icons + labels**, typed glyphs, gear icons, dark pane title bars with pin icons | egui default widgets; gold star bookmarks, colored chips on Timeline |

## 2. Where the three agree (safe to treat as table stakes)
- Tree/scope on the left drives a list; bottom viewer shows the selected item; a narrow side pane holds actions or inspectors.
- Checkbox-based bulk selection with counts, tags/bookmarks with folders and comments, hex + text + metadata viewers.
- A processing dialog with presets, and time zone handled explicitly.
- Right-click menus that mirror the toolbar/ribbon actions.

## 3. Where HFS already leads or is equal
- Timeline v2 (graph, calendar, grouping, saved filters, relative ranges, bookmarks, worker thread) is richer than either tool's timeline UI in our captures.
- Bookmark data model (snapshot items, many kinds, folder manager, CSV/report export) is complete; only the **UI placement** is scattered.
- One-click Triage with a findings sheet, audited outputs and Tool Results integration.
- Artifacts breadth (registry, ShimCache, prefetch, amcache, tasks, browser, LNK, Jump Lists, event logs, USN).

## 4. Gaps (ordered by value to the user's stated preferences)

| # | Gap | Evidence | Size |
|---|---|---|---|
| G1 | No lower-right action pane (Tag / Bookmark / Details / Filter) | EnCase Tag pane; user preference; bookmark UI scattered in HFS (`app.rs` ~2673, 2766, 2996, 3042-3074, 3144) | Medium |
| G2 | Detail viewer is full width, not ~3/4 + 1/4 | `Panel::bottom("detail")` at `app.rs:2435` | Small (needs G1) |
| G3 | Panel sizes not remembered | no persistence in `main.rs` | Small |
| G4 | Other tabs don't share the File System tab's skeleton | per-tab layouts in `timeline_ui.rs:725`, `gallery_ui.rs:752`, `artifacts_ui.rs:259`, `events_ui.rs:180`, `mail_ui.rs:242/265`, `hex_ui.rs:101` | Large |
| G5 | Upper-right can't switch between table / timeline / gallery from one tree selection | Timeline/Gallery are separate tabs with separate state | Large |
| G6 | Footer counts (visible / highlighted / checked + bytes) not shown on lists | FE footers | Small |
| G7 | Inline per-column filter row with typed operators | FE file list | Medium |
| G8 | Built-in filter picker with live counts (Deleted, Duplicates, Signature mismatch, Hash match…) | FE Filter combo, EnCase Condition tree | Medium |
| G9 | Data Inspector (value interpreter) beside hex | FE lower-right pane | Small-Medium |
| G10 | Icon-led ribbon/toolbar with consistent icon vocabulary | user preference (FE) | Medium (art + egui work) |
| G11 | No guided-investigation page with step status | EnCase Pathways; HFS dashboard planned only | Large |
| G12 | Processing is scattered: no single dialog showing the whole plan with dependencies/presets | FE/EnCase processor dialogs | Medium-Large |
| G13 | Viewer **Lock** toggle; greyed-out inapplicable viewer tabs | EnCase | Small |

## 5. Plan

Principles: each phase ships on its own and leaves the existing tabs working; File System tab first because it already
has the right skeleton; reuse existing data and bookmark code (the model is done); keep the owner's beta/screenshot-hook
workflow (every new UI gets an `HFS_GUI_*` hook so it can be screenshot-checked).

### Phase 1 - the lower-right pane on the File System tab (G1, G2, G3, G13)
Goal: the user's 3-panel layout, exactly: left tree | upper-right table | bottom viewer (~3/4) + lower-right pane (~1/4).
- Add a right-hand section of the bottom area: `Panel::right("actions")` inside the bottom panel (or a vertical split of the bottom region), resizable, collapsible by an edge handle, default ~25% width.
- Tabs in it: **Tag** (quick Review / Report / Follow Up / Ignore style flags using the existing flag system in `flagui.rs`, with live counts), **Bookmark** (folder picker, comment, "Bookmark selected", the same operations as the existing bars, calling the same `hfs_case` functions), **Details** (the selected item's key facts: path, size, times in evidence zone and UTC, hashes, signature, flags), **Filter** (stub linking to Phase 3).
- Keep today's inline buttons (Mark column, context menu, text/hex selection bookmark) as shortcuts; the pane becomes the one place that shows and edits bookmark state for the selection.
- Persist panel sizes and open/closed state (eframe persistence or a small prefs file next to `prefs.rs`; per user, not per case), plus the active lower-right tab.
- Viewer **Lock** toggle (freeze the viewer on the current item) and grey-out of viewer tabs that don't apply.
- Done when: sizes survive restart; bookmarking a file from the pane equals bookmarking via the context menu (same rows in `bookmarks`/`bookmark_items`); screenshot hook `HFS_GUI_RIGHTPANE="tab"` shows each tab; unit tests unchanged for the case layer.
- Risk: egui panel ordering (right panel inside a bottom panel). Mitigation: prototype with a resizable column split before wiring data.

### Phase 2 - list ergonomics (G6, G7, G9)
- **Footer** under every file-like table: `N of M visible [size] · H highlighted · C checked [size]` + selected path.
- **Inline per-column filter row** under the header (text contains / number compare / date range by column type), reusing `TableState` filtering. Show the typed glyph (A-Z / 1-9 / date) in each filter box.
- **Data Inspector** as a fourth tab in the lower-right pane when the Hex viewer is active: Int8..UInt64, floats, dates (FILETIME, Unix, FAT), GUID, LE/BE columns, updating with the hex selection.
- Done when: filters combine with existing search and Mark-only; footer numbers match row counts in a test case; Data Inspector values match hand-computed samples.

### Phase 3 - filter picker with counts (G8)
- A "Filter" combo above the tree/table offering a categorized tree of built-in filters with live counts: Deleted, Duplicates, Encrypted/high entropy, Expanded, Flagged, Bookmarked, Hash match (known good/bad), Signature mismatch, Size bands, Date ranges, Photos, Documents, Recycle Bin, Windows executables.
- Counts come from one query per category (cache per volume; refresh after a job finishes); selecting one sets the table's `ListMode`/filter (extends `ListMode`, `app.rs:117`).
- Saved user filters live in a "User" folder (the Timeline already has saved filters; share the storage format).
- Done when: each built-in filter returns the same rows as the equivalent manual filter on the demo case.

### Phase 4 - shared tab skeleton and the view switcher (G4, G5)
- Extract the Phase 1-3 layout into a reusable `workspace` component: scope tree | list | viewer | side pane. Parameters: tree provider, list provider, viewer tab set, side-pane tab set.
- Migrate tabs one at a time, easiest first: **Artifacts** (already bottom detail), **Events**, **Mail**, **Bookmarks**; leave Timeline's graph UI as a list-pane variant.
- Add the **upper-right view switcher** (File List | Timeline | Gallery), driven by the same tree selection; the Timeline and Gallery tabs keep working and become views of this workspace (this is the "view switcher" already listed as step 5 of the Dashboard build order in `06-gui-plan.md`).
- Done when: the same tree selection drives all three views without losing Timeline state (range, bookmarks, filters).
- Risk: Timeline and Gallery hold their own state; moving them is the largest refactor. Do it last, behind a setting, keeping the old tabs until parity is shown.

### Phase 5 - icon-led ribbon (G10)
- Define an **icon vocabulary** (about 40 concepts: open case, add evidence, process, hash, signature, carve, triage, timeline, bookmark, tag, export, report, filter, search, hex, registry, mail, artifact…) and draw **original** icons (SVG rendered through egui, or an icon font) at two sizes; same icon for the same concept in ribbon, menus, tabs and context menus.
- Replace the per-tab button rows with a **ribbon row per tab**: large icon + short label, groups separated by dividers, ▾ for variants; disabled (greyed) instead of hidden.
- Typed glyphs inside tables (text / number / date) and a gear icon for per-task options.
- Clean-room note: no copying of GetData's or Guidance's artwork or wording; use ours.
- Done when: every existing toolbar action appears once in the ribbon with an icon, and keyboard/menu access is unchanged.

### Phase 6 - the Triage Wizard and the processing plan (G11, G12)
**Naming (owner, 2026-11-20): the word "Pathway" is not used anywhere in HFS.** It is the **Triage Wizard** (Quick Triage / Full Examination presets);
"Pathways" appears in this document only when describing EnCase. Case-type-aware triage (7b T2) is built in source; the wizard's first step
(pick the case type from a pick list, see HFS's suggestion and its reasons) is the next UI piece.
Fits the already-planned Dashboard (`06-gui-plan.md` s.2) and the existing Triage job (`09-triage.md`).
- **Pathway definitions as data** (a small file format: phases -> steps; each step = an existing action + prerequisites + how to compute status). Built-ins: **Quick Triage** and **Full Examination**; users can add their own (EnCase's "Create New…").
- **Pathway page** (a Dashboard tab or its landing card): phases as sections with "?" help, steps as icon links, each showing **status** (not started / running / done with counts), a **recommended next step** marker, and greyed-out steps with the reason (e.g. "run Hash first"). Optional strict "wizard mode" (Next/Back) for newer examiners. Status comes from the audit log and counts the case already holds.
- Phases that mirror both tools' flows: Case & evidence -> Prepare (audit drive space, determine time zone) -> Process (named profiles: Quick, Standard, Comprehensive, Custom; unallocated space as its own tier) -> Review (filters: pictures, documents, size, extension, email, internet, keyword/index search) -> Report.
- **Processing plan dialog** (G12): one dialog with a task tree showing dependencies and parallel groups, a gear per task for options (hash types, size range, logging, priority), saved presets, and the time zone choice. Existing jobs become the tasks; nothing new needs to be parsed.
- Done when: running Quick Triage from the page produces the same Tool Results output as today's one-click Triage and the page shows each step done with counts.

## 6. Order and effort (rough)

| Order | Phase | Why this order | Effort |
|---|---|---|---|
| 1 | Phase 1 (lower-right pane, persistence, lock) | Delivers the layout the user asked for; unblocks everything else | 1-2 sessions |
| 2 | Phase 2 (footer, column filters, Data Inspector) | Small, visible wins inside the same tab | 1-2 sessions |
| 3 | Phase 3 (filter picker with counts) | Builds on Phase 2 filters | 1-2 sessions |
| 4 | Phase 5 (icons/ribbon) | Can run in parallel with 2-3 since it is mostly art; do after layout settles | 2-3 sessions |
| 5 | Phase 6 (pathways + processing plan) | Biggest differentiator; reuses existing jobs | 3+ sessions |
| 6 | Phase 4 (shared skeleton, view switcher) | Largest refactor; wait until the pane design has been used for a while | 3+ sessions |

(Phase numbering is by theme; this table is the suggested build order. Phase 4 deliberately comes last despite its number.)

## 7. Decisions

**Decided by the owner (2026-11-20):**
- **Icons: original.** Draw our own icon set (no third-party icon sets, no copied artwork). Phase 5 therefore includes an icon vocabulary and the art itself.
- **Toolbar style: ribbon-like, "think Forensic Explorer / Word".** Interpreted as a tab-based toolbar: one row of large icon + short-label buttons per tab, grouped with dividers, dropdown arrows for variants, disabled instead of hidden. (If a lighter single-row toolbar was meant instead, say so before Phase 5.)
- **Pathways: built-ins only for the initial release** (Quick Triage, Full Examination). The pathway-definition file format should still be data-driven internally so user-authored pathways can be added later, but there is no editor and no "Create New" in release 1.
- **Bookmarking options: still being worked out by the owner.** Do not finalize the Tag / Bookmark pane contents (or the tag model) until the owner confirms. Phase 1 should therefore start with the layout shell (right pane, collapse handle, persisted sizes, viewer Lock) and a **placeholder Bookmark tab that reuses the existing bookmark operations unchanged**.

**Still open:**
1. Lower-right pane default tabs and order (Tag, Bookmark, Details, Filter, plus Data Inspector when Hex is active): depends on the bookmarking decisions.
2. Tag model: EnCase-style four fixed tags (Review, Report, Follow Up, Ignore) vs. HFS's existing flag colors vs. something new: part of the bookmarking work.
3. Is the Dashboard (`06-gui-plan.md` s.2) still wanted as the landing page, with Pathways as one of its cards?

**Effect on the plan:** Phase 1 can start now without the bookmarking decisions (layout shell, persistence, Lock, Details tab, Data Inspector stub).
Phase 5 (icons/ribbon) stays as written with original art; Phase 6 drops the user-authored pathway editor from release 1.

## 7b. Triage improvements requested by the owner (2026-11-20)

The owner finds HFS Triage "very well done" and likes the severity ranking in `01-findings.csv`. Two additions:

### T1. Jump from a finding straight to the evidence
Today (`hfs-case/src/triage.rs:55`) a finding is `{severity, area, time, what, detail, source}`; `source` is a text label
("Where to look"), not a link. Plan:
- Give every finding a **link target** captured when the rule fires: kind (artifact / event / file / USN record / registry key),
  row id in the case DB, volume, and for files the file id. Rules already iterate those rows, so the id is at hand.
- Write the target into the CSV as extra trailing columns (Target kind, Target id, Volume) so old readers are unaffected.
- GUI: show findings in a **Findings view** (Tool Results tab or a Triage panel) with severity colors, filters (severity, area),
  and **double-click / "Go to evidence"** that opens the right tab with the row selected (Artifacts, Events, File System, or Timeline
  at that moment, reusing the open-from-bookmark code paths in `06-gui-plan.md`). Right-click: Go to evidence, Bookmark finding,
  Copy.
- **Bookmark finding** (listed as "not done" in `09-triage.md`): store it like Timeline/Artifacts bookmarks (snapshot item) so it flows into
  the report. This depends on the owner's pending bookmarking decisions.
- Done when: every finding that points at a stored row opens that row in one action; findings with no row (summaries) open the
  nearest list (category).

### T2. Case-type-aware triage
The investigator states or is asked the type of case (e.g. software piracy, email harassment); triage then targets the evidence
relevant to that type.
- **Where chosen:** a "Case type" field in New case / Case information (stored in case `meta`), also asked at the start of the Quick Triage
  pathway; "General / not sure" is the default. Can change later and re-run triage.
- **What it changes (re-rank and add, never hide):**
  1. *Relevance column* and ordering: findings relevant to the case type rise within their severity; a **Relevance** field (Targeted / General)
     is added to `01-findings.csv`. Nothing is removed, so the examiner still sees the whole picture.
  2. *Extra rules* for the type, e.g. **software piracy**: cracks/keygens/patchers by name and location, license-file tampering, torrent/P2P
     clients and their data, warez-style folder names, unusual Amcache/ShimCache executables, installed-program lists vs. license evidence,
     removable-drive and cloud-sync use around install times, hosts-file edits blocking activation servers. **Email harassment**: email
     accounts and clients, PST/OST/mbox presence and recent activity, webmail history, messaging apps, deleted-mail indicators, contact and
     blocked-sender data, burst sending, new accounts/aliases, anonymizer/VPN/Tor use.
  3. *Step emphasis*: which triage steps run first or are expanded in the summary; which Pathway steps are highlighted as recommended.
  4. *Suggested follow-ups* in the report: keyword lists and filters appropriate to the type (offered, not auto-run).
- **Design:** case-type profiles as data (rule weights, extra rules, step order), not hard-coded branches, so profiles can be added
  without code changes. Ship 4-6 profiles first (General, Software piracy, Email harassment, plus whichever the owner wants: IP theft,
  CSAM-adjacent triage handled carefully, fraud, intrusion).
- **Forensic-neutrality guardrails:** targeting must not hide non-matching evidence; the report states the case type used, the profile
  version and that findings were ranked using it; the audit log records the profile; results can be viewed in "General" order with one
  click. This guards against confirmation bias and keeps the output defensible.
- Validation: run each profile on the existing real images (clean install, laptop) and confirm General output is unchanged, and that the
  targeted profile only reorders and adds rows.
- Open questions for the owner: which case types first; is the type free text, a pick list, or both; should HFS suggest a type from
  what it finds (e.g. a P2P client + cracks suggests piracy) or only follow what the investigator states?

## 8. Capture gaps that would sharpen this plan
- Forensic Explorer: Triage button flow, Gallery/Video/Disk views, Add Bookmark dialog, report editor, Layout submenu.
- EnCase: viewers with a file selected, Keyword Hits, Artifacts, Bookmarks, Report views.
- HFS: current screenshots of each tab for a before/after record (the `HFS_GUI_*` hooks can produce them).

## Phase 1 status (2026-11-21): built in source, in installer beta 17

Done: File System tab = left tree | list | bottom viewer + lower-right side pane (`bottom_area`, `side_pane`, `pane_bookmark` in `hfs-gui/src/app.rs`).
- Side pane tabs: **Details** (path, size, times in the evidence zone and UTC when they differ, hashes, signature, antivirus, bookmarked), **Bookmark** (folder, comment, "Bookmark N item(s)" / "Remove bookmark": the same `bookmark_files` / `unbookmark_files` calls as the list buttons; the placeholder the plan asked for while the owner settles the tag model), **Filter** (stub for Phase 3). **Tag was left out** until the tag model is decided.
- "Side pane" toggle, **Lock** (viewer frozen on a file while the list selection moves), viewer tabs greyed out for a folder / no selection.
- Persistence: `prefs::Layout` in `%APPDATA%\hfs\layout.txt` (tree width, bottom height, side pane width, open/closed, active tab), written once a drag ends; clamped on read; unit test.
- Screenshot hook: `HFS_GUI_RIGHTPANE="Details|Bookmark|Filter"` opens the pane on that tab. Checked by screenshots on the AntiRenzik case (Details and Bookmark); the egui panel-in-panel risk was real: the viewer must sit in a `CentralPanel` after the right panel or it ignores the pane's width.
- Not done from Phase 1: Data Inspector stub, "bookmarking from the pane equals the context menu" checked only by code (same calls), not by comparing rows; not clicked by hand.

## Phase 2 status (2026-11-21): built in source, NOT in beta 17

- **Footer** under the file list (`footer_stats` in `hfs-gui/src/app.rs`): `N of M visible (size) | H highlighted | C checked (size)` and the selected item's path. "Highlighted" = the selected rows, "checked" = rows with a Mark tick (bookmarked); only rows passing the filters count. Unit test with a made-up list; on the AntiRenzik case it read "5 of 5 visible (29.3 KiB)" for the 5 files of the folder.
- **Filter row** under the column titles of the file list (`ColumnView::header`, `inline_kinds`, `inline_on`; a "Filter row" toggle next to Columns). Boxes show a hint by column type (text, number, date) and use the existing filter syntax; new `a..b` range (numbers, thousands separators, dates; a date end without a time covers the whole day), tested in `columns::tests`. Filters combine with the search and the other column filters because they are the same column filters. Only the file list has the row so far; other tables can opt in by setting `inline_kinds`.
- **Data Inspector** is now an **Inspector** tab of the side pane when the viewer is on Hex (the hex view's own right-hand panel is switched off while the side pane is open: `HexView::external_inspector`, `show_inspector`). Same values as before (`hex_inspect`, already unit-tested for integers, floats, FILETIME/Unix/FAT times, GUID, SID). The Bookmark button there uses the same `bookmark_hex` as the viewer.
- Screenshot-checked (filter row, footer, Inspector with 8 bytes selected). Not clicked by hand; no installer yet (beta 17 does not include Phase 2).

## Phase 5 first pass (2026-11-21): original icons and the ribbon, built in source, NOT in beta 17

Style confirmed by the owner: a tab-based ribbon (one row of large icon + short label buttons per major tab, groups with small names, greyed instead of hidden).
- `hfs-gui/src/icons.rs`: **20 original icons drawn in code** (lines, circles, polygons on a unit square; no image files, no icon font, nothing borrowed). Vocabulary so far: New case, Open case, Add evidence, Notes, Hash scan, Journal, Reload, Verify, Triage, Wizard, History, Antivirus, AV update, Encryption, Export, Carve, Signature, Tools, Collect (KAPE), Scripts. Test: every icon draws at both sizes, names unique. Icon sheet hook: `HFS_GUI_ICONS=1`.
- `hfs-gui/src/ribbon.rs`: groups per major tab (Evidence: Case / Image / Volume; Files: Volume / Protect / Export and carve; Analysis: Triage / Protect; Search: Volume / Image; Results: Triage / Tools; Advanced: Tools / Export and carve). Every button runs the same code as its menu item (`App::ribbon_act`; the shared dialogs were pulled out of `menu()` so both use them). A button is greyed when it needs a case, a volume or an evidence item that is not there, or a job is running. Tests: every tab has a ribbon, greying rules, every menu action is reachable from a ribbon, no repeats in a tab.
- A **Ribbon** button at the right of the tab row hides or shows it; the choice is saved in `layout.txt` (`ribbon=`).
- Menus are unchanged (keyboard and menu access as before).
- Screenshot-checked on Files, Analysis and Results. Not clicked by hand: pressing the buttons (they start jobs and dialogs) is untested beyond the code path being shared with the menus.
- **Not done from Phase 5:** icons in menus, tabs and context menus; typed glyphs in tables; dropdown arrows for variants (e.g. Triage with "read again" inside); a gear icon for per-task options; the icon vocabulary is about half of the planned 40 (Bookmark, Tag, Filter, Search, Hex, Registry, Mail, Timeline, Report... come with the features that need them); ribbon buttons for actions that live inside tabs (Bookmark, Search) are not there yet; the ribbon shows only while a case is open (menus cover the no-case start).

## Phase 3 status (2026-11-22): built in source, NOT in an installer

- **Filter picker with counts** for the File System tab. Data layer `hfs-gui/src/file_filters.rs`: 23 built-in filters, each an SQL condition over files / hashes / av_results, in groups: Status (Deleted, Bookmarked, Flagged), Content (Duplicates, Encrypted by entropy test, High entropy 7.5+, Signature mismatch), Hash sets (Known good / bad / Notable by set kind, Virus found), Size (Empty, under 1 MiB, 1-100 MiB, over 100 MiB), Changed (modified in the last day / 7 / 30 days / year, counted back from the newest modified time in the evidence, not today), Kinds (Pictures, Documents, Recycle Bin, Windows programs).
- **One query counts every filter** (`counts`, a SUM(CASE...) per filter in a single pass), cached per volume choice and "show deleted" (`Counts`), forgotten after a job, a refresh or a bookmark change. Choosing a filter sets `ListMode::Filter(id)` and lists the files by path (`files`, limit SEARCH_LIMIT); "show deleted" is honoured except by the Deleted filter itself.
- UI: a **Filter** menu in the Files toolbar and the side pane's **Filter** tab (the Phase 1 stub is replaced); entries with 0 files are greyed; hover text explains each.
- Tests: counts and lists agree for every filter on a made-up case; ids unique. Screenshot-checked on the AntiRenzik NTFS volume of 271,677 files (counts for Deleted, Duplicates, High entropy, Signature mismatch read in a few seconds in a debug build). Not clicked by hand.
- **Not done from Phase 3:** the "Expanded" filter (no model for expanded archives yet); saved user filters in a "User" folder (the Timeline's saved-filter storage is not shared yet); filters do not combine with each other (each replaces the list; the column filter row still narrows it); date ranges are relative bands only; counts read on the GUI thread (fast on 271k files, could pause on millions).
