# 09 - Triage function (user request, 2026-10-31)

Request (`TRIAGE REQUEST.txt`): one action that goes into an image, pulls the triage artifacts, interprets them, and puts the results in the Tool Results folder. Preferred: our own Rust parsers; Zimmerman tools only as fallback. Method wanted: use the REA skill to see how Zimmerman's tools interpret each artifact, then write our own Rust version (his tools are open-source .NET, MIT; reading them is fine, unlike the CodeMeter-protected Forensic Explorer).

## Coverage today (beta 5 source) against the requested list
| Requested artifact | HFS today | Gap |
|---|---|---|
| Prefetch | Python parser only (`hfs.parsers.prefetch`, matches PECmd 182/182); EZ hand-off | **Rust parser** (v17-v31, MAM/Win10 decompression) |
| Amcache.hve | EZ hand-off (AmcacheParser); registry reader exists | Rust view: programs, SHA1, compile time, uninstalled binaries |
| ShimCache | Rust (`shimcache.rs`, 605 = AppCompatCacheParser) | done |
| UserAssist, BAM, Run/RunOnce/Winlogon, services, network profiles, time zone, computer name, USB | Rust (`regviews.rs`, Artifacts tab) | check Winlogon/services/drivers coverage |
| SAM (accounts, RID, password policy) | not parsed | **new** |
| EVTX | Rust, 46,106 = EvtxECmd | triage summaries: 4624/4625/4672/4720, PowerShell 4103/4104, Task Scheduler 106, RDP/TerminalServices as ready-made views |
| $MFT, $UsnJrnl | listing + USN in Rust; MFTECmd hand-off | $SI vs $FN timestamps (timestomp flag) |
| $LogFile | not parsed | **new** (large) |
| Shellbags, LNK, Jump Lists | Rust (SBECmd/LECmd/JLECmd counts match) | done |
| Browser history (Chrome/Edge/Firefox: History, Downloads, Cookies, Web Data) | Python `browser.py` only | **Rust SQLite reader** (we already read SQLite for Windows Timeline) |
| Scheduled tasks (System32\Tasks XML), startup folders | not parsed | **new** (small: XML + folder listing) |
| OneDrive/Dropbox/Google Drive sync data | not parsed | **new** (SQLite/.dat; Google Drive and Dropbox are SQLite, OneDrive has `.odl`/ SQLite) |

## Proposed design
`hfs case triage CASE --evidence N --part N [--profile quick|full]` and a GUI Process > Triage button. It runs a fixed list of steps, each writing CSV (plus a combined `triage-summary.html`/CSV of findings) into `<case>.hfsout\eztools\<time>-HFS-Triage\out\`, with `run.json` so the **Tool Results** tab lists it unchanged, and an audit-log line per step with output SHA-256. Steps reuse the case's existing parsers where they exist (no copy of the evidence out unless a parser needs a file); anything not yet in Rust shows as "skipped: not implemented" rather than silently missing. An optional "Use Zimmerman tools for gaps" switch runs the user's installed EZ tools for those steps.

## Order of work
1. **Orchestrator + existing Rust parsers** (ShimCache, registry artifacts, EVTX with the logon/PowerShell/task filters, LNK, Jump Lists, Shellbags, USN, MFT times) -> Tool Results. Also a "Findings" sheet (failed logon bursts, new accounts, 4672, encoded PowerShell, new scheduled tasks, timestomp candidates, USN rename/delete bursts).
2. **Scheduled tasks + startup folders** (small, new).
3. **Prefetch in Rust**, **Amcache in Rust** (study PECmd / AmcacheParser via REA first, compare against their output on the clean install and the laptop, as done for the other parsers).
4. **Browser history in Rust** (Chromium + Firefox).
5. **SAM**, **$SI/$FN timestamp comparison**.
6. **Cloud sync** (OneDrive, Dropbox, Google Drive), then **$LogFile** (largest).

Each parser is validated against the matching Zimmerman tool's output on the user's real images before it is called done.

## Step 1 done (2026-11-02): orchestrator + findings (`hfs-case/src/triage.rs`)
`hfs case triage CASE [--evidence N] [--part N] [--refresh]` and GUI **Process > Triage (one click)** (and "...reading artifacts and events again"; screenshot hook `HFS_GUI_JOB="triage|evidence|partition"`). It needs the volume's file listing; it reads the registry artifacts and event logs first when the case has none for the volume (`--refresh`: always), then writes into `<case>.hfsout\eztools\<time>-HFS-Triage-<ev>-p<part>\{out,log.txt,run.json}` (Tool Results lists it; the GUI jumps to the tab and opens `01-findings.csv`). Audit log: `triage-start`, `triage` (counts, folder), `triage-stopped`; outputs hashed in `run.json`.
- `00-triage-summary.csv`: every step with status (done / nothing found / not yet), rows, file, note. Steps that HFS cannot do yet are listed as "not yet" with the reason, never left out.
- `01-findings.csv`: Severity, Area, Time, Finding, Detail, Where to look. Rules (pointers, not conclusions): failed-logon bursts (5+ per account and address within 10 min), accounts created, additions to administrative groups (Info when done by a computer account), special privileges per account (Info), Remote Desktop logons (Info), PowerShell with strong indicators (-enc, FromBase64String, DownloadString, Invoke-Expression, Net.WebClient, mimikatz...; weak words like -NoProfile only count beside a strong one), scheduled tasks created (4698/106), services installed outside System32/drivers/Program Files (High when from Temp/AppData/ProgramData/a shell), logs cleared, Defender detections, autorun entries in user-writable places (Info for OneDrive/Teams/Chrome/Edge), change-journal mass delete/rename episodes (busy minutes with 50+ deletions or renames, merged when within 10 min; High at 1000+). Repeats within 5 minutes collapse into one line with a count.
- `10-24-artifacts-<category>.csv`: one per artifact category of the volume (registry views, ShimCache, Jump Lists, LNK, Shellbags, Recycle Bin, thumbnail cache, Windows Timeline...). `30-40-events-*.csv`: logons, failed logons, account changes, Remote Desktop, services, scheduled tasks, PowerShell, process creation, logs cleared, Defender, USB. `50-files-programs-in-user-writable-places.csv`, `51-usn-bursts.csv` (only when the change journal is loaded), `60-artifact-locations.csv` (Prefetch, Amcache, hives, event logs, scheduled task files, startup folders, Chrome/Edge/Firefox databases, OneDrive/Dropbox/Google Drive data, NTFS metadata files: path, size, times).
- **Checked on real data (clean Windows install, laptop):** clean install 20 s first run (reads artifacts and events), 3-5 s after; 147 raw findings were cut to 10 after tuning (the real hit there: the massgrave activation script, 3 High PowerShell findings). Laptop: 10 findings, the three change-journal episodes (2019-11-05 00:01-00:36, 2019-11-05 22:08-22:25, 2019-11-12 20:41-21:01) match the deleted Takeout data in that image. 3 unit tests (kv parsing, collapse, groups). GUI run screenshot-checked (job via hook, switches to Tool Results, findings sheet opens).
- **Not done (listed in every summary as "not yet"):** Prefetch run counts/times (Rust parser; Python and PECmd exist), Amcache SHA-1 / compile time / uninstalled binaries, scheduled task XML (author, triggers, command), browser history/downloads/cookies, OneDrive/Dropbox/Google Drive sync data, SAM password policy, $SI vs $FN timestamp comparison, $LogFile. Steps 2-6 of the plan above continue from here. Also not done: bookmarking findings, an HTML/DOCX triage report, running only chosen steps, triage across several volumes at once, an installer note (beta 7).

## Step 2 done (2026-11-02): Prefetch in Rust

- `hfs-analyze/src/prefetch.rs` reads decompressed Prefetch files (versions 17, 23, 26, 30, 31: name, path hash, run count, up to 8 run times, volumes, touched files). `hfs-case/src/prefetch.rs` decompresses the Windows 10/11 `MAM` files with the existing XPRESS Huffman code (`hfs_fs::wof::xpress_huffman_prefetch`) and writes one Artifacts row per recorded run (category "Prefetch"; the newest row carries the detail).
- It runs inside `artifacts::collect`, so it shows in the Artifacts tab, the timeline and the triage Execution CSV. Triage adds Info/Medium findings for programs that ran from user-writable places (usual vendor installers are Info).
- Check on real images: clean install 182 files -> 550 rows, laptop 797 rows, no unreadable files; for 174 of the 182 clean-install files the newest run time is within 30 s of the .pf file's own modified time.
- Not compared yet with PECmd's CSV output on the same files (the user's own copy is the reference).

## Step 3 done (2026-11-02): Amcache

- `regviews::amcache` already gave SHA-1 and the link date for Windows 10 `InventoryApplicationFile`; it now also gives the compile time as UTC text, binary type, Windows-component flag, program ID and USN; installed programs get the uninstall command and package name; new rows for `InventoryDriverBinary` (category "Amcache driver": SHA-1, company, signed, in-box, kernel mode, driver time stamp); and the Windows 7/8 `Root\File\{volume}\{ref}` layout (numbered values 0, 1, 5, 6, 11, 12, 15, 17, 100, 101, c, f). The Windows 7/8 layout is written from the published format and NOT tested on a real hive (no such image).
- `artifacts::note_amcache_presence` adds "File is on this volume now / was deleted (an MFT record remains) / is not on this volume now" to each Amcache file row: the uninstalled-binaries view. Check: clean install 117 rows (100 on, 17 not), laptop 45 rows (33 on, 12 not).
- Not done: InventoryApplicationShortcut, DeviceCensus, device PnP rows; comparison with AmcacheParser output.

## Step 4 done (2026-11-02): scheduled tasks

- `hfs-analyze/src/tasks.rs` reads task XML (UTF-16 or UTF-8): author, registration date, URI, description, triggers (kind, start, enabled), principal (user, run level), enabled/hidden, actions (Exec command, arguments, working folder; COM handler class). `hfs-case/src/tasks.rs` makes one Artifacts row per file under `Windows/System32/Tasks` (category "Scheduled task"; time = registration date, local clock unless it carries a zone; else file modified time).
- Triage finding for tasks outside `\Microsoft\` that run from a user-writable place, use a script host, a web address or are hidden (usual OneDrive/Google/Edge updaters are Info). Real data: clean install 222 tasks, laptop 181; 2 Medium-free results apart from account creation.
- Not done: the registry TaskCache (tasks whose XML file was deleted), Windows XP `.job` files; no comparison with another tool yet.

## Step 5 done (2026-11-02): browser history; beta 7 built

- `hfs-case/src/browser.rs`: Chromium family (Chrome, Edge, Brave, Opera, Vivaldi `History`) and Firefox (`places.sqlite`) -> categories "Web history" (one row per visit), "Web download", "Web search" (Chromium search terms). Copies the DB and its -wal to a temp folder. Checked against sqlite3 counts on the real images: laptop Chrome 371 visits / 14 downloads / 37 terms, clean install Edge+Chrome 45 / 2 / 8, all identical. Firefox has only synthetic-test coverage (no Firefox profile in the images). Triage: group "Web activity", Medium for browser-warned downloads, Info for downloaded programs and scripts. Not read: cookies, saved logins, form history, cache, deleted history rows.
- Beta 7 installer built: `installer\Output\HFS-Setup-0.1.0-beta7.exe` (22.3 MB, SHA-256 04E867C5E2C6DDE34EA113A50CB2E73038418847A68EB72E6CA49CFAF109755D). The user wrote "V 8" but beta 7 was never built, so it is numbered beta 7. Not run on this machine (real AppId).

## Step 6 done (2026-11-04): $STANDARD_INFORMATION vs $FILE_NAME times

- `FileSystem::name_times()` (NTFS only) returns both raw FILETIME sets per base record; `hfs-case/src/timestomp.rs` judges them; triage writes `52-timestamp-candidates.csv` and Medium findings (File activity) for **Strong** candidates only.
- Rules: SI created more than 2 s earlier than the name's creation = set back; with no fractional second in SI created and modified while the name's time has one = **Strong**; set back alone = **Weak**. Strong-looking files created in the same second (3 or more) are **Batch** (installers and extractions write many at once; MSI/CAB times are whole seconds). CSV: all strong and batch rows, the first 5,000 weak (`HFS_TRIAGE_WEAK_ROWS` overrides).
- **Validated against MFTECmd** (user's copy, `$MFT` of the clean install, 277,992 records): strong-sign records 290 = 290 and class agreement on every common record; set-back records: ours 94,057 are all in MFTECmd's 97,208. The 3,151 extra are hard-linked files: MFTECmd tests every name of a record, HFS tests the file's main (Win32 preferred) name, which is the right one for a hard link created later.
- First version flagged 290 "strong" on the clean install, all installer output (VMware Tools, Windows Update downloads); the batch rule removed them (0 strong left). Tuned on one image: treat Strong as rare and Batch as worth a glance when it sits in an odd place. Not seen on a real timestomped file yet (no sample); unit tests cover the rules.
- Not done: SI vs FN for the other three times, directory records' $I30 times, USN cross-check.

## Step 7 done (2026-11-04): SAM password and lockout policy

- `regviews::sam_policy` (category "Password policy", one row per SAM) decodes `SAM\Domains\Account` value F: max/min password age (0x18/0x20), force logoff (0x28), lockout duration and window (0x30/0x38), flags (0x4C), minimum length, history and lockout threshold (0x50/0x52/0x54). It appears in the Artifacts tab and in the triage "System and registry" CSVs (the "not yet" line is gone).
- Checked on the two real SAM hives: clean 2026 install = max age 42 days, no minimum, length 0, **lockout 10 attempts / 10 minutes / 10-minute window, administrator lockout on** (the new Windows 11 defaults; `net accounts` on this Windows 11 host shows the same 42/0/0/None/10/10/10 values); the 2019 laptop = 42 days, lockout 0 / 30 / 30 (the old defaults). The layout is the commonly documented one; no second parser was run on the same hive (no tool with SAM policy output was available), so the fields that happen to be defaults (min age, history, flags) are the weakest evidence.
- Not done: per-account password-change/lockout state beyond the existing accounts view, domain policies (not in SAM), a triage finding for weak policy (deliberately left out as noise).

## Step 8 done (2026-11-04): Prefetch and Amcache compared with the user's own PECmd and AmcacheParser

- **Prefetch** (clean install, 182 .pf files exported with `hfs case export`, PECmd `-d`): run count and every run time (up to 8) equal on **182/182**; version agrees (all Win10/11, v30); path hash and volume serial agree once PECmd's dropped leading zeros are accounted for (PECmd prints `90AEBE5`, `CEC3854`; HFS `090AEBE5`, `0CEC-3854`); volume creation time equal. Comparison script pattern: scratchpad `cmp_pf.ps1` (PECmd CSV vs the triage `19-artifacts-prefetch.csv`).
- **Amcache** (clean install hive with its LOG1 replayed by both tools): file entries 117 of 118 match on SHA-1, ProgramId, binary type, link date, key write time, **Size and USN**; the 118th has no path (HFS skips pathless entries; AmcacheParser lists it empty). 40 of 40 program entries match by name. `IsOsComponent`: when the value is absent AmcacheParser says False, HFS leaves "Windows component" empty (30 entries).
- **Bug found by the comparison and fixed:** Amcache `Size` and `USN` are REG_QWORD in real hives but were read as text, giving garbage characters in the Artifacts rows; now decimal numbers (`regviews::num`). Rows made before this fix need the artifacts read again (Process > Windows triage > "reading artifacts and events again", or `hfs case artifacts`).
- The user's `AmcacheParser.exe` is in `_work/eztools/AmcacheParser`; run with `-i` to get the associated file entries too.

## Step 9 done (2026-11-04): Internet History (all browsers, by user), stand-alone and in triage

- **Stand-alone:** `hfs-case/src/history.rs` (`collect`, `by_user`), `hfs case history CASE [--evidence N --part N]` (summary per user and browser), `hfs case history-show CASE [--user U --browser B --type visits|downloads|searches --text T --limit N --csv]`, GUI **Process > Windows triage > Internet history (browsers)** (`Job::History`) and the new tab **Analysis > Internet History** (`ArtifactsUi::new_web`: same table, bookmarks, Timeline and Go-to-file as Artifacts, with User / Browser / Type drop-downs and web column names; hook `HFS_GUI_TAB=history`, job hook `HFS_GUI_JOB=history|ev|part`). Only the three web categories are replaced, the rest of the artifacts stay.
- **In triage:** `70-internet-history-by-user.csv` (user, browser, visits, downloads, searches, first and last seen) and one file per user and browser, `71-history-USER-BROWSER.csv` (Visit/Download/Search rows). Clean install: admin / Chrome 8+1+2, Edge 37+1+6, Internet Explorer 10; laptop: AntiRenzik / Chrome 371+14+37, Edge (legacy) 11, Internet Explorer 50.
- **Internet Explorer and legacy Edge:** new ESE reader `hfs-analyze/src/ese.rs` (header, page tree, catalog, fixed/variable/tagged columns, multi-values, 7-bit and LZXPRESS compression, long values with 4- or 8-byte ids; `hfs ese tables|json FILE`) and `hfs-case/src/ie.rs` (`WebCacheV01.dat` containers `History`, `MSHist01...`, `iedownload`). **Validated against `dissect.esedb`** (`_work/pytools_esedb`): both real databases (clean install 16 MB, laptop 37 MB, 32 KB pages) agree on every table, column and value, 181,897 cells, 0 differences (the first run found one bug: Windows 10/11 databases use 8-byte long-value ids); the history row counts (laptop IE 50 / legacy Edge 11, clean IE 10) equal an independent count from the dissect dump. Scripts and both databases: `_work/webcache_corpus` (`esedump.py`, `esecmp.py`, `iecount.py`).
- **Not done:** transaction-log replay (a dirty database may lack its newest entries; said in the notes), 4 KB / 8 KB page databases (Windows 7/8/early 10) are untested (the code handles the small-page layout but no sample existed), the IE cache (`Content`), cookies and DOMStore containers, Safari (out of scope). The reader can also open SRUDB.dat, Windows.edb and NTDS.dit (not wired up).

## Step 10 done (2026-11-05): cloud storage (OneDrive, Dropbox, Google Drive), source only

- Category **"Cloud storage"** (Artifacts tab, triage group "Cloud storage", CSV `1x-artifacts-cloud-storage.csv`). Registry side: `hfs-analyze/src/regcloud.rs` (OneDrive client version/sync folder/accounts with e-mail, tenant, device id, mounted libraries; presence of Dropbox and Google Drive keys). File side: `hfs-case/src/cloud.rs` (OneDrive `global.ini` cid, OneDrive sync-folder summary, client log date range from the file names; Dropbox `info.json` + sync-folder summary, `filecache.dbx` listed as encrypted; Google DriveFS `metadata_sqlite_db` item list; Backup and Sync `sync_config.db` / `snapshot.db`). Runs in `artifacts::collect` on every volume. Triage finding (Info) only for a signed-in account or a sync folder that holds files.
- **Real data:** both images have OneDrive installed and **nobody signed in** (Accounts\Personal has no UserEmail, `global.ini` cid empty, sync folder holds only desktop.ini). The rows say so for the laptop (client 19.174.0902.0013, logs 2019-10-29..2019-11-12) and the clean install (21.220.1024.0005, logs 2026-10-13); log dates agree with the registry `UpdateRingSettingsLastSuccess` day numbers (18212 / 20739). Corpus: `_work/cloud_corpus`.
- **Not verified on real data:** Dropbox and Google Drive/Backup and Sync readers follow published layouts and are tested only on hand-made files (no sample exists); each of their rows says so. Not read: OneDrive ODL logs (binary, need the obfuscation map), the OneDrive `.dat` sync database, Dropbox `filecache.dbx` (DPAPI-encrypted). Next: `$LogFile`, Firefox on a real profile, cookies/logins.

## Step 11 done (2026-11-05): $LogFile (NTFS transaction log), source only

- **Reader** `hfs-analyze/src/logfile.rs`: restart page, log pages with fix-ups, LFS records (found by the rule "the file offset inside the LSN equals where the header sits", so no state is needed to resynchronise), multi-page records, NTFS log-record decode (operation codes, redo/undo data, target), MFT record and `$FILE_NAME` decode. **Interpretation** `hfs-case/src/ntfslog.rs` -> Artifacts category **"NTFS log"** (triage group "File system metadata"): file record created / freed, name added to / removed from folder, alternate data stream, reparse point and `$EFS` attributes created / removed, and **USN records held in the log** (decoded with the existing `hfs_fs::usn` parser). `hfs logfile FILE [--events|--usn|--records|--list N]` for an exported `$LogFile`.
- **Geometry:** record number = (target VCN x cluster size + cluster index x 512) / record size (cluster index counts 512-byte units; found by comparing with the record number inside new file records), cluster/record size from `$Boot`.
- **Real data:** laptop log 306,621 records (22,764 events), clean install 393,525 records; no record was cut off. **Validation:** (1) 1,920 USN records found in the laptop's log equal the case's change-journal record for the same USN in every field (file ref, parent, time, reason, name), 0 different; the other 5,003 in the journal's range fall in the 512 KB gaps the (skeleton) image's journal has (0 unexplained); 4,597 more come after the journal's end. (2) New file records vs the file listing (same record and sequence): creation time equal 949 of 972 laptop, 1,152 of 1,188 clean; names differing are renames, 148 of 156 (laptop) and 438 of 460 (clean) are followed by a log event naming the file as the listing does. (3) The laptop's clock jumps back one hour inside the log (21:07 -> 20:07 on 2019-11-12), visible in USN records.
- **Limits, said in the rows:** the log has no time stamps; a row gets a time only from the record itself (new file record's creation time, a USN record) or, marked "approximate", from two neighbouring USN records at most 2 minutes apart. A freed record's name is what the log saw earlier or a deleted listing entry; a record reused since may show a different file now (the row says so). `UpdateFileName*` operations (53k, last-access/size updates of index entries) are not turned into rows: they carry no name. `$LogFile` covers minutes to hours (about 8-12 min per 100k events here), not the machine's history.
- **Triage:** CSV `1x-artifacts-ntfs-log.csv`; findings: alternate data stream created (Medium, not Zone.Identifier / WofCompressedData / NTFS internals), EFS attribute (Info), "the log holds N journal records the loaded journal does not" (Info). Real find on the laptop: `$R...zip` and `.jpg` with Zone.Identifier streams in the Recycle Bin at 20:19 and 21:06 on 2019-11-12 (downloaded files, then deleted).
- Not done: undo/redo transaction grouping into "actions", `$MFT` resident-data changes (SI time updates), `$LogFile` carving from unallocated space, restart-area client tables, non-4 KB geometry (code uses `$Boot`, only 4096/1024 seen).

## Step 12: Firefox on a real profile (VM test, 2026-11-05)

Source: a Windows 10 VM (`Windows 10 x64-000001.vmdk` with its parent), Firefox 159.0.1 installed by the user `rjpear`
(there is no `nora` account on this disk; the Firefox profile `2pwe7uec.default-release` is under `rjpear`; the second
profile `9nalkp9x.default` is empty). Firefox was closed before shutdown, so `places.sqlite-wal` is empty.

- Visits: 54 read, 54 in `moz_historyvisits` by sqlite3 (visit types 1/2/5/6 = link, typed, redirects).
- Bookmarks: now read (`Web bookmark`): 4 built-in (marked as added by Firefox) + 4 the user made (weather search,
  Fox News, eBay in "TEST FOLDER", HiBid), with folder path. Matches sqlite3.
- Search-bar history and form entries: now read from `formhistory.sqlite` (4 searches -> `Web search`; other fields -> `Web form entry`).
- Cookies: now read from `cookies.sqlite` (374, matches sqlite3): site, name, set, last sent, expiry, secure, private window. Values are not read.
- Saved logins: `logins.db` (`loginsL`) is read; this profile has none (the test did not save a password), so that reader is tested only on synthetic data.
- Downloads: none in Firefox; the three downloads on this machine were made with Edge (shown as Edge rows, matching `Zone.Identifier`).
  The Firefox downloads reader (annotations) is therefore still untested on a real profile.
- Not read yet: `sessionstore.jsonlz4` (open tabs), `logins.json` of older profiles, permissions, `moz_places` rows with no visits.

## Case-type-aware triage (2026-11-20, source only; the Triage Wizard that asks for the type is not built yet)

Request: the investigator says (or HFS suggests) what kind of matter this is, for example software piracy or email harassment, and triage
looks harder at the evidence typical of it. Chosen by a fixed list (rigid for now). Code: `hfs-case/src/casetype.rs`, wired into `triage.rs`.

**Rule that never changes: a case type adds and re-orders, it never hides.** Every finding a General run gives is still in the output.
- Types: `software-piracy`, `email-harassment`; none chosen = General. Several may be chosen. Stored in the case (`meta` key `case_types`);
  changes are audit-logged (`case-type`). `Options.case_types` overrides for one run (`--case-type LIST|general` on the command line).
- **Indicators** are a data table (`INDICATORS`, list version 1): each says what to look for (file names or paths, or artifact rows), a severity, a
  weight for suggestions, and an ignore list (Windows' own files such as `ssh-keygen` and ActivatorPolicy manifests are never counted).
  Patterns are lowercase pieces; a leading `$` means "ends with" and `^` means "starts a word" (so `^tor.exe` does not match `...evaluator.exe`).
  One pass over the file listing and one over the artifacts, whatever the number of indicators (about 5 s on the 156,000-file laptop volume).
- **Triage output with a type**: one extra finding per indicator that matched (area "Piracy indicators" / "Email indicators", "Where to look" starts
  with "Case type", detail lists up to 5 examples); `01-findings.csv` gains a trailing **Relevance** column (Targeted / General) and lists targeted rows
  first within each severity; **`01-findings-general-order.csv`** holds the same rows in General order; `run.json` records `case_types`,
  `case_type_profile_version` and `targeted_findings`; the summary note and the audit log say which type and list version were used.
  With no type chosen the files are exactly as before (no Relevance column).
- **Suggestion** (`casetype::suggest`, `hfs case type CASE suggest`): scans for every type and reports the types the contents point to. A type is
  "suggested" when the weights found add up to 3 and there is one strong indicator (weight 3) or two different moderate ones; otherwise it is only
  "possible". The examiner decides; nothing is applied automatically.
- Command line: `hfs case type CASE [show | list | set LIST | suggest [--evidence N --part N]]`, `hfs case triage CASE --case-type LIST|general`.

**Checked on real data** (the AntiRenzik training case; a copy of `_work/demo.hfscase`, laptop NTFS volume):
- General run 34 findings; run with both types 39: the 34 are all still there (compared row by row), the 5 extra are all Targeted, targeted rows come
  first within each severity, and the general-order copy equals the General run's order.
- Real data found three false positives that synthetic tests could not: `ssh-keygen.exe` and "ActivatorPolicy" manifests in the Windows component
  store (11 files) made the case look like piracy; the same mailbox counted twice; `...evaluator.exe` matched `tor.exe`. Fixed with the ignore list,
  the stricter suggestion rule and the word-start pattern; each has a unit test. Result: the ransomware training image is "possible: email
  harassment" (a Takeout mailbox, Gmail and Twitter visits, one Tor search), not "suggested", and not piracy.
- 7 unit tests (names, patterns, list well-formedness, scan, suggestion, meta + audit log, relevance); the whole `hfs-case` suite passes (122, 3 ignored).

**Not done**
- GUI Findings view, jump from a finding to the evidence row and bookmarking a finding (they need a link target on each finding).
- More types (the owner decides which); the indicator lists are first drafts to be tuned on real images.
- The report does not yet print the case type (only the audit log, `run.json` and the summary do).

## Triage Wizard (2026-11-20, source only)

Process > Windows triage > **Triage Wizard...** (`hfs-gui/src/triage_wizard_ui.rs`; the one-click Triage entries are unchanged and use the case type stored in the case).
The word "Pathway" is not used in HFS: this is a wizard.
- **Step 1, Case type:** bubbles for General (not sure) and each type; several types may be chosen, General clears the choice; the types already stored in
  the case are preselected. A line under the bubbles describes each type. **What HFS sees in this volume** is filled in by a background look at the volume
  (own database connection, so the window stays responsive; "Look again" repeats it; it waits when a job is running): each type that points to something is
  shown as *Suggested* (green) or *Possible*, with the reasons (what was found, a count and an example) and a **Choose** button. It says plainly that HFS only
  suggests, from names and artifacts, and that none of it is a conclusion.
- **Step 2, Check and run:** states the case type and what triage will do (including "keep every general finding, and also save them in general order"), a
  checkbox to read the artifacts and events again, **Run triage** (disabled while a job runs). Running starts the normal triage job and the GUI then opens the
  findings sheet in Tool Results; the status line says how many findings were targeted.
- **Kept and logged:** Run stores the chosen types in the case (audit entry `case-type` when they change) and writes an audit entry `case-type-suggestion`
  with what HFS saw (each type, suggested or possible, with its score) and what the examiner chose, plus the indicator list version. Then `triage-start` /
  `triage` as before, the latter naming the case type and the number of targeted findings.
- Screenshot hooks: `HFS_GUI_WIZARD="evidence|partition|step"` opens the wizard (step 1 or 2); `HFS_GUI_JOB="triagewz|evidence|partition|types"` runs exactly what the Run button starts.
- Checked on the AntiRenzik training case (a copy): step 1 for the laptop volume shows "Possible: Email harassment" with its two reasons (same as the command
  line); step 2 preselects a stored type; the Run job changed the stored type from General to both types, wrote the two audit entries, produced the same 39
  findings as the command-line run, the audit log verified intact, and the GUI opened the findings sheet with the targeted rows first within Medium.
- Not done: clicking through the wizard by hand (the hooks drive the same code, the buttons were not clicked); Full Examination as a second built-in
  wizard preset; the wizard asking at the start of a case rather than from the menu; a way to add case types (the lists are in `casetype.rs`).

## Jump from a finding to the evidence (T1, 2026-11-21)

- Every finding now carries a link target, written as four trailing columns of `01-findings.csv` (after Relevance when present): `Target kind` (event, artifact, file or empty), `Target id` (events.id / artifacts.id), `Volume`, `Target path` (files, path inside the volume). Old readers ignore them. Findings that sum up many rows (change-journal bursts, the "not scanned" notes, case-type indicator hits, $LogFile summaries) have no row and keep only their "Where to look" label.
- GUI: open the findings sheet in Tool Results (it opens there after a triage). Select a row and press **Go to evidence**, or double-click the row, or right-click > Go to evidence. Event rows open the Events tab, artifact rows the Artifacts tab (own category, filters cleared), file rows the File System tab at the file. The row is selected and scrolled into view. Rows with no stored row open the nearest list from the label (Events, Artifacts category, Change Journal, File System). Old findings sheets without the columns still use the label.
- **Bookmark finding** already works from the same sheet (Bookmark button saves the row as a Tool results bookmark and it flows into the report); a bookmark that jumps back to the stored row is not built.
- Checked on the AntiRenzik training case (a copy): 30 targets (19 artifact, 6 event, 5 file) all resolve to the right stored row or file. Tests: `triage::tests` (target kept when findings collapse, path form, column names) and `results_ui::tests` (reading the target back). Buttons not yet clicked by hand; no installer built.

## Findings view (2026-11-21)

- A findings sheet (`01-findings.csv`, and the general-order copy) opened in Tool Results is drawn as a Findings view: severity colors, a bar with High / Medium / Info check boxes showing their counts, an Area pick list, a words-in-the-finding box, "Targeted only" (when the run had a case type) and Reset. The bar only filters the view (it sets the table's own column filters, which still work and can be cleared); nothing is removed from the sheet or the file, and "Targeted only" is a view filter, not a hiding of evidence. Go to evidence works on the filtered rows as before.
- Test: `results_ui::tests` (filters pick the right rows, counts, sheet detection). Not clicked by hand; no installer built.
