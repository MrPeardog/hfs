# Feature spec (from the Forensic Explorer v5 User Guide)

Source: `Forensic Explorer v5 User Guide.en.pdf` (494 pp). Extracted text at `_work/guide/guide.txt`
(page markers `=====PAGE n=====`; PDF page = printed page). Clean-room: behavior only.

## 1. Inputs
**Acquire:** DD/RAW, E01, AFF.
**Analyze (images):** DMG, DD/BIN/RAW, E01/Ex01/L01/Lx01, AFF, FTK E01/AD1, ISO, Macquisition (.00001),
VHD, NUIX MFS, ProDiscover EVE, Safeback v2 (.001), SMART S01, VMDK/VMD, X-Ways CTR.
**File systems:** FAT12/16/32, exFAT, NTFS, HFS, HFS+ (no journal), APFS (no decrypt), EXT2/3/4 (no journal),
ISO9660, UDF. **RAID:** JBOD, RAID0, RAID5 (hardware/software).
Also: logical files/folders added to a case; registry hives; PST; BitLocker (libcaes); Volume Shadow Copies (ch.26).

## 2. Modules (top-level tabs) -> proposed Rust crate / responsibility
| Module (guide ch.) | Function | Notes |
|---|---|---|
| Evidence (10) | Case mgmt: preview/new/open/save/close; add device/image/file/folder; Evidence Processor | task tree w/ parent/child + parallel groups; saved profiles (.txml); time-zone adjust per evidence |
| File System (11) | Folders tree, categories, file list, ribbon toolbar populated by startup script | "Orphaned" folder, carve folders, deleted markers, per-folder counts |
| Artifacts (12) | Browser history, chat, calls, OS records via scripts | script-driven |
| Keyword Search (13) | Sector-level raw search, simple + RegEx, keyword lists | |
| Index Search (14) | dtSearch-based full-text index | replace with Tantivy |
| Email (15) | PST | |
| Registry (16) | Hive viewer, deleted keys, script processing | |
| Bookmarks (17) | Bookmark folders, tagging across modules | |
| Reports (18) | Report tree + editor + templates | |
| Scripts (19) | Editor, console, run threaded/single, params, startup.pas | -> Python |

## 3. Data views (ch.8)
Tree, List, Disk (graphical map, block colour via scripts), Gallery (thumbnails), Hex, Text, Info,
Display (300+ file types), Byte Plot + Character Distribution, Filesystem Record (FAT/NTFS records),
File Metadata, File Extent (sector runs), Permissions. Data inspector in Hex view.

## 4. Working with data (ch.9)
Highlight/check, bookmarks, Open With, expand compound files, export, send-to-module, columns,
multi-sort, flags, filtering (script filters in dropdown), copy rows.

## 5. Processing tasks (ch.10.5, 22-24)
Search known MBRs -> search file systems (parent) -> children: signature analysis, file carve (300+ types).
Also: hashing (MD5/SHA-1/SHA-2; acquisition vs verification hash), hash sets + hash match + Project VIC,
extract metadata (script `File System\Metadata to columns\Extract Metadata.pas`), triage (scripts bookmark results
under `My Bookmarks\Triage\Registry\`), data recovery (FAT/NTFS, orphans), time-zone/DST adjust.
Export to LEF (logical evidence file).

## 6. Scripting contract (ch.19)
- Pascal; scripts in `Documents\Forensic Explorer\{Scripts,Filters,Startup}`; SHA-256 per script shown for authenticity.
- Header tags -> name/author/description columns.
- `startup.pas` runs at launch: hides modules (`ModuleManager.ModuleByName('X').WillShow(false)`), adds toolbar groups/buttons, custom modules.
- Console: `Progress.Log(...)`; in non-Scripts modules output goes to per-module log in the Processes list.
- Libraries: ByteStream, Classes, Common, DataEntry, DataStorage, DataStreams, Graphics, GUI, Math, MetaData, RawRegistry, System, SysUtils
  (stock scripts additionally use Modules, Columns, PropertyList, DIRegEx, NoteEntry, SQLite3, ESE, CasesDefs, Contnrs, Clipbrd).
- Run modes: single-thread, threaded, cancel; script parameters.
See `01-discovery.md` for usage stats.

## 7. Proposed architecture (Rust)
```
msp/
  crates/
    hfs-image      # readers: raw, E01, AFF4, VHD, VMDK, ISO, DMG ... (trait ImageSource: read_at)
    hfs-volume     # MBR/GPT/APM detection, RAID, BitLocker, VSS
    hfs-fs         # FAT/exFAT/NTFS/HFS+/EXT/ISO9660 (trait FileSystem: walk, read, deleted, slack)
    hfs-case       # case DB (SQLite), evidence tree, bookmarks, columns, flags
    hfs-process    # task graph (parent/child/parallel), hashing, sig analysis, carving, metadata
    hfs-search     # raw keyword/regex, index (tantivy)
    hfs-report     # templates -> HTML/PDF
    hfs-py         # PyO3 module `hfs` (scripting API)
    hfs-cli        # headless driver
    hfs-gui        # egui/iced front end (later)
```
Python API mirrors the Pascal units: `hfs.datastore`, `hfs.entry`, `hfs.modules`, `hfs.gui`, `hfs.registry`, `hfs.sqlite`.
Stock `.pas` scripts stay reference only; behaviors are re-implemented in Python.

## 8. Suggested MVP order
1. `hfs-image` (raw + E01) + `hfs-volume` (MBR/GPT) with a CLI `hfs info <image>`.
2. `hfs-fs`: NTFS then FAT, directory walk incl. deleted, `hfs ls`, `hfs cat`.
3. `hfs-process`: hashing + signature analysis; case DB.
4. `hfs-py` bridge with `entry`/`datastore` basics.
5. GUI shell.

## Open questions
- Evidence/case file format: compatible with FE `.hfs` cases or own format? (Own is assumed.)
- GUI toolkit (egui vs iced vs Tauri)?
- Python embedding: PyO3 embedded interpreter vs separate process?
