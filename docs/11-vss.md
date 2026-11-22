# Volume Shadow Copies (VSS)

Status (2026-11-06, source only, no installer yet): **reader, case integration, comparison and GUI controls done**; validated against Windows' own view of two real volumes (3 snapshots; then 6 snapshots with heavy random writes and middle deletions). Forwarder and overlay records did NOT occur in either image, so those two paths are written but unexercised.

## What it does
- `hfs-volume/src/vss.rs`: reads the VSS structures inside an NTFS volume (header at 0x1E00, catalog, per-snapshot store header, block descriptor list, bitmap) and gives `VssSnapshot`, an `ImageSource` showing the volume as it was at snapshot time. The NTFS reader, scan, carving, artifacts, hashing all work on it unchanged.
- Snapshots are listed as volumes of their own: index `1000 + parent*100 + n` (n = 0 oldest), kind "Shadow copy", label "Shadow copy of 0, 2026-11-06 20:54:41 UTC". `Partition.snapshot` carries the parent, position, creation time and the shadow copy GUID.
- **Opt in**: adding an image registers the snapshot volumes but does not load their file listings (each costs a whole volume). Load one from the Evidence tab ("Load file listing"), or `hfs case vss CASE --load 1000`. For an older case: Evidence tab "Find shadow copies" or `hfs case vss CASE` (registers any missing).
- **Compare** two loaded volumes of one evidence item (snapshot vs snapshot, snapshot vs live): Deleted / Created / Modified (size or SHA-256 differ) / Touched (modified time only) / Moved (same MFT record+sequence, new path). Written as a Tool Results run (`...HFS-ShadowCompare-<ev>-p<a>-p<b>`: summary + all changes + one CSV per kind). `$` metafiles and Windows' own snapshot storage (`System Volume Information`) are left out. Hash both volumes first to tell changed contents from changed times. CLI: `hfs case vss CASE --from 1000 --to 0 [--csv | --results]`.
- Probe tools: `hfs vss list|ls|dump|explain IMAGE ...` (catalog, list a folder of a snapshot, write a snapshot out raw, block-resolution statistics).

## How a block is resolved (16 KiB blocks, snapshot k, 0 = oldest)
1. Block free in snapshot k's bitmap and no descriptor of its own: **zeros** (Windows keeps no copy of free blocks, so anything there now was not part of the snapshot).
2. Descriptor in store k: normal = old data at its `store_offset` in the volume's diff area; forwarder = the block is found via `relative_offset` (through the next newer snapshot, or the volume for the newest); overlay = 512-byte sectors patched in from `store_offset` according to the 32-bit bitmap.
3. No descriptor: the same block of the next newer snapshot (the block did not change in between), finally the live volume.
Descriptor merging (reverse map of forwarders, overlay chaining) follows libvshadow's documented behaviour.

## Validation
- Real volume made by `_work/make_vss_test.ps1` (elevated): 600 MB NTFS VHD, 3 shadow copies, changes between and after. Windows' raw dump of each snapshot taken at creation (`_work/vss/truth_N.raw`) and per-file SHA-256 manifests.
  - Catalog: 3 snapshots, creation times and shadow copy IDs equal Windows'.
  - Every block that is in use at snapshot time is byte-identical to Windows' view, except the catalog block (Windows hides its own metadata): `hfs-volume/tests/vss.rs` (skips if the image is not generated).
  - File level: every file of each snapshot read through the NTFS reader: 226/227/276 identical SHA-256 to Windows (0 different, 0 missing); live volume 248/248.
  - Blocks free at snapshot time differ from Windows' dump only because Windows shows the live data there (the truth dump was taken while live = snapshot); not recoverable later, hence zeros.
- Compare checked against the known script changes (50 deleted docs, 20 moved by folder rename, 30 deleted after snapshot 3, ...); unit test `compare_finds_created_deleted_modified_touched_and_moved_files`.
- Oracle for later: `dissect.volume.vss` in `_work/pytools_vss` (its own code says WIP; reads the same structures).

## Not tested yet / open
- **Forwarder and overlay descriptors**: absent in the first test image (only "own copy" and "newer snapshot" occurred). `_work/make_vss_test2.ps1` makes 6 snapshots with random in-place and sector-sized writes and deletes snapshots 2 and 5; run it elevated, then compare like test 1 (snapshots 1, 3, 4, 6 remain).
- Real-world images with long-lived snapshots (System Restore points on Windows 7/10) have not been available; the two Windows 7 delta disks in `E:\Virtual Machines\Windows 7 x64 JBadguy` carry the header but an empty catalog.
- Snapshots of volumes whose stores use larger/other structures (very old Vista) untested.
- Carved-file "image offset" columns inside a snapshot are offsets in the snapshot volume, not in the disk.
- Not built: browse-file-across-versions ("all versions of this file"), registry hives/artifacts compared across snapshots, GUI Process-menu entries, per-snapshot triage shortcut, hashing a snapshot from the GUI is the ordinary Scan on the snapshot volume.
- Previous Versions UI idea (right-click a file > versions in shadow copies) would be a natural next step.

## Test 2 result (2026-11-06)
`_work/make_vss_test2.ps1`: 800 MB volume, 6 snapshots with 150 random 4-64 KB and 400 random 512-byte writes per big file between them, then `vssadmin delete shadows` of #2 and #5. Windows' own list afterwards: #3, #4, #6 (#1 had been evicted too). The catalog still held #3, #4, #5, #6: **the deleted snapshot #5's remnant reads back byte-identical to Windows' dump taken before it was deleted**, so a deleted restore point is recoverable until its diff data is overwritten (worth telling the examiner: a store HFS lists may no longer exist in Windows). All four stores: every in-use block identical (`heavily_changed_volume_with_deleted_snapshots`), files 304/305/306/307 identical SHA-256, live volume 308/308. Block statistics: only "own copy" and "newer snapshot" resolutions occurred, plus 2-4 own-copy descriptors in blocks the bitmap calls free (the descriptor wins; handled). Still unexercised: forwarder, overlay (they probably need longer-lived snapshots or snapshots on a system volume with heavy metadata churn).
- Idea: mark in the volume label which stores Windows no longer lists (cannot be known from the volume alone; the catalog keeps remnants).
