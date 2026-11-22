# hfs for Python

Scripting for the hfs forensic engine, in Python. It replaces Forensic Explorer's Pascal scripts: open a case,
query it, read file contents straight out of the evidence image, and record results back into the case.

```python
import hfs

case = hfs.open("demo.hfscase")

for f in case.files(evidence=2, path_prefix="Users/", ext=["docx", "pdf"], deleted=False):
    data = f.read(max_bytes=1_000_000)           # bytes, read from the image
    if b"confidential" in data.lower():
        case.bookmark("mentions 'confidential'", file=f, folder="Review")

case.save_table("my_results", [{"path": "a.txt", "score": 3}])   # query it later: SELECT * FROM x_my_results
```

Evidence is never written to. The case file changes only through `add_image`, `set_timezone`, `reload`, `scan`,
`carve`, `load_journal`, `bookmark`, `save_table` and `log`. Times are timezone-aware UTC `datetime`s. FAT times carry no
zone (they are the device's wall clock): they are read in the evidence item's time zone, UTC unless set with
`set_timezone(evidence, "America/New_York")` or `add_image(..., tz=...)`. The zone name is in
`case.evidence()[i]["tz"]`; in SQL, `hfs_local_time(unix_seconds, zone)` gives the wall clock in a zone.

## Install and test

Needs Python 3.10 or newer and a Rust toolchain. The extension uses the stable ABI, so one build serves every
Python from 3.10 on.

```
python -m venv .venv
.venv\Scripts\python -m pip install maturin pytest
cd crates\hfs-py
maturin develop --release        # builds the extension and installs `hfs` into the venv
python -m pytest tests -q
```

`maturin build --release` makes a wheel instead. The tests build a small FAT16 image in Python, so they need no
evidence. Two more tests use real images and skip themselves if these are missing (override the paths with
`HFS_TEST_CARD` and `HFS_TEST_DEMO_CASE`).

## Running scripts

```
python -m hfs run SCRIPT.py --case CASE [args...]
```

The script runs as `__main__` with `hfs` imported, `case` set to the opened case (`None` without `--case`) and
`args` holding the remaining arguments. `HfsError`s are reported as a one-line message; other exceptions show
their traceback. `python -m hfs info CASE` prints a summary.

The package ships four example scripts (`hfs.examples_dir()`; `python -m hfs examples DEST` copies them into a folder) to start from:

| Script | What it does |
|---|---|
| `downloads.py` | reads every `Zone.Identifier` stream and tabulates where downloaded files came from |
| `timeline.py NAME_PATTERN [EVIDENCE]` | a file's change-journal history, with moves called out |
| `find_text.py REGEX [PATH_PREFIX] [EVIDENCE]` | regex search of text-like files, including deleted ones |
| `duplicates.py [MIN_SIZE [EVIDENCE_IDS]]` | the same content on more than one evidence item |

## Scripts inside the program

The desktop program has a **Scripts** menu (Scripts window...) for running your own scripts against the open case, the way
Forensic Explorer runs Pascal scripts. A script is an ordinary `.py` file; the window lists the files in the scripts folder
(`%APPDATA%\hfs\scripts`, or the folder named by the `HFS_SCRIPTS` environment variable), and Run starts the selected one.

- It runs in its own Python process (`python -m hfs run SCRIPT --case CASE ARGS`), so a bug in it cannot take the program down,
  and **Stop** ends it. Output (and errors) appear live in the window.
- `hfs`, `case` (the open case) and `args` (the text typed in the Arguments box, split on spaces) are ready to use.
- `hfs.context()` says what you were looking at when you pressed Run: `ctx.evidence`, `ctx.part`, `ctx.volume`,
  `ctx.folder`, `ctx.selected` (the selected file or folder path); `ctx.open()` opens the case and
  `ctx.selected_file(case)` gives the selected `File`. Select a folder in File System first and a script can work on
  just that folder.
- Results can go to the console (`print`), to the case (`case.save_table`, `case.bookmark`, `case.log`; tables appear
  in the SQL tab as `x_<name>`), or to disk (`case.export`).
- Each run is recorded in the case's audit log (`script-start` with the script's path and SHA-256 and its arguments, then
  `script-end` with how it ended), so a result can be tied to the exact code that produced it. Other jobs wait while a script runs.
- The program finds a Python that can `import hfs`: your choice (Choose python.exe...), `HFS_PYTHON`, a `.venv` next to the
  program, then `py -3` and `python`. **New script...** writes a commented starting point; **Add the example scripts** copies the four examples.

## The script library

`python -m hfs library` lists 22 ready-made scripts (File System, Search, Bookmarks, Hashing, Timeline, Photos, Windows
Artifacts, Internet); they are in the Scripts window under "Library", and `python -m hfs library DEST` copies them to a folder you can
edit. They were written from scratch to do the same jobs as common Forensic Explorer stock scripts (see
`docs/04-script-library.md`). Run one with `python -m hfs run SCRIPT.py --case CASE [options]`; `-h` lists its options. All
accept `--evidence`, `--part`, `--folder` (default: what you were looking at in the program), `--csv`, `--limit`, `--table`.
`hfs.kit` is the helper they share (`kit.Run`: scope, arguments, `report()` that prints, saves `x_<name>` in the case and writes
CSV; also `bookmark_all`, `looks_text`, `decode_text`) and is there for your own scripts too.

## The case API

| `hfs.` | |
|---|---|
| `open(path)` / `create(path, name, examiner)` | open an existing case / make a new one (refuses to overwrite) |
| `hash_bytes(data)` | `{md5, sha1, sha256, entropy, size}` |
| `classify(data, name)` | file-type check against an extension: `{status, type, expected, entropy, ...}` |
| `Evidence(path)`, `Volume` | lower-level access to an image without a case (below) |
| `to_datetime(unix_seconds)` | aware UTC datetime |
| `progress_printer()` | a ready-made `progress=` callback |
| `HfsError` | engine errors (I/O problems arrive as `OSError`) |

**`Case`**

| Method | |
|---|---|
| `summary()`, `evidence()`, `volumes(evidence)` | what the case holds |
| `files(evidence, part, *, path_like, path_prefix, name_like, name_regex, ext, deleted, dirs, min_size, max_size, modified_after, modified_before, status, md5, hashed, order_by, limit)` | `File`s, filtered. `path_like`/`name_like` are SQL `LIKE` patterns (`_` is a wildcard); `path_prefix` is a plain case-insensitive prefix; `name_regex` ignores case; `order_by` takes `id`, `path`, `name`, `size`, `modified`, with a leading `-` for descending |
| `file(path, evidence, part)` | one file by exact path (case-insensitive) or `None` |
| `read(file, max_bytes, stream)` / `File.read(...)` | contents from the image; `stream` names an NTFS alternate data stream |
| `journal(evidence, part, *, name_like, reason, since, until, limit)` | `UsnEvent`s from the change journal |
| `sql(query, *params)`, `scalar(query, *params)` | read-only queries; `?` placeholders; rows are `Row`s |
| `volume(evidence, part)` | the mounted file system (cached) |
| `bookmark(comment, *, file, path, evidence, part, folder)`, `bookmarks()` | bookmarks |
| `save_table(name, rows, columns)` | results as the table `x_<name>`, replacing it |
| `log(message)`, `recent_log(n)` | the audit trail |
| `add_image(path, label, verify, progress, tz)` | add an image and load its file listings (`tz`: IANA zone name for its FAT times) |
| `learn_signature(samples, name, ext)`, `test_signature(sig, samples)`, `signatures()`, `save_signature(sig)`, `remove_signature(name)` (module functions) | teach the carver a kind of file it does not know: learn a header and an end rule from sample files (returns the proposal, notes and a test on each sample), keep it in the signature library, then carve with `case.carve(custom=[name], builtin=False)` |
| `entropy(data_or_path)` (module function) | does this look encrypted? Entropy, chi-square p-value, serial correlation, Monte Carlo pi, per-block entropy and a verdict (`encrypted` meaning *possible* encryption, `not-uniform`, `known-format`, `structured`, `blank`, `too-small`) with a confidence and notes; a path is read in pieces. Well-compressed data without a header looks the same as encrypted data, so it points, it does not prove |
| `context()` (module function) | the case and the examiner's selection when the program started this script |
| `entropy_files(evidence, part, paths, *, deleted, min_size, threads, progress)`, `entropy_volume(evidence, part, sample_mib, progress)`, `entropy_results(evidence, part, verdict)` | entropy-test files of a volume (the named paths, or those the hash scan found with entropy of 7.5 or more) or a whole partition's raw bytes (how an encrypted partition shows), stored in the case; read the results back, most suspicious first |
| `export(evidence, paths, dest, part, *, deleted, streams, full_paths, progress)` | copy files and folders of a volume to a folder, hashing as it copies; never overwrites; writes `export-manifest-<time>.csv` (MD5, SHA-1, SHA-256, status per item); audit-logged |
| `verify_log()` | check the audit log's hash chain: `{intact, rows, head, broken_at}`; note `head` outside the case file |
| `carve_types()` (module function) | the kinds of file `carve(types=...)` accepts: (key, label, group) |
| `carve(evidence, part, *, raw, align, types, known, out, progress, append)` | find files in unallocated space (or the whole partition with `raw=True`) from their content; each is sized from its own structure, so it is whole or not reported; stored in the `carved` table, replacing that volume's earlier results; `out` saves the files as `<offset>.<ext>`; returns a report dict |
| `carved(evidence, part)` | the carved files as rows: evidence, partition, offset in the volume, length, ext, kind, md5, sha1, sha256, entropy, known |
| `set_timezone(evidence, zone)` | set an evidence item's time zone and re-read its FAT times in it; returns the number of files re-read |
| `verify(evidence, progress)`, `reload(evidence, part)`, `scan(evidence, part, *, deleted, streams, max_size_mb, threads, known, progress)`, `load_journal(evidence, part)` | processing steps; each returns a report dict |

A `File` has `id, evidence_id, partition, record, seq, parent, name, path, is_dir, deleted, size, created,
modified, accessed, mft_modified` and, once scanned, `md5, sha1, sha256, status, sig_type, entropy, known`. It
also has `extension`, `read()` and `streams()`.

A `Row` can be indexed (`row[0]`), read by column name (`row["size"]`, `row.size`), turned into a dict
(`row.as_dict()`), and unpacked like a tuple.

**Reading an image directly**

```python
ev = hfs.Evidence(r"E:\images\laptop.e01")
ev.partitions()                       # list of dicts: index, start_lba, sectors, fs, ...
vol = ev.mount(3)                     # a Volume
rows = vol.entries()                  # every file and folder (dicts), including deleted ones
data = vol.read(rows[0]["record"])    # contents; vol.read(record, stream="Zone.Identifier") for an NTFS stream
vol.stat(record)                      # NTFS: attributes, reparse tag, WOF details
vol.usn()                             # NTFS: the change journal with parent folders resolved
```

## Behaviour worth knowing

- Long operations (`add_image`, `verify`, `scan`, `reload`, `load_journal`, reading files) release the GIL, so other
  Python threads keep running. The progress callback is `progress(stage, done, total, note)`; an exception raised
  in it is printed and ignored, and it cannot cancel the operation.
- `Case.sql` runs on its own read-only connection and cannot change the case, whatever the statement. A case
  with a leftover write journal from an interrupted run must be opened once with `hfs.open` (or any
  `hfs case` command) to recover before it can be queried.
- `files()` loads all matching rows at once; filter in SQL (`path_prefix`, `ext`, ...) rather than in Python
  when the case is large. `Volume.entries()` of a 270,000-file volume takes a second or two.
- Re-running `scan` on a volume replaces its earlier results. `reload` drops them (re-scan afterwards);
  bookmarks follow their file by path.
- Paths of deleted NTFS files whose original folder has since been reused show as `<orphan>/name` rather than
  inside an unrelated folder. Journal paths may contain `<#record>` where a folder can no longer be named.
- `Case` is safe to use from several threads (calls are serialised), but it is one writer at a time.

`hfs.parsers` has the readers behind the artifact scripts, for your own use: `prefetch.parse(bytes)`, `lnk.parse(bytes)`, `browser.read(db_bytes, wal_bytes)`.
