"""Python scripting for the hfs forensic engine.

Open a case, query it, read file contents straight from the evidence image, and record results::

    import hfs

    case = hfs.open("demo.hfscase")
    for f in case.files(evidence=2, path_like="Users/%/Downloads/%", deleted=False):
        if f.size and f.size < 1_000_000:
            data = f.read()                      # bytes, read from the image
            ...
    case.bookmark("worth a look", path="Users/x/note.txt", evidence=2)
    case.save_table("my_results", [{"path": "a", "score": 3}])

Everything here is read-only with respect to the evidence. The case file itself is changed only by the
methods documented as doing so (`add_image`, `set_timezone`, `scan`, `carve`, `load_journal`, `bookmark`, `save_table`, `log`).
Times are timezone-aware UTC ``datetime`` objects. FAT times carry no zone: they are read as wall-clock times of the
evidence item's time zone (UTC unless set with `set_timezone` or `add_image(tz=...)`), then stored as UTC instants.
"""

from __future__ import annotations

import datetime as _dt
import json as _json
import os as _os
import re as _re
import sys as _sys
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator, Sequence

from . import _native
from ._native import Evidence, HfsError, Volume, carve_types, classify, hash_bytes

__version__ = _native.__version__
__all__ = [
    "Case", "Evidence", "Volume", "File", "UsnEvent", "Row", "HfsError",
    "open", "create", "hash_bytes", "classify", "carve_types", "to_datetime", "progress_printer", "__version__",
    "learn_signature", "test_signature", "signatures", "save_signature", "remove_signature",
    "entropy", "Entropy", "context", "Context", "examples_dir",
]


# ---------------------------------------------------------------------------------------------- your own signatures
def learn_signature(samples: Sequence[str], name: str = "", ext: str = "") -> dict[str, Any]:
    """Work out a carving signature for a kind of file the tool does not know, from sample files.

    Returns {'signature': {...}, 'strength', 'strength_text', 'notes': [...], 'tests': [...]}: the proposed header
    (hex, `??` for a byte that differs between files), where a file ends (a length stored in the header, a footer, a
    fixed size, or "up to the next header"), and what carving each sample with it gives. Nothing is saved: pass
    `result['signature']` (edit it first if you like) to `save_signature`. Several samples of one kind give a tighter
    signature than one. `ext` defaults to the first sample's extension."""
    paths = [str(p) for p in samples]
    if not ext and paths:
        ext = "".join(c for c in paths[0].rsplit(".", 1)[-1].lower() if c.isalnum())[:8] if "." in paths[0] else ""
    return _json.loads(_native.learn_signature(paths, name, ext))


def test_signature(signature: dict[str, Any], samples: Sequence[str]) -> list[dict[str, Any]]:
    """Carve each sample file with only this signature; per sample: size, carved, carved_with_data_after, exact."""
    return _json.loads(_native.test_signature(_json.dumps(signature), [str(p) for p in samples]))


def signatures() -> list[dict[str, Any]]:
    """The saved signatures (kept in `%APPDATA%\\hfs\\signatures.json`, or the file named by HFS_SIGNATURES)."""
    return _json.loads(_native.signature_library())


def save_signature(signature: dict[str, Any]) -> None:
    """Save a signature, replacing a saved one of the same name. Carve with it using `Case.carve(custom=[name])`."""
    _native.save_signature(_json.dumps(signature))


def remove_signature(name: str) -> bool:
    return _native.remove_signature(name)

UTC = _dt.timezone.utc


# ---------------------------------------------------------------------------------------------- entropy test
@dataclass(frozen=True)
class Entropy:
    """Result of `hfs.entropy`: do these bytes look encrypted?

    `entropy` is bits per byte (8 is perfectly uniform), `chi_p` the chi-square p-value against uniform bytes (random
    data gives any value from 0 to 1; compressed data and text give about 0), `serial_correlation` about 0 for random
    data, `random_blocks` of `blocks` whole 64 KiB blocks look random, `profile` is the entropy along the data in up to
    64 parts. `verdict` is one of "encrypted" (possible encryption), "not-uniform", "known-format", "structured",
    "blank", "too-small"; `confidence` is "low", "medium" or "high" by how much data there was. A verdict points, it
    does not prove: well-compressed data with no header looks the same as encrypted data."""

    bytes: int
    entropy: float
    chi_square: float
    chi_p: float
    serial_correlation: float
    pi_estimate: float | None
    pi_error_percent: float | None
    mean: float
    blocks: int
    random_blocks: int
    profile: list[float]
    format: str | None
    verdict: str
    verdict_text: str
    confidence: str
    notes: list[str]

    @property
    def looks_encrypted(self) -> bool:
        return self.verdict == "encrypted"

    @property
    def random_block_percent(self) -> float:
        return self.random_blocks * 100.0 / self.blocks if self.blocks else 0.0

    def summary(self) -> str:
        return (f"{self.verdict_text} ({self.confidence} confidence): {self.entropy:.4f} bits per byte over {self.bytes:,} bytes, "
                f"chi-square p {self.chi_p:.3f}, serial correlation {self.serial_correlation:.4f}")

    def __str__(self) -> str:
        return self.summary() + "".join("\n  " + n for n in self.notes)


def entropy(data: "bytes | bytearray | memoryview | str | _os.PathLike") -> Entropy:
    """Entropy test of some bytes, or of a file on disk when given a path (read in pieces, any size).

        r = hfs.entropy(open("blob.bin", "rb").read())     # or hfs.entropy("blob.bin")
        if r.looks_encrypted: print(r)

    To test files inside an evidence image use `Case.entropy_files` (stored in the case) or `File.read()` here."""
    if isinstance(data, (str, _os.PathLike)):
        return Entropy(**_native.entropy_file(_os.fspath(data)))
    return Entropy(**_native.entropy_bytes(bytes(data)))


# ---------------------------------------------------------------------------------------------- scripts run by the program
@dataclass(frozen=True)
class Context:
    """What the program passes to a script it runs: the case and what the examiner was looking at.

        ctx = hfs.context()
        case = ctx.open()
        if ctx.selected: print("selected:", ctx.selected)

    Fields are None when the script was started some other way (for example from a terminal)."""

    case_path: str | None
    evidence: int | None
    part: int | None
    volume: int | None
    folder: str | None
    selected: str | None

    def open(self) -> "Case":
        if not self.case_path:
            raise HfsError("this script was not started with a case (no HFS_CASE)")
        return Case.open(self.case_path)

    def selected_file(self, case: "Case") -> "File | None":
        """The file selected in the program as a `File`, or None (nothing selected, or a folder)."""
        if not self.selected or self.evidence is None:
            return None
        return case.file(self.selected, evidence=self.evidence, part=self.part)


def context() -> Context:
    """The case and the examiner's selection when the program started this script (environment HFS_CASE, HFS_EVIDENCE,
    HFS_PART, HFS_VOLUME, HFS_FOLDER, HFS_SELECTED)."""
    def num(k: str) -> int | None:
        v = _os.environ.get(k, "")
        return int(v) if v.strip().lstrip("-").isdigit() else None
    return Context(_os.environ.get("HFS_CASE") or None, num("HFS_EVIDENCE"), num("HFS_PART"), num("HFS_VOLUME"),
                   _os.environ.get("HFS_FOLDER"), _os.environ.get("HFS_SELECTED") or None)


def examples_dir() -> str:
    """Folder holding the example scripts shipped with the package (`python -m hfs examples DEST` copies them)."""
    return _os.path.join(_os.path.dirname(__file__), "examples")


def to_datetime(ts: int | None) -> _dt.datetime | None:
    """Unix seconds to an aware UTC datetime (None stays None)."""
    return None if ts is None else _dt.datetime.fromtimestamp(ts, tz=UTC)


def _ts(value: _dt.datetime | int | float | None) -> int | None:
    """A datetime (naive means UTC) or Unix seconds, as Unix seconds for a query parameter."""
    if value is None or isinstance(value, (int, float)):
        return None if value is None else int(value)
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return int(value.timestamp())


def progress_printer(stream=None) -> Callable[[str, int, int, str], None]:
    """A ready-made `progress=` callback that prints a status line to stderr."""
    out = stream or _sys.stderr
    last = {"stage": ""}

    def show(stage: str, done: int, total: int, note: str) -> None:
        if stage == "note":
            print(note, file=out)
        elif total:
            print(f"\r{stage}... {done * 100 // total}%  ", end="" if done < total else "\n", file=out, flush=True)
        last["stage"] = stage

    return show


class Row(tuple):
    """A query result row: index it, use the column name as a key or attribute (`row["size"]`, `row.size`), or
    call `as_dict()`. A column named like a tuple method (`count`, `index`) must be read with `row["count"]`."""

    __slots__ = ()
    _columns: tuple[str, ...] = ()  # set on the per-query subclass made by `_row_type`

    def __new__(cls, columns: Sequence[str], values: Sequence[Any]):
        return super().__new__(cls, values)

    def __getitem__(self, key):
        if isinstance(key, str):
            try:
                return tuple.__getitem__(self, type(self)._columns.index(key))
            except ValueError:
                raise KeyError(key) from None
        return tuple.__getitem__(self, key)

    def __getattr__(self, name: str):
        try:
            return tuple.__getitem__(self, type(self)._columns.index(name))
        except ValueError:
            raise AttributeError(name) from None

    def keys(self) -> tuple[str, ...]:
        return type(self)._columns

    def as_dict(self) -> dict[str, Any]:
        return dict(zip(type(self)._columns, self))

    def __repr__(self) -> str:
        return "Row(" + ", ".join(f"{c}={v!r}" for c, v in zip(type(self)._columns, self)) + ")"


def _row_type(columns: Sequence[str]) -> type[Row]:
    return type("Row", (Row,), {"__slots__": (), "_columns": tuple(columns)})


@dataclass(frozen=True)
class File:
    """A file or folder in a volume's listing, with its hash results if the volume has been scanned."""

    id: int
    evidence_id: int
    partition: int
    record: int
    seq: int
    parent: int
    name: str
    path: str
    is_dir: bool
    deleted: bool
    size: int
    created: _dt.datetime | None
    modified: _dt.datetime | None
    accessed: _dt.datetime | None
    mft_modified: _dt.datetime | None
    md5: str | None = None
    sha1: str | None = None
    sha256: str | None = None
    status: str | None = None
    sig_type: str | None = None
    entropy: float | None = None
    known: bool | None = None
    _case: "Case | None" = field(default=None, repr=False, compare=False)

    @property
    def extension(self) -> str:
        """Lower-case extension without the dot ('' if none)."""
        base = self.name
        i = base.rfind(".")
        return base[i + 1:].lower() if 0 < i < len(base) - 1 else ""

    def read(self, max_bytes: int | None = None, stream: str = "") -> bytes:
        """The file's contents, read from the evidence image (`stream` names an NTFS alternate data stream)."""
        if self._case is None:
            raise HfsError("this File is not attached to a case")
        return self._case.read(self, max_bytes=max_bytes, stream=stream)

    def streams(self) -> list[Row]:
        """Alternate data streams of this file (name, size)."""
        if self._case is None:
            raise HfsError("this File is not attached to a case")
        return self._case.sql("SELECT name, size FROM streams WHERE file_id = ? ORDER BY name", self.id)


@dataclass(frozen=True)
class UsnEvent:
    """One NTFS change-journal record."""

    usn: int
    offset: int
    time: _dt.datetime | None
    reasons: tuple[str, ...]
    name: str
    parent_path: str
    path_complete: bool
    file_record: int
    file_seq: int
    parent_record: int
    parent_seq: int
    attributes: int
    evidence_id: int = 0
    partition: int = 0

    @property
    def path(self) -> str:
        return f"{self.parent_path}/{self.name}" if self.parent_path else self.name


_FILE_SQL = """
SELECT f.id, v.evidence_id, v.idx, f.record, f.seq, f.parent, f.name, f.path, f.is_dir, f.deleted, f.size,
       f.created, f.modified, f.accessed, f.mft_modified,
       h.md5, h.sha1, h.sha256, h.status, h.sig_type, h.entropy, h.known
FROM files f
JOIN volumes v ON v.id = f.volume_id
LEFT JOIN hashes h ON h.file_id = f.id AND h.stream = ''
"""

_ORDER = {"id": "f.id", "path": "f.path COLLATE NOCASE", "size": "f.size", "modified": "f.modified", "name": "f.name COLLATE NOCASE"}


class Case:
    """A case database. See the module documentation for an overview."""

    def __init__(self, native: _native.Case):
        self._n = native
        self._volumes: dict[tuple[int, int | None], Volume] = {}

    # ------------------------------------------------------------------ opening
    @classmethod
    def open(cls, path: str) -> "Case":
        return cls(_native.Case.open(str(path)))

    @classmethod
    def create(cls, path: str, name: str = "", examiner: str = "") -> "Case":
        """Create a new empty case file (refuses to overwrite an existing one)."""
        return cls(_native.Case.create(str(path), name, examiner))

    def __enter__(self) -> "Case":
        return self

    def __exit__(self, *exc) -> None:
        return None

    def __repr__(self) -> str:
        return f"Case({self.path!r})"

    # ------------------------------------------------------------------ description
    @property
    def path(self) -> str:
        return self._n.path

    @property
    def name(self) -> str:
        return self._n.meta("name") or ""

    @property
    def examiner(self) -> str:
        return self._n.meta("examiner") or ""

    def summary(self) -> dict[str, int]:
        """Counts: evidence, volumes, files, folders, deleted, streams, hashed, hash_errors, known, usn_records, bookmarks."""
        return self._n.summary()

    def evidence(self) -> list[dict[str, Any]]:
        return self._n.evidence()

    def volumes(self, evidence: int) -> list[dict[str, Any]]:
        return self._n.volumes(evidence)

    # ------------------------------------------------------------------ querying
    def sql(self, query: str, *params: Any) -> list[Row]:
        """Run a read-only SQL query; `?` placeholders are bound from `params`. The case cannot be changed this way."""
        columns, rows = self._n.sql(query, list(params) or None)
        row_type = _row_type(columns)
        return [row_type(columns, r) for r in rows]

    def scalar(self, query: str, *params: Any) -> Any:
        """The first column of the first row of a query (None if there are no rows)."""
        rows = self._n.sql(query, list(params) or None)[1]
        return rows[0][0] if rows else None

    def files(
        self,
        evidence: int | None = None,
        part: int | None = None,
        *,
        path_like: str | None = None,
        path_prefix: str | None = None,
        name_like: str | None = None,
        name_regex: str | None = None,
        ext: str | Iterable[str] | None = None,
        deleted: bool | None = None,
        dirs: bool = False,
        min_size: int | None = None,
        max_size: int | None = None,
        modified_after: _dt.datetime | int | None = None,
        modified_before: _dt.datetime | int | None = None,
        status: str | Iterable[str] | None = None,
        md5: str | None = None,
        hashed: bool | None = None,
        order_by: str = "id",
        limit: int | None = None,
    ) -> Iterator[File]:
        """Files of the case, filtered. `path_like` and `name_like` are SQL LIKE patterns (case-insensitive,
        `%` and `_` are wildcards, so a literal underscore matches any character); `path_prefix` is a plain
        case-insensitive prefix such as "Users/me/Downloads/" with no wildcards; `name_regex` is a Python regular expression searched in the name (case-insensitive, like file names on Windows). `dirs=True`
        includes folders. `deleted=None` means both, True/False select. `status` is a signature status such
        as "MISMATCH" or "AllZero"; `hashed` selects files that have (or lack) hash results. `order_by`:
        id, path, name, size or modified (a leading '-' sorts descending)."""
        descending = order_by.startswith("-")
        order_key = order_by.lstrip("-")
        if order_key not in _ORDER:
            raise ValueError(f"order_by must be one of {sorted(_ORDER)}, optionally with a leading '-' for descending")
        where: list[str] = []
        args: list[Any] = []
        if evidence is not None:
            where.append("v.evidence_id = ?"); args.append(evidence)
        if part is not None:
            where.append("v.idx = ?"); args.append(part)
        if path_like is not None:
            where.append("f.path LIKE ?"); args.append(path_like)
        if path_prefix is not None:
            prefix = path_prefix.replace("\\", "/").lstrip("/")
            where.append("substr(f.path, 1, ?) = ? COLLATE NOCASE"); args.extend([len(prefix), prefix])
        if name_like is not None:
            where.append("f.name LIKE ?"); args.append(name_like)
        if not dirs:
            where.append("NOT f.is_dir")
        if deleted is not None:
            where.append("f.deleted = ?"); args.append(int(deleted))
        if min_size is not None:
            where.append("f.size >= ?"); args.append(min_size)
        if max_size is not None:
            where.append("f.size <= ?"); args.append(max_size)
        if modified_after is not None:
            where.append("f.modified >= ?"); args.append(_ts(modified_after))
        if modified_before is not None:
            where.append("f.modified < ?"); args.append(_ts(modified_before))
        if md5 is not None:
            where.append("h.md5 = ?"); args.append(md5.lower())
        if hashed is not None:
            where.append("h.file_id IS NOT NULL" if hashed else "h.file_id IS NULL")
        if status is not None:
            statuses = [status] if isinstance(status, str) else list(status)
            where.append(f"h.status IN ({', '.join('?' * len(statuses))})"); args.extend(statuses)
        if ext is not None:
            exts = [ext] if isinstance(ext, str) else list(ext)
            clauses = []
            for e in exts:
                clauses.append("f.name LIKE ? ESCAPE '\\'")
                args.append("%." + e.lower().lstrip(".").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
            where.append("(" + " OR ".join(clauses) + ")")
        sql = _FILE_SQL + (" WHERE " + " AND ".join(where) if where else "") + f" ORDER BY {_ORDER[order_key]}{' DESC' if descending else ''}"
        if limit is not None and name_regex is None:
            sql += " LIMIT ?"; args.append(int(limit))
        pattern = _re.compile(name_regex, _re.IGNORECASE) if name_regex else None
        yielded = 0
        for r in self.sql(sql, *args):
            f = self._make_file(r)
            if pattern is not None:
                if not pattern.search(f.name):
                    continue
                if limit is not None and yielded >= limit:
                    return
            yielded += 1
            yield f

    def _make_file(self, r: Sequence[Any]) -> File:
        return File(
            id=r[0], evidence_id=r[1], partition=r[2], record=r[3], seq=r[4], parent=r[5], name=r[6], path=r[7],
            is_dir=bool(r[8]), deleted=bool(r[9]), size=r[10], created=to_datetime(r[11]), modified=to_datetime(r[12]),
            accessed=to_datetime(r[13]), mft_modified=to_datetime(r[14]), md5=r[15], sha1=r[16], sha256=r[17],
            status=r[18], sig_type=r[19], entropy=r[20], known=None if r[21] is None else bool(r[21]), _case=self,
        )

    def file(self, path: str, evidence: int | None = None, part: int | None = None) -> File | None:
        """The file or folder at exactly `path` (case-insensitive; either slash direction works), or None. If several
        volumes match, name one with `evidence`/`part`; the first match is returned otherwise."""
        where, args = ["f.path = ? COLLATE NOCASE"], [path.replace("\\", "/").strip("/")]
        if evidence is not None:
            where.append("v.evidence_id = ?"); args.append(evidence)
        if part is not None:
            where.append("v.idx = ?"); args.append(part)
        rows = self.sql(_FILE_SQL + " WHERE " + " AND ".join(where) + " ORDER BY f.id LIMIT 1", *args)
        return self._make_file(rows[0]) if rows else None

    def journal(
        self,
        evidence: int | None = None,
        part: int | None = None,
        *,
        name_like: str | None = None,
        reason: str | None = None,
        since: _dt.datetime | int | None = None,
        until: _dt.datetime | int | None = None,
        limit: int | None = None,
    ) -> list[UsnEvent]:
        """NTFS change-journal records loaded with `load_journal`, in journal order. `reason` is a flag name or
        part of one (e.g. "FILE_DELETE", "RENAME")."""
        where, args = [], []
        if evidence is not None:
            where.append("v.evidence_id = ?"); args.append(evidence)
        if part is not None:
            where.append("v.idx = ?"); args.append(part)
        if name_like is not None:
            where.append("u.name LIKE ?"); args.append(name_like)
        if reason is not None:
            where.append("u.reasons LIKE ?"); args.append(f"%{reason.upper()}%")
        if since is not None:
            where.append("u.time >= ?"); args.append(_ts(since))
        if until is not None:
            where.append("u.time < ?"); args.append(_ts(until))
        sql = (
            "SELECT u.usn, u.offset, u.time, u.reasons, u.name, u.parent_path, u.path_complete, u.file_record, u.file_seq,"
            " u.parent_record, u.parent_seq, u.attributes, v.evidence_id, v.idx FROM usn u JOIN volumes v ON v.id = u.volume_id"
            + (" WHERE " + " AND ".join(where) if where else "")
            + " ORDER BY v.evidence_id, v.idx, u.offset"
        )
        if limit is not None:
            sql += " LIMIT ?"; args.append(int(limit))
        return [
            UsnEvent(usn=r[0], offset=r[1], time=to_datetime(r[2]), reasons=tuple(r[3].split("|")), name=r[4], parent_path=r[5],
                     path_complete=bool(r[6]), file_record=r[7], file_seq=r[8], parent_record=r[9], parent_seq=r[10],
                     attributes=r[11], evidence_id=r[12], partition=r[13])
            for r in self.sql(sql, *args)
        ]

    # ------------------------------------------------------------------ reading evidence
    def volume(self, evidence: int, part: int | None = None) -> Volume:
        """The mounted file system of an evidence partition (cached). Reopens the image recorded in the case."""
        key = (evidence, part)
        if key not in self._volumes:
            self._volumes[key] = self._n.mount(evidence, part)
        return self._volumes[key]

    def read(self, file: File, max_bytes: int | None = None, stream: str = "") -> bytes:
        """A file's contents from the evidence image. With `max_bytes`, a longer file is cut short."""
        if file.is_dir:
            raise HfsError(f"{file.path} is a folder")
        return self.volume(file.evidence_id, file.partition).read(file.record, stream, max_bytes)

    # ------------------------------------------------------------------ changing the case
    def bookmark(self, comment: str, *, file: File | None = None, path: str | None = None,
                 evidence: int | None = None, part: int | None = None, folder: str = "Scripts") -> int:
        """Add a bookmark, on a file (a `File`, or `path` with `evidence`/`part`) or with no file. Returns its id."""
        if file is not None:
            volume_id = self._n.volume_id(file.evidence_id, file.partition)
            return self._n.add_bookmark(comment, folder, volume_id, file.path)
        if path is not None:
            if evidence is None:
                ids = [e["id"] for e in self._n.evidence()]
                if len(ids) != 1:
                    raise HfsError("name the evidence (evidence=N) for a bookmark on a path")
                evidence = ids[0]
            return self._n.add_bookmark(comment, folder, self._n.volume_id(evidence, part), path)
        return self._n.add_bookmark(comment, folder, None, None)

    def bookmarks(self) -> list[dict[str, Any]]:
        return self._n.bookmarks()

    def bookmark_artifacts(self, ids: Sequence[int], *, folder: str = "Scripts", comment: str = "") -> int:
        """Bookmark rows of the `artifacts` table by id (as the Artifacts tab does). Returns how many were added."""
        return self._n.bookmark_artifacts(list(ids), folder, comment)

    def bookmark_events(self, ids: Sequence[int], *, folder: str = "Scripts", comment: str = "") -> int:
        """Bookmark rows of the `events` table by id (as the Events tab does). Returns how many were added."""
        return self._n.bookmark_events(list(ids), folder, comment)

    def move_bookmarks(self, ids: Sequence[int], folder: str) -> tuple[int, int]:
        """Move bookmarks to a folder (made if new). Returns (moved, left in place because the folder already has them)."""
        return self._n.move_bookmarks(list(ids), folder)

    def set_bookmark_comment(self, ids: Sequence[int], comment: str) -> int:
        return self._n.set_bookmark_comment(list(ids), comment)

    def delete_bookmarks(self, ids: Sequence[int]) -> int:
        return self._n.delete_bookmarks(list(ids))

    def rename_bookmark_folder(self, old: str, new: str) -> int:
        """Rename a bookmark folder; an existing `new` merges the two. Returns how many bookmarks moved."""
        return self._n.rename_bookmark_folder(old, new)

    def delete_bookmark_folder(self, folder: str) -> int:
        """Delete a folder with its bookmarks. Returns how many were deleted."""
        return self._n.delete_bookmark_folder(folder)

    def save_table(self, name: str, rows: Sequence[dict[str, Any] | Sequence[Any]], columns: Sequence[str] | None = None) -> int:
        """Save results as the table `x_<name>` (replacing it); query it later with `sql`. `rows` are dicts (the
        columns are taken from the first one unless `columns` is given) or sequences (then `columns` is required)."""
        rows = list(rows)
        if rows and isinstance(rows[0], dict):
            cols = list(columns) if columns is not None else list(rows[0])
            data = [[r.get(c) for c in cols] for r in rows]  # type: ignore[union-attr]
        else:
            if columns is None:
                raise HfsError("columns are required when rows are not dicts")
            cols, data = list(columns), [list(r) for r in rows]  # type: ignore[arg-type]
        return self._n.save_table(name, cols, data)

    def log(self, message: str, action: str = "script") -> None:
        """Append an entry to the case's audit log."""
        self._n.log(action, message)

    def recent_log(self, limit: int = 20) -> list[dict[str, str]]:
        return self._n.recent_log(limit)

    # ------------------------------------------------------------------ long operations (these release the GIL)
    def add_image(self, path: str, label: str | None = None, verify: bool = False, progress=None,
                  tz: str | None = None) -> dict[str, Any]:
        """Add an evidence image and load its partitions' file listings. Returns a report dict.
        `tz` is the evidence's IANA time zone (e.g. "America/New_York"; UTC when omitted), applied before the
        listings are loaded so FAT times are read in it from the start."""
        return self._n.add_image(str(path), label, verify, progress, tz)

    def set_timezone(self, evidence: int, zone: str) -> int:
        """Set an evidence item's time zone (an IANA name such as "America/New_York", or "UTC").

        FAT times (and exFAT times without a UTC offset) carry no zone; they are re-read as wall-clock times of
        `zone`, which changes the instants stored for them. NTFS and journal times are UTC and do not change.
        Returns how many files had local times re-read. The zone name is in `evidence()[i]["tz"]`; use it with
        `zoneinfo.ZoneInfo` (on Windows that needs the `tzdata` package) to show datetimes on the device's clock."""
        self._volumes.clear()
        return self._n.set_timezone(evidence, zone)

    def verify(self, evidence: int, progress=None) -> dict[str, Any]:
        """Hash an image in the case and compare with its stored hashes ({'md5','sha1','verified'})."""
        return self._n.verify(evidence, progress)

    def scan(self, evidence: int, part: int | None = None, *, deleted: bool = False, streams: bool = True,
             max_size_mb: int | None = None, threads: int | None = None, known: Sequence[str] | None = None,
             progress=None) -> dict[str, Any]:
        """Hash and signature-check a volume's files into the case. `known` lists hash-list files."""
        return self._n.scan(evidence, part, deleted, streams, max_size_mb, threads, list(known) if known else None, progress)

    def carve(self, evidence: int, part: int | None = None, *, raw: bool = False, align: int | None = None,
              types: Sequence[str] | None = None, known: Sequence[str] | None = None, out: str | None = None,
              progress=None, append: bool = False, custom: Sequence[str] | None = None,
              builtin: bool = True) -> dict[str, Any]:
        """Find files in a volume's unallocated space (or, with `raw=True`, in the whole partition, for a file
        system that cannot be read) from what the files look like, and store them in the case's `carved` table
        (replacing that volume's earlier results). Each file is sized from its own structure, so it is whole and
        consistent, or it is not reported; fragmented files and formats with no header (plain text) cannot be found.
        `types` chooses what to look for, by the keys `hfs.carve_types()` lists (["jpg", "pdf"]; all when omitted);
        `append=True` keeps the volume's earlier carving results and adds to them (carve pictures now, documents
        later); `known` lists hash-list files; `out` is a folder to save the files in as `<offset>.<ext>`.
        `custom` names saved signatures of your own (see `learn_signature`; "all" for every one) to look for as well;
        `builtin=False` looks for only those. Returns a report dict ({'files', 'by_ext', 'rejected', ...})."""
        return self._n.carve(evidence, part, raw, align, list(types) if types else None, list(known) if known else None,
                             str(out) if out else None, progress, append, list(custom) if custom else None, builtin)

    def carved(self, evidence: int | None = None, part: int | None = None) -> list[Row]:
        """The files found by `carve`: one row per file (evidence, partition, offset in the volume, length, ext,
        kind, md5, sha1, sha256, entropy, known), in offset order."""
        sql = ("SELECT v.evidence_id AS evidence, v.idx AS partition, c.offset, c.length, c.ext, c.kind, c.md5, c.sha1, "
               "c.sha256, c.entropy, c.known FROM carved c JOIN volumes v ON v.id = c.volume_id")
        where, params = [], []
        if evidence is not None:
            where.append("v.evidence_id = ?")
            params.append(evidence)
        if part is not None:
            where.append("v.idx = ?")
            params.append(part)
        if where:
            sql += " WHERE " + " AND ".join(where)
        return self.sql(sql + " ORDER BY v.evidence_id, v.idx, c.offset", *params)

    def reload(self, evidence: int, part: int | None = None) -> dict[str, Any]:
        """Read a volume's file listing again from the image and replace the stored one. The hash results attached
        to the old listing are dropped with it, so call `scan` again afterwards."""
        self._volumes.clear()
        return self._n.reload(evidence, part)

    def export(self, evidence: int, paths: "str | Sequence[str]", dest: str, part: int | None = None, *,
               deleted: bool = False, streams: bool = False, full_paths: bool = False, progress=None) -> dict[str, Any]:
        """Copy files and folders of a volume to the folder `dest`, hashing each as it is copied.

        `paths` are volume paths (`"Users/A/Docs"`, a folder takes everything under it; `""` is the whole volume).
        By default the selected item's own name is the top level under `dest`; `full_paths=True` keeps the whole path.
        `deleted` adds deleted files inside folders (a deleted file named in `paths` is always exported), `streams`
        adds alternate data streams as `name@stream`. Nothing already in `dest` is overwritten (a taken name gets
        `~<record>`), times are restored to the image's modified time, and `export-manifest-<time>.csv` in `dest`
        lists every item with MD5, SHA-1, SHA-256 and status. The export is recorded in the audit log. Returns
        {'files', 'folders', 'bytes', 'failed', 'manifest', 'manifest_sha256', 'seconds'}."""
        plist = [paths] if isinstance(paths, str) else list(paths)
        return self._n.export(evidence, part, plist, str(dest), deleted, streams, full_paths, progress)

    def entropy_files(self, evidence: int, part: int | None = None, paths: "str | Sequence[str] | None" = None, *,
                      deleted: bool = False, min_size: int = 0, threads: int | None = None, progress=None) -> dict[str, Any]:
        """Test files of a volume for signs of encryption and store a result for each (see `entropy_results`).

        With `paths` (volume paths; folders take everything under them) those files are tested. Without, the files the
        hash scan found to have entropy of 7.5 or more are tested (every file of 4 KiB or more when the volume was
        not scanned). Returns {'tested', 'failed', 'by_verdict', 'seconds'}."""
        plist = [paths] if isinstance(paths, str) else (list(paths) if paths else None)
        return self._n.entropy_files(evidence, part, plist, deleted, min_size, threads, progress)

    def entropy_volume(self, evidence: int, part: int | None = None, sample_mib: int = 512, progress=None) -> Entropy:
        """Test a whole partition's raw bytes (it need not have a readable file system: this is how an encrypted
        partition shows), sampling evenly spaced 1 MiB pieces when it is larger than `sample_mib`. Stored in the case."""
        return Entropy(**self._n.entropy_volume(evidence, part, sample_mib, progress))

    def entropy_results(self, evidence: int | None = None, part: int | None = None, verdict: str | None = None) -> list[Row]:
        """Stored entropy results, most suspicious first: one row per file (`path` is None for a whole-volume test)
        with evidence, partition, path, size, verdict, confidence, entropy, chi_p, serial, random_blocks, blocks,
        format. `verdict="encrypted"` keeps the possible-encryption ones."""
        sql = ("SELECT v.evidence_id AS evidence, v.idx AS partition, f.path AS path, e.total_bytes AS size, e.verdict, "
               "e.confidence, e.entropy, e.chi_p, e.serial, e.random_blocks, e.blocks, e.format "
               "FROM entropy_tests e JOIN volumes v ON v.id = e.volume_id LEFT JOIN files f ON f.id = e.file_id")
        where, params = [], []
        for col, val in (("v.evidence_id", evidence), ("v.idx", part), ("e.verdict", verdict)):
            if val is not None:
                where.append(f"{col} = ?")
                params.append(val)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += (" ORDER BY CASE e.verdict WHEN 'encrypted' THEN 0 WHEN 'not-uniform' THEN 1 WHEN 'known-format' THEN 2 ELSE 3 END,"
                " CASE e.confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, e.entropy DESC")
        return self.sql(sql, *params)

    def verify_log(self) -> dict[str, Any]:
        """Check the audit log's hash chain: {'intact', 'rows', 'head', 'broken_at': (row, reason) or None}.
        Note `head` outside the case file to detect later rewriting of the whole log."""
        return self._n.verify_log()

    def load_journal(self, evidence: int, part: int | None = None) -> dict[str, Any]:
        """Load an NTFS volume's change journal into the case."""
        return self._n.load_journal(evidence, part)


def open(path: str) -> Case:  # noqa: A001 - mirrors the builtin on purpose: hfs.open(...)
    """Open an existing case file."""
    return Case.open(path)


def create(path: str, name: str = "", examiner: str = "") -> Case:
    """Create a new, empty case file."""
    return Case.create(path, name, examiner)
