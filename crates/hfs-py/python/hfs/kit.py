"""Helpers shared by the library scripts (and handy in your own): scope from the program's selection, a report that
prints, saves to the case and writes CSV, and a few file-format readers.

    import hfs.kit as kit
    run = kit.Run(case, "What the script does")      # `case` is provided by `python -m hfs run` / the Scripts window
    run.parser.add_argument("--min-size", type=int, default=0)
    run.parse()
    for f in run.files(deleted=False, min_size=run.args.min_size):
        ...
    run.report("my_results", rows, title="Things found")

Every library script accepts `--evidence N`, `--part N`, `--folder PATH` (default: what you were looking at in the program,
else everything), `--csv FILE`, `--limit N` (rows shown; the table and CSV always hold all of them) and `--table NAME`.
"""

from __future__ import annotations

import argparse
import csv
import sys
from typing import Any, Iterable, Iterator, Sequence

import hfs


class Run:
    """One script run: the case, the scope, the arguments, and reporting."""

    def __init__(self, case: "hfs.Case | None", description: str, *, prog: str | None = None):
        self.ctx = hfs.context()
        if case is None and self.ctx.case_path:
            case = self.ctx.open()
        if case is None:
            sys.exit("This script needs a case: run it from the program's Scripts window, or `python -m hfs run SCRIPT --case CASE`.")
        self.case: hfs.Case = case
        self.parser = argparse.ArgumentParser(prog=prog, description=description)
        g = self.parser.add_argument_group("scope and output")
        g.add_argument("--evidence", type=int, help="evidence item id (default: the one you were looking at, else all)")
        g.add_argument("--part", type=int, help="partition index (default: the one you were looking at)")
        g.add_argument("--folder", help="only this folder and everything under it (default: the open folder)")
        g.add_argument("--csv", help="also write the results to this CSV file")
        g.add_argument("--limit", type=int, default=25, help="rows to print (everything is still saved)")
        g.add_argument("--table", help="name of the case table to save results in (x_<name>)")
        self.args: argparse.Namespace = argparse.Namespace()
        self.evidence: int | None = None
        self.part: int | None = None
        self.folder: str = ""

    def parse(self, argv: Sequence[str] | None = None) -> argparse.Namespace:
        self.args = self.parser.parse_args(list(argv) if argv is not None else sys.argv[1:])
        a, c = self.args, self.ctx
        self.evidence = a.evidence if a.evidence is not None else c.evidence
        # A partition only makes sense with its evidence item.
        self.part = a.part if a.part is not None else (c.part if (a.evidence is None and c.evidence is not None) else None)
        folder = a.folder if a.folder is not None else (c.folder or "")
        self.folder = folder.replace("\\", "/").strip("/")
        return a

    # ------------------------------------------------------------------ scope
    def scope_text(self) -> str:
        parts = []
        if self.evidence is not None:
            parts.append(f"evidence {self.evidence}" + (f" partition {self.part}" if self.part is not None else ""))
        else:
            parts.append("all evidence")
        if self.folder:
            parts.append(f"folder {self.folder}")
        return ", ".join(parts)

    def files(self, **filters: Any) -> Iterator["hfs.File"]:
        """Files in scope (files only unless `dirs=True`), with `Case.files` filters."""
        if self.folder and "path_prefix" not in filters:
            filters["path_prefix"] = self.folder + "/"
        return self.case.files(evidence=self.evidence, part=self.part, **filters)

    def volume_ids(self) -> list[int]:
        """Database ids of the volumes in scope."""
        sql = "SELECT v.id FROM volumes v WHERE 1=1"
        params: list[Any] = []
        if self.evidence is not None:
            sql += " AND v.evidence_id = ?"
            params.append(self.evidence)
        if self.part is not None:
            sql += " AND v.idx = ?"
            params.append(self.part)
        return [r[0] for r in self.case.sql(sql, *params)]

    def scope_sql(self, alias_volume: str = "v", alias_file: str = "f") -> tuple[str, list[Any]]:
        """An SQL fragment (starting with ' AND ') and parameters limiting a query on files/volumes to the scope."""
        sql, params = "", []
        if self.evidence is not None:
            sql += f" AND {alias_volume}.evidence_id = ?"
            params.append(self.evidence)
        if self.part is not None:
            sql += f" AND {alias_volume}.idx = ?"
            params.append(self.part)
        if self.folder:
            sql += f" AND substr({alias_file}.path, 1, ?) = ? COLLATE NOCASE"
            params += [len(self.folder) + 1, self.folder + "/"]
        return sql, params

    def need_scan(self) -> bool:
        """Say so (and return False) when no file in scope has hash results."""
        sql, params = self.scope_sql()
        n = self.case.scalar("SELECT COUNT(*) FROM hashes h JOIN files f ON f.id = h.file_id JOIN volumes v ON v.id = f.volume_id WHERE 1=1" + sql, *params)
        if not n:
            print("No hash and signature results for this scope yet. Run Process > Hash and signature scan (or case.scan(...)) first.")
            return False
        return True

    # ------------------------------------------------------------------ results
    def report(self, name: str, rows: list[dict[str, Any]], *, title: str = "", columns: Sequence[str] | None = None) -> None:
        """Print the first `--limit` rows as an aligned table, save all rows in the case table `x_<name>` (replacing
        the earlier run) and, with `--csv`, write them to a file."""
        cols = list(columns) if columns else (list(rows[0]) if rows else [])
        if title:
            print(f"{title} ({len(rows):,}) - {self.scope_text()}")
        if not rows:
            print("  (nothing found)")
            return
        shown = rows[: self.args.limit]
        text = [[_cell(r.get(c)) for c in cols] for r in shown]
        widths = [min(60, max(len(c), *(len(t[i]) for t in text))) for i, c in enumerate(cols)]
        print("  " + "  ".join(c.ljust(w) for c, w in zip(cols, widths)))
        print("  " + "  ".join("-" * w for w in widths))
        for t in text:
            print("  " + "  ".join(v[:w].ljust(w) for v, w in zip(t, widths)))
        if len(rows) > len(shown):
            print(f"  ... {len(rows) - len(shown):,} more (use --limit, --csv, or the table in the SQL tab)")
        table = self.args.table or name
        self.case.save_table(table, [[r.get(c) for c in cols] for r in rows], columns=cols)
        print(f"  saved {len(rows):,} rows in the case as x_{table}")
        if self.args.csv:
            write_csv(self.args.csv, cols, rows)
            print(f"  wrote {self.args.csv}")


def _cell(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, float):
        return f"{v:.4g}" if abs(v) < 1e4 else f"{v:,.0f}"
    if isinstance(v, int) and not isinstance(v, bool):
        return f"{v:,}"
    return str(v).replace("\n", " ")


def write_csv(path: str, columns: Sequence[str], rows: Iterable[dict[str, Any]]) -> None:
    """CSV with a byte-order mark (Excel reads UTF-8 names correctly)."""
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(columns)
        for r in rows:
            w.writerow(["" if r.get(c) is None else r.get(c) for c in columns])


def iso(dt) -> str | None:
    """A datetime as 'YYYY-MM-DD HH:MM:SS' (UTC), or None."""
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else None


def bookmark_all(case: "hfs.Case", files: Iterable["hfs.File"], comment: str, folder: str = "My Bookmarks") -> int:
    """Bookmark each file (skipping ones already bookmarked with this comment); returns how many were added."""
    have = {(b.get("path"), b.get("comment")) for b in case.bookmarks()}
    n = 0
    for f in files:
        if (f.path, comment) not in have:
            case.bookmark(comment, file=f, folder=folder)
            n += 1
    return n


def looks_text(data: bytes) -> bool:
    """Heuristic: mostly printable text (UTF-8, UTF-16 with a byte-order mark, or ASCII)."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")):
        return True
    sample = data[:4096]
    if not sample or b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError as e:
        if e.start < len(sample) - 4:
            return False
    ctrl = sum(1 for b in sample if b < 32 and b not in (9, 10, 13, 12, 27))
    return ctrl * 100 <= len(sample)


def decode_text(data: bytes) -> str:
    """Text from UTF-8 / UTF-16 (byte-order mark) / Latin-1 bytes, never failing."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")
