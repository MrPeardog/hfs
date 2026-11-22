"""Web browser history databases: Chromium-family (`History`: Chrome, Edge, Brave, Opera, Vivaldi) and Firefox (`places.sqlite`).

Reads visits (URL, title, time, how the user got there), downloads (file, source URL, referrer, size, state) and
search terms typed into the address bar or search box. The database is copied to a temporary file (with its `-wal`
journal if given) and opened there, so the evidence is never touched and recent entries still in the write-ahead log are
included. Chromium times are microseconds since 1601 and Firefox times microseconds since 1970; all results are UTC.
"""

from __future__ import annotations

import datetime as _dt
import os
import sqlite3
import tempfile
from typing import Any

from .. import HfsError

_WEBKIT = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)
_UNIX = _dt.datetime(1970, 1, 1, tzinfo=_dt.timezone.utc)

CHROMIUM_TRANSITIONS = {0: "link", 1: "typed", 2: "bookmark", 3: "subframe", 4: "manual subframe", 5: "generated", 6: "start page",
                        7: "form submit", 8: "reload", 9: "keyword", 10: "keyword generated"}
FIREFOX_VISITS = {1: "link", 2: "typed", 3: "bookmark", 4: "embed", 5: "permanent redirect", 6: "temporary redirect", 7: "download", 8: "framed link", 9: "reload"}
CHROMIUM_DOWNLOAD_STATES = {0: "in progress", 1: "complete", 2: "cancelled", 3: "interrupted", 4: "interrupted"}


def webkit_time(us: int | None) -> _dt.datetime | None:
    """Microseconds since 1601-01-01 as UTC; None for zero or an implausible value."""
    if not us or us < 0:
        return None
    try:
        t = _WEBKIT + _dt.timedelta(microseconds=us)
    except OverflowError:
        return None
    return t if 1995 <= t.year <= 2100 else None


def unix_us_time(us: int | None) -> _dt.datetime | None:
    if not us or us < 0:
        return None
    try:
        t = _UNIX + _dt.timedelta(microseconds=us)
    except OverflowError:
        return None
    return t if 1995 <= t.year <= 2100 else None


def browser_name(path: str, firefox: bool) -> str:
    """The browser a database belongs to, from the folder it is in."""
    p = path.lower().replace("\\", "/")
    if firefox:
        return "Firefox"
    for key, name in (("microsoft/edge", "Edge"), ("brave", "Brave"), ("opera", "Opera"), ("vivaldi", "Vivaldi"), ("chromium", "Chromium"), ("google/chrome", "Chrome"), ("chrome", "Chrome")):
        if key in p:
            return name
    return "Chromium-based"


def _columns(db: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in db.execute(f"PRAGMA table_info({table})")}


def _tables(db: sqlite3.Connection) -> set[str]:
    return {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def read(raw: bytes, wal: bytes | None = None, *, path: str = "") -> dict[str, Any]:
    """Read a browser history database's bytes (and its `-wal` file's, if any).

    Returns {'browser', 'visits': [...], 'downloads': [...], 'searches': [...]}; each visit is {time, url, title, how,
    visit_count (of the URL)}, each download {start, end, target, url, referrer, bytes, total, state, danger}, each
    search {time, term, url}. Raises `HfsError` if the bytes are not a history database."""
    if raw[:15] != b"SQLite format 3":
        raise HfsError("not a SQLite database")
    with tempfile.TemporaryDirectory(prefix="hfsbrowser") as tmp:
        db_path = os.path.join(tmp, "History")
        with open(db_path, "wb") as f:
            f.write(raw)
        if wal:
            with open(db_path + "-wal", "wb") as f:
                f.write(wal)
        db = sqlite3.connect(db_path)
        try:
            tables = _tables(db)
            if "urls" in tables and "visits" in tables:
                return _chromium(db, tables, path)
            if "moz_places" in tables and "moz_historyvisits" in tables:
                return _firefox(db, tables, path)
            raise HfsError("a SQLite database, but not a Chromium or Firefox history")
        except sqlite3.DatabaseError as e:
            raise HfsError(f"damaged or unreadable database: {e}") from e
        finally:
            db.close()


def _chromium(db: sqlite3.Connection, tables: set[str], path: str) -> dict[str, Any]:
    visits = []
    for url, title, vt, trans, count in db.execute(
        "SELECT u.url, u.title, v.visit_time, v.transition, u.visit_count FROM visits v JOIN urls u ON u.id = v.url ORDER BY v.visit_time"
    ):
        visits.append({"time": webkit_time(vt), "url": url, "title": title or "", "how": CHROMIUM_TRANSITIONS.get(trans & 0xFF, str(trans & 0xFF)), "visit_count": count})
    downloads = []
    if "downloads" in tables:
        cols = _columns(db, "downloads")
        pick = lambda c, default="NULL": c if c in cols else f"{default} AS {c}"  # noqa: E731
        sql = (f"SELECT id, {pick('target_path')}, {pick('current_path')}, {pick('start_time', '0')}, {pick('end_time', '0')}, {pick('received_bytes', '0')}, "
               f"{pick('total_bytes', '0')}, {pick('state', '0')}, {pick('danger_type', '0')}, {pick('referrer')}, {pick('tab_url')}, {pick('mime_type')} FROM downloads ORDER BY start_time")
        chains: dict[int, list[str]] = {}
        if "downloads_url_chains" in tables:
            for did, idx, url in db.execute("SELECT id, chain_index, url FROM downloads_url_chains ORDER BY id, chain_index"):
                chains.setdefault(did, []).append(url)
        for did, target, current, start, end, got, total, state, danger, referrer, tab_url, mime in db.execute(sql):
            urls = chains.get(did, [])
            downloads.append({"start": webkit_time(start), "end": webkit_time(end), "target": target or current or "", "url": (urls[-1] if urls else "") or tab_url or "",
                              "referrer": referrer or "", "bytes": got, "total": total, "state": CHROMIUM_DOWNLOAD_STATES.get(state, str(state)),
                              "danger": danger, "mime": mime or ""})
    searches = []
    if "keyword_search_terms" in tables:
        for term, url, vt in db.execute(
            "SELECT k.term, u.url, u.last_visit_time FROM keyword_search_terms k JOIN urls u ON u.id = k.url_id ORDER BY u.last_visit_time"
        ):
            searches.append({"time": webkit_time(vt), "term": term, "url": url})
    return {"browser": browser_name(path, False), "visits": visits, "downloads": downloads, "searches": searches}


def _firefox(db: sqlite3.Connection, tables: set[str], path: str) -> dict[str, Any]:
    visits = []
    for url, title, vt, vtype, count in db.execute(
        "SELECT p.url, p.title, v.visit_date, v.visit_type, p.visit_count FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date"
    ):
        visits.append({"time": unix_us_time(vt), "url": url, "title": title or "", "how": FIREFOX_VISITS.get(vtype, str(vtype)), "visit_count": count})
    # Downloads are visits of type 7 (the file's URL); newer profiles keep the target in annotations.
    downloads = []
    if "moz_annos" in tables and "moz_anno_attributes" in tables:
        names = {r[1]: r[0] for r in db.execute("SELECT id, name FROM moz_anno_attributes")}
        dest, meta = names.get("downloads/destinationFileURI"), names.get("downloads/metaData")
        if dest is not None:
            for place_id, content, added in db.execute("SELECT place_id, content, dateAdded FROM moz_annos WHERE anno_attribute_id = ?", (dest,)):
                row = db.execute("SELECT url FROM moz_places WHERE id = ?", (place_id,)).fetchone()
                downloads.append({"start": unix_us_time(added), "end": None, "target": content or "", "url": row[0] if row else "", "referrer": "", "bytes": None,
                                  "total": None, "state": "", "danger": None, "mime": ""})
    return {"browser": "Firefox", "visits": visits, "downloads": downloads, "searches": []}
