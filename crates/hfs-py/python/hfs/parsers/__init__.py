"""Parsers for artifacts found in evidence: Windows Prefetch files, shell links (.lnk) and browser history databases.

Each parser takes bytes (or, for browsers, the database file's bytes) and returns plain dicts, so a script can use it on
`File.read()` output or on a file you exported. They are written from the public format descriptions and checked against
real files; they never modify anything.

    from hfs.parsers import prefetch, lnk, browser
    info = prefetch.parse(f.read())      # {'executable', 'run_count', 'last_runs', 'volumes', 'files', ...}
    link = lnk.parse(f.read())           # {'target', 'created', 'accessed', 'modified', 'machine', ...}
    rows = browser.read(f.read())        # {'browser', 'visits', 'downloads', 'searches'}
"""

from . import browser, lnk, prefetch

__all__ = ["browser", "lnk", "prefetch"]
