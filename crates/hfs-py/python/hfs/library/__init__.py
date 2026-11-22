"""The script library: ready-made scripts that ship with hfs, grouped by category.

Each script is a normal `.py` file you can read, copy and change. Its docstring starts with a title and has `Key: value`
lines (Category, Needs, Mirrors) followed by a description. The program's Scripts window lists them from `scripts()`;
`python -m hfs library` prints the list and `python -m hfs library DEST` copies them out.

These scripts are original work written from a description of what each task should achieve; none is a translation of
another product's scripts. Where a script does the same job as a Forensic Explorer stock script, the `Mirrors:` line
says which (the purpose only).
"""

from __future__ import annotations

import os
import re
from typing import Any

ROOT = os.path.dirname(__file__)


def parse_doc(text: str) -> dict[str, Any]:
    """Title, key/value header lines and the description from a script's module docstring."""
    m = re.match(r'\s*(?:#[^\n]*\n)*\s*(?:"""|\'\'\')(.*?)(?:"""|\'\'\')', text, re.S)
    doc = m.group(1).strip() if m else ""
    lines = doc.splitlines()
    title = lines[0].strip() if lines else ""
    meta: dict[str, str] = {}
    body: list[str] = []
    for line in lines[1:]:
        k = re.match(r"^(Category|Needs|Mirrors|Output):\s*(.*)$", line)
        if k and not body:
            meta[k.group(1).lower()] = k.group(2).strip()
        elif line.strip() or body:
            body.append(line)
    return {"title": title, "meta": meta, "description": "\n".join(body).strip()}


def scripts() -> list[dict[str, Any]]:
    """Every library script: category, title, file name, path, what it needs, what it mirrors, and a description."""
    out = []
    for category in sorted(os.listdir(ROOT)):
        folder = os.path.join(ROOT, category)
        if not os.path.isdir(folder) or category.startswith(("_", ".")):
            continue
        for name in sorted(os.listdir(folder)):
            if not name.endswith(".py") or name.startswith("_"):
                continue
            path = os.path.join(folder, name)
            with open(path, encoding="utf-8") as f:
                info = parse_doc(f.read())
            out.append({
                "category": info["meta"].get("category", category.replace("_", " ")),
                "folder": category,
                "file": name,
                "path": path,
                "title": info["title"],
                "needs": info["meta"].get("needs", ""),
                "mirrors": info["meta"].get("mirrors", ""),
                "description": info["description"],
            })
    return out
