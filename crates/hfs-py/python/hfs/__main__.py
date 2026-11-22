"""`python -m hfs run script.py [--case CASE] [args...]`: run a script with a case already open.

The script runs as `__main__` with `hfs` imported, `case` set to the opened case (or None), and `args`
holding the remaining command-line arguments (also in `sys.argv[1:]`).
"""

from __future__ import annotations

import runpy
import sys

import hfs

USAGE = """usage:
  python -m hfs run SCRIPT.py [--case CASE] [ARGS...]   run a script with `case` opened for it
  python -m hfs info CASE                               summary of a case
  python -m hfs examples DEST                           copy the example scripts into the folder DEST
  python -m hfs library [--json]                        list the ready-made library scripts
  python -m hfs library DEST                            copy the library scripts (by category) into the folder DEST
  python -m hfs --version"""


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(USAGE)
        return 0 if argv else 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "--version":
        print(f"hfs {hfs.__version__}")
        return 0
    if cmd == "info" and len(rest) == 1:
        case = hfs.open(rest[0])
        print(f"{case.name or '(unnamed)'}  examiner: {case.examiner or '-'}")
        for k, v in case.summary().items():
            print(f"  {k:<12} {v}")
        return 0
    if cmd == "examples" and len(rest) == 1:
        import os
        import shutil
        os.makedirs(rest[0], exist_ok=True)
        copied = 0
        for name in sorted(os.listdir(hfs.examples_dir())):
            if name.endswith(".py") and name != "__init__.py":
                target = os.path.join(rest[0], name)
                if os.path.exists(target):
                    print(f"kept   {target} (already there)")
                    continue
                shutil.copyfile(os.path.join(hfs.examples_dir(), name), target)
                print(f"copied {target}")
                copied += 1
        return 0
    if cmd == "library" and len(rest) <= 1:
        from hfs import library
        items = library.scripts()
        if rest == ["--tsv"]:
            # For the desktop program: one script per line, fields separated by \x1f, line breaks in the description as \x1e.
            for it in items:
                print("\x1f".join([it["category"], it["file"], it["path"], it["title"], it["needs"], it["description"].replace("\r", "").replace("\n", "\x1e")]))
            return 0
        if rest == ["--json"]:
            import json
            print(json.dumps(items))
            return 0
        if not rest:
            cat = None
            for it in items:
                if it["category"] != cat:
                    cat = it["category"]
                    print(f"\n{cat}")
                print(f"  {it['file']:<34} {it['title']}")
            print(f"\n{len(items)} scripts. Run one: python -m hfs run SCRIPT.py --case CASE [options]  (add -h after the script for its options)")
            return 0
        import os
        import shutil
        copied = kept = 0
        for it in items:
            target_dir = os.path.join(rest[0], it["folder"])
            os.makedirs(target_dir, exist_ok=True)
            target = os.path.join(target_dir, it["file"])
            if os.path.exists(target):
                kept += 1
                continue
            shutil.copyfile(it["path"], target)
            copied += 1
        print(f"copied {copied} script(s) to {rest[0]}, kept {kept} already there")
        return 0
    if cmd == "run" and rest:
        script, args = rest[0], rest[1:]
        case = None
        if "--case" in args:
            i = args.index("--case")
            if i + 1 >= len(args):
                print("--case needs a path", file=sys.stderr)
                return 2
            case = hfs.open(args[i + 1])
            args = args[:i] + args[i + 2:]
        sys.argv = [script, *args]
        try:
            runpy.run_path(script, init_globals={"hfs": hfs, "case": case, "args": args}, run_name="__main__")
        except hfs.HfsError as e:
            print(f"hfs: {e}", file=sys.stderr)
            return 1
        return 0
    print(USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
