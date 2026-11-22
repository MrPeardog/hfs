"""`python -m hfs`: running scripts with a case open, and the info command."""

from __future__ import annotations

import subprocess
import sys
import textwrap

import hfs

from conftest import md5, CONTENT


def run(*args: str):
    return subprocess.run([sys.executable, "-m", "hfs", *args], capture_output=True, text=True, timeout=120)


def test_script_runs_with_the_case_open(case, tmp_path):
    script = tmp_path / "s.py"
    script.write_text(textwrap.dedent("""
        import sys
        # `hfs`, `case` and `args` are provided by the runner.
        live = list(case.files(deleted=False))   # files() includes deleted files unless told otherwise
        total = sum(f.size for f in live)
        print("files:", len(live), "bytes:", total, "args:", args, "argv:", sys.argv[1:])
        case.bookmark("seen by script", path="HELLO.TXT")
        case.save_table("script_out", [{"n": total}])
    """))
    r = run("run", str(script), "--case", case.path, "alpha", "beta")
    assert r.returncode == 0, r.stderr
    expected_total = sum(len(v) for v in CONTENT.values()) + 11 + 5000
    assert f"files: 6 bytes: {expected_total} args: ['alpha', 'beta'] argv: ['alpha', 'beta']" in r.stdout, r.stdout
    reopened = hfs.open(case.path)
    assert [b["comment"] for b in reopened.bookmarks()] == ["seen by script"]
    assert reopened.scalar("SELECT n FROM x_script_out") == expected_total


def test_script_without_a_case_gets_none(tmp_path):
    script = tmp_path / "s.py"
    script.write_text("print('case is', case, 'and hashing works:', hfs.hash_bytes(b'abc')['md5'])\n")
    r = run("run", str(script))
    assert r.returncode == 0, r.stderr
    assert "case is None and hashing works: 900150983cd24fb0d6963f7d28e17f72" in r.stdout


def test_engine_errors_are_reported_without_a_traceback(case, tmp_path):
    script = tmp_path / "s.py"
    script.write_text("case.bookmark('x', path='no/such/file.txt')\n")
    r = run("run", str(script), "--case", case.path)
    assert r.returncode == 1 and "no file at" in r.stderr and "Traceback" not in r.stderr


def test_other_exceptions_keep_their_traceback(tmp_path):
    script = tmp_path / "s.py"
    script.write_text("raise ValueError('boom')\n")
    r = run("run", str(script))
    assert r.returncode != 0 and "ValueError: boom" in r.stderr


def test_usage_info_and_version(case):
    assert run().returncode == 2
    assert "python -m hfs run" in run("--help").stdout
    assert run("--version").stdout.strip() == f"hfs {hfs.__version__}"
    info = run("info", case.path)
    assert info.returncode == 0 and "files" in info.stdout and "Test" in info.stdout
    bad = run("run", "x.py", "--case")
    assert bad.returncode == 2 and "--case needs a path" in bad.stderr
    assert run("frobnicate").returncode == 2
