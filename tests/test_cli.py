"""Command line, file collection and report formats."""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

from sparkward import __version__, audit_paths
from sparkward.checks import InputError
from sparkward.cli import main
from sparkward.rules import RULES


def run(args: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


def test_version():
    with pytest.raises(SystemExit) as exc:
        run(["--version"])
    assert exc.value.code == 0


def test_no_command_prints_help():
    code, out, _ = run([])
    assert code == 2
    assert "audit" in out


def test_rules_text_and_json():
    code, out, _ = run(["rules"])
    assert code == 0
    for rule in RULES:
        assert rule in out
    assert "19 rules: 5 error, 10 warning, 4 info." in out
    code, out, _ = run(["rules", "--json"])
    data = json.loads(out)
    assert len(data) == 19
    assert data[0]["id"] == "syntax-error"


def test_demo_exit_codes():
    code, out, _ = run(["demo"])
    assert code == 1
    assert "Result: FAIL" in out
    code, out, _ = run(["demo", "--clean"])
    assert code == 0
    assert "No issues found." in out
    code, _, _ = run(["demo", "--fail-on", "none"])
    assert code == 0


@pytest.mark.parametrize("fmt", ["json", "sarif"])
def test_demo_json_formats(fmt):
    _, out, _ = run(["demo", "--format", fmt, "--fail-on", "none"])
    data = json.loads(out)
    if fmt == "sarif":
        assert data["version"] == "2.1.0"
        assert data["runs"][0]["tool"]["driver"]["name"] == "sparkward"
        assert len(data["runs"][0]["results"]) == 24
    else:
        assert data["tool"] == "sparkward"
        assert data["version"] == __version__
        assert data["summary"]["error"] == 6


def test_demo_markdown():
    _, out, _ = run(["demo", "--format", "markdown", "--fail-on", "none"])
    assert out.startswith("## sparkward: PySpark code audit (pass)")
    assert "| Severity | Rule |" in out
    _, out, _ = run(["demo", "--clean", "--format", "markdown"])
    assert "No unsuppressed issues found." in out
    assert "(pass)" in out


def test_ignore_flags():
    _, out, _ = run(["demo", "--ignore", "hardcoded-secret,sql-injection", "--format", "json"])
    data = json.loads(out)
    assert data["summary"]["error"] == 2
    assert data["summary"]["suppressed"] == 4
    _, out, _ = run(["demo", "--ignore", "select-star", "--ignore", "cross-join"])
    assert "Suppressed:" in out


def test_unknown_ignore():
    code, _, err = run(["demo", "--ignore", "nope"])
    assert code == 2
    assert "unknown rule id 'nope'" in err


def test_audit_paths(tmp_path: Path):
    jobs = tmp_path / "jobs"
    (jobs / "pkg").mkdir(parents=True)
    (jobs / ".venv").mkdir()
    (jobs / "a.py").write_text("from pyspark.sql import SparkSession\ndf.collect()\n")
    (jobs / "pkg" / "b.py").write_text("import pyspark\ndf.show()\n")
    (jobs / ".venv" / "c.py").write_text("import pyspark\ndf.collect()\n")
    (jobs / "notes.txt").write_text("ignored\n")
    code, out, _ = run(["audit", str(jobs)])
    assert code == 1
    assert "unbounded-collect" in out
    assert "debug-output" in out
    assert "c.py" not in out
    assert "Summary: 1 error, 0 warning, 1 info in 2 files" in out

    single = tmp_path / "one.py"
    single.write_text("x = 1\n")
    code, out, _ = run(["audit", str(single), str(jobs / "a.py")])
    assert code == 1
    assert "No PySpark usage found; skipped." in out

    result = audit_paths([str(jobs / "a.py"), str(jobs / "a.py")])
    assert len(result["files"]) == 1


def test_output_file(tmp_path: Path):
    target = tmp_path / "report.sarif"
    code, out, _ = run(["demo", "--format", "sarif", "-o", str(target)])
    assert code == 1
    assert out == ""
    assert json.loads(target.read_text())["version"] == "2.1.0"
    code, _, err = run(["demo", "-o", str(tmp_path / "missing" / "r.txt")])
    assert code == 2
    assert "cannot write" in err


def test_bad_paths(tmp_path: Path):
    code, _, err = run(["audit", str(tmp_path / "missing.py")])
    assert code == 2
    assert "path not found" in err
    empty = tmp_path / "empty"
    empty.mkdir()
    code, _, err = run(["audit", str(empty)])
    assert code == 2
    assert "no Python files found" in err
    with pytest.raises(InputError):
        audit_paths([])


def test_unreadable_file(tmp_path: Path, monkeypatch):
    f = tmp_path / "x.py"
    f.write_text("import pyspark\n")

    def boom(self):
        raise OSError(13, "Permission denied")

    monkeypatch.setattr(Path, "read_bytes", boom)
    with pytest.raises(InputError):
        audit_paths([str(f)])


def test_fail_on_levels(tmp_path: Path):
    f = tmp_path / "warn.py"
    f.write_text("import pyspark\ndf.show(1)\nfrom pyspark.sql.functions import *\n")
    assert run(["audit", str(f)])[0] == 0
    assert run(["audit", str(f), "--fail-on", "warning"])[0] == 1
    g = tmp_path / "info.py"
    g.write_text("import pyspark\ndf.show()\n")
    assert run(["audit", str(g), "--fail-on", "warning"])[0] == 0
    assert run(["audit", str(g), "--fail-on", "info"])[0] == 1


def test_suppressed_only_text(tmp_path: Path):
    f = tmp_path / "s.py"
    f.write_text("import pyspark\ndf.show()  # sparkward: ignore\n")
    code, out, _ = run(["audit", str(f)])
    assert code == 0
    assert "No unsuppressed issues found." in out


def test_module_entrypoint():
    import runpy
    import sys

    argv = sys.argv
    sys.argv = ["sparkward", "rules"]
    try:
        with redirect_stdout(io.StringIO()):
            with pytest.raises(SystemExit) as exc:
                runpy.run_module("sparkward", run_name="__main__")
    finally:
        sys.argv = argv
    assert exc.value.code == 0


def test_samples_unknown():
    from sparkward.samples import sample_bytes, sample_name

    with pytest.raises(ValueError):
        sample_bytes("other")
    assert sample_name("clean") == "samples/clean_job.py"


def test_null_bytes_source():
    from sparkward.audit import audit_sources

    found = audit_sources([("n.py", b"import pyspark\x00\n")])["files"][0]["findings"]
    assert found and found[0]["rule"] == "syntax-error"
