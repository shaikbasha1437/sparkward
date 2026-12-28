"""Public audit API: read files, analyze them and apply suppressions."""

from __future__ import annotations

import ast
import io
import re
import tokenize
from pathlib import Path
from typing import Any

from .checks import SKIP_DIRS, FileResult, InputError, analyze_tree, finding
from .rules import SEV_ORDER

SUPPRESS = re.compile(r"#\s*sparkward:\s*ignore(?:\s*=\s*([A-Za-z0-9_,\-\s]*))?")


def _read_source(data: bytes, path: str) -> tuple[str | None, dict | None]:
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    except SyntaxError as exc:
        return None, finding("syntax-error", path, 1, 1, "Cannot decode the file: " + exc.msg + ".")
    try:
        text = data.decode(encoding)
    except (UnicodeDecodeError, LookupError) as exc:
        return None, finding(
            "syntax-error", path, 1, 1, "Cannot decode the file: " + str(exc) + "."
        )
    if text.startswith("\ufeff"):
        text = text[1:]
    return text, None


def parse_suppressions(source: str) -> dict[int, list[set[str] | None]]:
    """Map line number -> list of rule sets suppressed on that line (None = every rule)."""
    out: dict[int, list[set[str] | None]] = {}
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type != tokenize.COMMENT:
                continue
            m = SUPPRESS.search(tok.string)
            if not m:
                continue
            raw = m.group(1)
            if raw is None or not raw.strip():
                rules: set[str] | None = None
            else:
                rules = {r.strip() for r in raw.split(",") if r.strip()}
            out.setdefault(tok.start[0], []).append(rules)
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    return out


def analyze_source(source: str, path: str) -> FileResult:
    result = FileResult(path, source)
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as exc:
        msg = exc.msg or "invalid syntax"
        result.findings.append(
            finding(
                "syntax-error", path, exc.lineno or 1, exc.offset or 1, "Syntax error: " + msg + "."
            )
        )
        return result
    except (ValueError, RecursionError, MemoryError) as exc:
        result.findings.append(
            finding("syntax-error", path, 1, 1, "Cannot parse the file: " + str(exc) + ".")
        )
        return result
    return analyze_tree(path, source, tree)


def analyze_bytes(data: bytes, path: str) -> FileResult:
    text, problem = _read_source(data, path)
    if text is None:
        result = FileResult(path, "")
        assert problem is not None
        result.findings.append(problem)
        return result
    return analyze_source(text, path)


def _apply_suppressions(model: FileResult, ignore: set[str]) -> tuple[list[dict], list[dict]]:
    sup = parse_suppressions(model.source) if model.source else {}
    active: list[dict] = []
    suppressed: list[dict] = []
    for f in model.findings:
        if f["rule"] in ignore:
            suppressed.append({**f, "suppressed_by": "--ignore"})
            continue
        by = None
        for ln in (f["line"], f["line"] - 1):
            for rules in sup.get(ln, []):
                if rules is None or f["rule"] in rules:
                    by = "inline comment on line " + str(ln)
                    break
            if by:
                break
        if by:
            suppressed.append({**f, "suppressed_by": by})
        else:
            active.append(f)
    return active, suppressed


def _sort_key(f: dict) -> tuple:
    return (f["line"], f["column"], SEV_ORDER[f["severity"]], f["rule"])


def audit_sources(
    sources: list[tuple[str, bytes]], ignore: set[str] | None = None
) -> dict[str, Any]:
    """Audit (label, bytes) pairs."""
    ignore = ignore or set()
    files = []
    for label, data in sources:
        m = analyze_bytes(data, label)
        unique: list[dict] = []
        keys = set()
        for f in m.findings:
            k = (f["rule"], f["line"], f["column"], f["message"])
            if k not in keys:
                keys.add(k)
                unique.append(f)
        m.findings = unique
        active, suppressed = _apply_suppressions(m, ignore)
        active.sort(key=_sort_key)
        suppressed.sort(key=_sort_key)
        files.append(
            {
                "path": m.path,
                "spark_file": m.is_spark,
                "sessions": m.sessions,
                "findings": active,
                "suppressed": suppressed,
            }
        )
    return {"files": files}


def collect_files(paths: list[str]) -> list[tuple[str, bytes]]:
    """Expand files and directories into (label, bytes) pairs."""
    if not paths:
        raise InputError("no paths given")
    sources: list[tuple[str, bytes]] = []
    seen: set[Path] = set()
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            found = []
            for f in p.rglob("*.py"):
                rel = f.relative_to(p)
                if any(part in SKIP_DIRS for part in rel.parts[:-1]):
                    continue
                if f.is_file():
                    found.append(f)
            if not found:
                raise InputError("no Python files found in " + raw)
            candidates = sorted(found, key=lambda f: f.as_posix())
        elif p.is_file():
            candidates = [p]
        else:
            raise InputError("path not found: " + raw)
        for f in candidates:
            key = f.resolve()
            if key in seen:
                continue
            seen.add(key)
            try:
                data = f.read_bytes()
            except OSError as exc:
                raise InputError(
                    "cannot read " + f.as_posix() + ": " + (exc.strerror or str(exc))
                ) from exc
            sources.append((f.as_posix(), data))
    return sources


def audit_paths(paths: list[str], ignore: set[str] | None = None) -> dict[str, Any]:
    """Audit files and directories given as paths."""
    return audit_sources(collect_files(paths), ignore)


__all__ = ["InputError", "audit_paths", "audit_sources", "collect_files"]
