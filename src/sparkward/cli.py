"""Command-line interface for sparkward."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .audit import audit_sources, collect_files
from .checks import InputError
from .report import FAIL_ON, FORMATS, build_result, render
from .rules import RULES, rule_list
from .samples import sample_bytes, sample_name

EXIT_OK = 0
EXIT_GATE = 1
EXIT_BAD_INPUT = 2


class CliError(Exception):
    """Bad command-line input."""


def _add_output_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help="report format: text (default), json, markdown or sarif",
    )
    p.add_argument(
        "--fail-on",
        choices=FAIL_ON,
        default="error",
        help="exit 1 when a finding of this severity or worse exists (default: error)",
    )
    p.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="suppress a rule everywhere (repeatable, or comma-separated)",
    )
    p.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sparkward",
        description="Statically audit PySpark code without installing PySpark or Spark.",
    )
    parser.add_argument("--version", action="version", version=f"sparkward {__version__}")
    sub = parser.add_subparsers(dest="command")

    audit = sub.add_parser("audit", help="audit PySpark files or directories of .py files")
    audit.add_argument(
        "paths",
        nargs="+",
        help="Python files or directories (a directory is searched recursively for .py files)",
    )
    _add_output_flags(audit)

    rules = sub.add_parser("rules", help="list the rule catalog")
    rules.add_argument("--json", action="store_true", help="JSON output")

    demo = sub.add_parser("demo", help="audit the bundled sample PySpark job with planted issues")
    demo.add_argument("--clean", action="store_true", help="use the clean sample instead")
    _add_output_flags(demo)
    return parser


def _disabled(ids: list[str]) -> set[str]:
    out: set[str] = set()
    for item in ids:
        for part in item.split(","):
            part = part.strip()
            if not part:
                continue
            if part not in RULES:
                raise CliError(f"unknown rule id {part!r} in --ignore")
            out.add(part)
    return out


def _emit(text: str, output: str | None) -> None:
    if output:
        try:
            Path(output).write_text(text, encoding="utf-8")
        except OSError as exc:
            raise CliError(f"cannot write {output}: {exc.strerror or exc}") from exc
    else:
        sys.stdout.write(text)


def _rules(as_json: bool) -> int:
    rules = rule_list()
    if as_json:
        sys.stdout.write(json.dumps(rules, indent=2) + "\n")
        return EXIT_OK
    wid = max(len(r["id"]) for r in rules)
    wsev = max(len(r["severity"]) for r in rules)
    wcat = max(len(r["category"]) for r in rules)
    sys.stdout.write(f"{'RULE':<{wid}}  {'SEVERITY':<{wsev}}  {'CATEGORY':<{wcat}}  DESCRIPTION\n")
    for r in rules:
        sys.stdout.write(
            f"{r['id']:<{wid}}  {r['severity']:<{wsev}}  {r['category']:<{wcat}}  {r['description']}\n"
        )
    counts = {s: sum(1 for r in rules if r["severity"] == s) for s in ("error", "warning", "info")}
    sys.stdout.write(
        f"\n{len(rules)} rules: {counts['error']} error, {counts['warning']} warning,"
        f" {counts['info']} info.\n"
    )
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_BAD_INPUT
    try:
        if args.command == "rules":
            return _rules(args.json)
        ignore = _disabled(args.ignore)
        if args.command == "audit":
            sources = collect_files(args.paths)
        else:
            which = "clean" if args.clean else "planted"
            sources = [(sample_name(which), sample_bytes(which))]
        result = build_result(audit_sources(sources, ignore), args.fail_on)
        _emit(render(result, args.format), args.output)
        return EXIT_GATE if result["failed"] else EXIT_OK
    except (CliError, InputError) as exc:
        sys.stderr.write(f"sparkward: error: {exc}\n")
        return EXIT_BAD_INPUT
    except BrokenPipeError:  # pragma: no cover
        return EXIT_OK
