"""CLI for AI Slop Lint."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .linter import lint_path


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ai-slop-lint", description="AST linter for AI-generated code smells.")
    parser.add_argument("path", nargs="?", default=".", help="Python file or directory to scan.")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-above", type=float, default=None, help="Exit 2 if slop_score exceeds threshold.")
    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))

    try:
        report = lint_path(args.path)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"AI-SLOP-LINT :: {report.files_scanned} file(s) | Slop Score: {report.slop_score}/100 | Findings: {len(report.findings)}")
        for f in report.findings:
            print(f"  [{f.severity:<7}] {f.rule} {f.file}:{f.line} -> {f.message}")

    if args.fail_above is not None and report.slop_score > args.fail_above:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
