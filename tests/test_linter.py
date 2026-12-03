"""Tests for ai-slop-lint AST analyzer and CLI."""

from __future__ import annotations

import json
from pathlib import Path

from ai_slop_lint.cli import main
from ai_slop_lint.linter import lint_source


def test_detects_slopsquatting_swallowed_exceptions_and_duplicates() -> None:
    code = """
import reqeusts

def helper_a(x):
    # increment x
    y = x + 1
    return y

def helper_b(x):
    y = x + 1
    return y

def risky():
    try:
        return helper_a(1)
    except Exception:
        pass
"""
    findings = lint_source(code, filename="bad.py")
    rules = {f.rule for f in findings}
    assert "SLOP001" in rules  # reqeusts -> requests slopsquat
    assert "SLOP002" in rules  # except: pass
    assert "SLOP003" in rules  # obvious comment
    assert "SLOP006" in rules  # duplicate AST helper


def test_cli_fail_above_returns_2(tmp_path: Path, capsys) -> None:
    f = tmp_path / "slop.py"
    f.write_text("import pandass\ntry:\n  pass\nexcept:\n  pass\n", encoding="utf-8")
    rc = main([str(f), "--format", "json", "--fail-above", "10"])
    assert rc == 2
    data = json.loads(capsys.readouterr().out)
    assert data["slop_score"] > 10
