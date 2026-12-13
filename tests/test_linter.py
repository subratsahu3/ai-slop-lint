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


def test_syntax_error_placeholder_empty_stub_and_missing_path(tmp_path: Path) -> None:
    import pytest
    from ai_slop_lint.linter import lint_path

    broken = lint_source("def bad(:\n    pass\n", filename="broken.py")
    assert [f.rule for f in broken] == ["SLOP000"]

    sample_dir = tmp_path / "pkg"
    sample_dir.mkdir()
    (sample_dir / "stub.py").write_text(
        "# TODO implement validation\ndef empty_fn():\n    pass\n",
        encoding="utf-8",
    )
    rep = lint_path(sample_dir)
    rules = {f.rule for f in rep.findings}
    assert "SLOP004" in rules
    assert "SLOP005" in rules
    assert rep.files_scanned == 1
    assert rep.slop_score > 0

    with pytest.raises(FileNotFoundError):
        lint_path(tmp_path / "does_not_exist.py")
