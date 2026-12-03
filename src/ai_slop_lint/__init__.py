"""AI Slop Lint: static AST analyzer for LLM-generated code smells and slopsquatting."""

from .linter import SlopFinding, SlopReport, lint_path, lint_source

__all__ = ["SlopFinding", "SlopReport", "lint_path", "lint_source"]
__version__ = "0.1.0"
