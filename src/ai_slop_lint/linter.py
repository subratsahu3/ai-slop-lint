"""AST-based static analyzer for AI-generated anti-patterns and slopsquatted imports."""

from __future__ import annotations

import ast
import hashlib
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

_POPULAR_PYPI = (
    "requests",
    "urllib3",
    "httpx",
    "aiohttp",
    "numpy",
    "pandas",
    "scipy",
    "fastapi",
    "flask",
    "django",
    "pydantic",
    "sqlalchemy",
    "pytest",
    "boto3",
    "click",
    "rich",
    "typer",
    "yaml",
    "cryptography",
    "bs4",
    "openai",
    "anthropic",
    "torch",
    "transformers",
)

_OBVIOUS_COMMENT_RE = re.compile(
    r"^\s*#\s*(?:increment|decrement|initialize|create|return|loop|iterate|check|set|get|import|define)\b",
    re.IGNORECASE,
)
_TODO_RE = re.compile(r"#.*\b(TODO|FIXME|PLACEHOLDER|IMPLEMENT ME)\b", re.IGNORECASE)
_SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", "dist", "build", ".pytest_cache"}


@dataclass(frozen=True)
class SlopFinding:
    rule: str
    severity: str
    file: str
    line: int
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SlopReport:
    target: str
    files_scanned: int
    slop_score: float
    findings: list[SlopFinding]

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "slop_score": self.slop_score,
            "findings": [f.to_dict() for f in self.findings],
        }


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + (0 if ca == cb else 1)))
        prev = curr
    return prev[-1]


def _normalize_ast_dump(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    clone = ast.FunctionDef(
        name="FN",
        args=fn.args,
        body=fn.body,
        decorator_list=[],
        returns=None,
    )
    return hashlib.sha256(ast.dump(clone, annotate_fields=False).encode("utf-8")).hexdigest()


def _is_swallowing_handler(handler: ast.ExceptHandler) -> bool:
    if len(handler.body) != 1:
        return False
    stmt = handler.body[0]
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis:
        return True
    if isinstance(stmt, ast.Return) and (stmt.value is None or (isinstance(stmt.value, ast.Constant) and stmt.value.value is None)):
        return True
    return False


def lint_source(source: str, filename: str = "<snippet>", *, local_modules: set[str] | None = None) -> list[SlopFinding]:
    """Inspect a single Python source string for LLM anti-patterns."""
    findings: list[SlopFinding] = []
    stdlib = getattr(sys, "stdlib_module_names", set())
    known_local = local_modules or set()

    lines = source.splitlines()
    for lineno, line in enumerate(lines, start=1):
        if _TODO_RE.search(line):
            findings.append(
                SlopFinding("SLOP004", "WARNING", filename, lineno, "Unfinished LLM placeholder comment (TODO/FIXME/PLACEHOLDER).")
            )
        elif _OBVIOUS_COMMENT_RE.match(line) and lineno < len(lines):
            next_code = lines[lineno].strip()
            if next_code and not next_code.startswith("#"):
                findings.append(
                    SlopFinding("SLOP003", "INFO", filename, lineno, f"Redundant comment restating next line: '{line.strip()[:60]}'.")
                )

    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        findings.append(SlopFinding("SLOP000", "ERROR", filename, exc.lineno or 1, f"SyntaxError: {exc.msg}"))
        return findings

    seen_fn_hashes: dict[str, tuple[str, int]] = {}

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [alias.name.split(".")[0] for alias in node.names] if isinstance(node, ast.Import) else ([node.module.split(".")[0]] if node.module else [])
            for mod in names:
                if mod in stdlib or mod in known_local or mod in _POPULAR_PYPI:
                    continue
                for pop in _POPULAR_PYPI:
                    dist = _levenshtein(mod.lower(), pop)
                    if 1 <= dist <= 2:
                        findings.append(
                            SlopFinding(
                                "SLOP001",
                                "ERROR",
                                filename,
                                node.lineno,
                                f"Potential slopsquatting/hallucinated import '{mod}' (edit distance {dist} from '{pop}').",
                            )
                        )
                        break

        elif isinstance(node, ast.ExceptHandler):
            if _is_swallowing_handler(node):
                findings.append(
                    SlopFinding(
                        "SLOP002",
                        "ERROR",
                        filename,
                        node.lineno,
                        "Silent error-swallowing except block (pass / ... / return None).",
                    )
                )

        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                findings.append(
                    SlopFinding("SLOP005", "WARNING", filename, node.lineno, f"Empty stub function '{node.name}'.")
                )
            elif len(node.body) >= 2:
                h = _normalize_ast_dump(node)
                if h in seen_fn_hashes:
                    orig_name, orig_line = seen_fn_hashes[h]
                    findings.append(
                        SlopFinding(
                            "SLOP006",
                            "WARNING",
                            filename,
                            node.lineno,
                            f"Duplicate helper logic: '{node.name}' shares identical AST structure with '{orig_name}' (line {orig_line}).",
                        )
                    )
                else:
                    seen_fn_hashes[h] = (node.name, node.lineno)

    findings.sort(key=lambda f: (f.file, f.line, f.rule))
    return findings


def lint_path(target_path: str | Path) -> SlopReport:
    """Lint a Python file or directory tree."""
    root = Path(target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")

    py_files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*.py") if not any(part in _SKIP_DIRS for part in p.parts)
    )
    local_mods = {p.stem for p in py_files}
    all_findings: list[SlopFinding] = []
    for p in py_files:
        rel = p.name if root.is_file() else p.relative_to(root).as_posix()
        text = p.read_text(encoding="utf-8", errors="replace")
        all_findings.extend(lint_source(text, filename=rel, local_modules=local_mods))

    weights = {"ERROR": 18.0, "WARNING": 8.0, "INFO": 3.0}
    raw_penalty = sum(weights.get(f.severity, 5.0) for f in all_findings)
    score = round(min(100.0, raw_penalty / max(1, len(py_files) * 0.5)), 1) if py_files else 0.0
    return SlopReport(target=str(root), files_scanned=len(py_files), slop_score=score, findings=all_findings)
