# AI Slop Lint

**Live Interactive Website (24/7):** [https://subratsahu3.github.io/ai-slop-lint/](https://subratsahu3.github.io/ai-slop-lint/)

Static AST analyzer for LLM-generated code smells and slopsquatting imports.

## Rules
- **`SLOP001` (Slopsquatting Defense):** Flags imports within Levenshtein distance `1–2` of top PyPI packages (e.g., `reqeusts`, `pandass`, `urlib3`).
- **`SLOP002` (Error Swallowing):** Catches `except:` / `except Exception:` blocks containing only `pass`, `...`, or `return None`.
- **`SLOP003` (Redundant Comments):** Flags comments restating obvious next lines (`# increment ...`).
- **`SLOP004` / `SLOP005` (Placeholder Stubs):** Detects `TODO/PLACEHOLDER` comments and `pass`-only stubs.
- **`SLOP006` (Duplicate Logic):** Hashes normalized function ASTs to spot duplicated helpers.

## Quick Start

```bash
pip install -e .
ai-slop-lint . --fail-above 30
```

## Run Tests

```bash
python -m pytest -v
```

## Author
Subrat Sahu ([@subratsahu3](https://github.com/subratsahu3)) — `subratsahu195@gmail.com`
