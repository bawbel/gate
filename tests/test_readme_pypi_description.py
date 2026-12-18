"""The README is the PyPI long description, so it holds no Mermaid block (#324)."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
MERMAID_FENCE = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*\{?mermaid\b", re.I | re.M)


def test_the_readme_is_the_long_description_pypi_shows():
    match = re.search(r'^readme\s*=\s*"([^"]+)"', PYPROJECT, re.M)
    assert match, "pyproject.toml sets no readme"
    assert match.group(1) == "README.md"


def test_the_readme_has_no_mermaid_block():
    # PyPI renders the long description with readme_renderer, which does not run Mermaid:
    # a block would show as source text. ARCHITECTURE.md is not the long description.
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    found = [readme[: m.start()].count("\n") + 1 for m in MERMAID_FENCE.finditer(readme)]
    assert not found, f"README.md has a Mermaid block at line {found}; use a text diagram"


def test_the_pattern_finds_the_fences_it_is_meant_to_find():
    for fence in ("```mermaid", "````mermaid", "~~~mermaid", "  ``` mermaid", "```{mermaid}"):
        assert MERMAID_FENCE.search(f"text\n{fence}\nflowchart TD\n"), fence
    for text in ("```text\nflowchart TD\n", "a mermaid word in prose\n", "``` python\n"):
        assert not MERMAID_FENCE.search(text), text
