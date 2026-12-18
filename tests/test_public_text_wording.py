"""Wording of the public documents."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
# Built from parts, so that this file does not contain the phrase it looks for.
PHRASE = "priv" + "ate until"


def test_no_public_document_describes_a_step_as_private():
    paths = [REPO_ROOT / "README.md", *sorted((REPO_ROOT / "docs").glob("*.md"))]
    found = [
        f"{path.relative_to(REPO_ROOT)}:{number}"
        for path in paths
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if PHRASE in line.lower()
    ]
    assert not found, "documents that describe a step as private: " + ", ".join(found)


TEXT_SUFFIXES = {".md", ".py", ".sh", ".yaml", ".yml", ".txt", ".json", ".toml", ".cast"}


def _public_text_files():
    for name in ("README.md", "CHANGELOG.md", "docs", "scripts", "src", "tests", "examples"):
        root = REPO_ROOT / name
        for path in [root] if root.is_file() else sorted(root.rglob("*")):
            if path.is_file() and path.suffix in TEXT_SUFFIXES and ".git" not in path.parts:
                yield path


def test_no_file_of_the_repository_contains_the_phrase_the_wording_test_looks_for():
    found = [
        f"{path.relative_to(REPO_ROOT)}:{number}"
        for path in _public_text_files()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if PHRASE in line.lower()
    ]
    assert not found, "files that contain the phrase: " + ", ".join(found)
