"""Wording of the public documents."""

from __future__ import annotations

import re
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


AVE_GOVERNANCE = "https://github.com/aveproject/ave/blob/main/GOVERNANCE.md"
AVE_SENTENCE = (
    "AVE is an open classification of agent attack behavior. It was started, and is currently "
    "maintained, by the maintainer of Bawbel. It has its own "
    f"[repository and rules]({AVE_GOVERNANCE}), and any tool can use it."
)
AVE_SEPARATE = "separate project, also maintained by the maintainer of Bawbel"


def _flat(path: Path) -> str:
    return " ".join(path.read_text(encoding="utf-8").split())


def _markdown_documents():
    for name in ("README.md", "SECURITY.md", "CONTRIBUTING.md", "ARCHITECTURE.md", "DESIGN.md"):
        yield REPO_ROOT / name
    yield from sorted((REPO_ROOT / "docs").rglob("*.md"))


def test_no_document_calls_ave_an_independent_project():
    """AVE has one maintainer, who also maintains Bawbel, so no document says independent."""
    found = [
        str(path.relative_to(REPO_ROOT))
        for path in _markdown_documents()
        if re.search(r"independent\s+(AVE\s+)?project", _flat(path), re.I)
    ]
    assert not found, "documents that call AVE an independent project: " + ", ".join(found)


def test_the_readme_says_who_maintains_ave_once_and_links_the_governance_file():
    assert _flat(REPO_ROOT / "README.md").count(AVE_SENTENCE) == 1


def test_no_other_document_repeats_the_sentence_about_who_maintains_ave():
    found = [
        str(path.relative_to(REPO_ROOT))
        for path in _markdown_documents()
        if path.name != "README.md" and "is currently maintained, by the maintainer" in _flat(path)
    ]
    assert not found, "documents that repeat the README sentence: " + ", ".join(found)


def test_the_four_places_that_pointed_at_the_ave_project_say_it_is_separate_and_who_maintains_it():
    for name in ("SECURITY.md", "CONTRIBUTING.md", "ARCHITECTURE.md", "DESIGN.md"):
        assert AVE_SEPARATE in _flat(REPO_ROOT / name), name
