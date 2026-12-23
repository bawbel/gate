"""The README says that it describes unreleased code, under Status, at step 1 and at step 3 (#359).

`environment.allow` is in the code of `develop` and `main` and in no release. Under 0.2.0rc1
and 0.1.0 the manifest of step 3 is refused ("Additional properties are not allowed
('environment' was unexpected)", exit 1 for `serve` and `serve --learn`), and an upstream
server receives the gate's whole environment. These tests keep the note where a reader meets
those claims. The last test fails on the next version change: that is the moment to remove the
note, because the README then describes a release.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
README = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
INIT = (REPO_ROOT / "src" / "bawbel_gate" / "__init__.py").read_text(encoding="utf-8")

RC1_README = "https://github.com/bawbel/gate/blob/v0.2.0rc1/README.md"
V010_README = "https://github.com/bawbel/gate/blob/v0.1.0/README.md"


def _section(heading: str, level: int) -> str:
    """From a heading line to the next heading of the same or a higher level."""
    pattern = rf"^{'#' * level} {re.escape(heading)}[^\n]*\n(.*?)(?=^#{{1,{level}}} )"
    found = re.search(pattern, README, re.S | re.M)
    assert found, f"README.md has no level {level} heading that starts with {heading!r}"
    return found.group(1)


def _flat(text: str) -> str:
    """The text on one line, with the quote marker of each wrapped line of a note removed."""
    return " ".join(re.sub(r"^> ?", "", text, flags=re.M).split())


def _note_lines_before_the_first_code_block(section: str) -> list[str]:
    before = section.split("```", 1)[0]
    return [line for line in before.splitlines() if line.startswith("> ")]


def test_the_status_note_says_the_page_describes_unreleased_code():
    note = _flat(_section("Status", 2))
    assert "This page describes unreleased code." in note
    assert "`environment.allow` is not in 0.2.0rc1 or 0.1.0." in note


def test_the_status_note_says_what_those_versions_do():
    note = _flat(_section("Status", 2))
    assert "pass the gate's whole environment to every upstream server" in note
    assert "refuse a manifest that has an `environment` member" in note


def test_the_status_note_sends_a_reader_of_those_versions_to_their_readme():
    note = _flat(_section("Status", 2))
    assert "If you installed one of them, follow the README of that version" in note
    assert f"]({RC1_README})" in note and f"]({V010_README})" in note


def test_the_status_note_comes_before_the_description_of_the_status():
    status = _section("Status", 2)
    assert status.lstrip().startswith("> **This page describes unreleased code.**")


def test_step_1_carries_the_note_in_one_line_before_its_code():
    lines = _note_lines_before_the_first_code_block(_section("1. Write gate.yaml", 3))
    assert len(lines) == 1, lines
    line = lines[0]
    assert "`environment.allow` is not in 0.2.0rc1 or 0.1.0" in line
    assert "pass the gate's whole environment to every upstream server" in line
    assert f"]({RC1_README})" in line and f"]({V010_README})" in line


def test_step_3_carries_the_note_in_one_line_before_its_manifest():
    lines = _note_lines_before_the_first_code_block(_section("3. Learn", 3))
    assert len(lines) == 1, lines
    line = lines[0]
    assert "the manifest below has an `environment` member" in line
    assert "0.2.0rc1 and 0.1.0 refuse" in line
    assert "`serve` and `serve --learn` exit 1" in line
    assert f"]({RC1_README})" in line and f"]({V010_README})" in line


def test_the_manifest_of_step_3_is_the_one_the_note_is_about():
    block = re.search(r"```yaml\n(.*?)```", _section("3. Learn", 3), re.S)
    assert block, "step 3 has no yaml block"
    assert re.search(r"^environment:\n  allow: \[", block.group(1), re.M)


def test_the_note_is_removed_when_the_version_changes():
    version = re.search(r'^__version__ = "([^"]+)"', INIT, re.M)
    assert version, "no __version__ in src/bawbel_gate/__init__.py"
    assert version.group(1) == "0.2.0rc1", (
        f"The version is now {version.group(1)}. The README note says that `environment.allow` is "
        "unreleased and names 0.2.0rc1 as the newest release. If this version contains "
        "`environment.allow`, remove the note under Status, at step 1 and at step 3, and delete "
        "tests/test_readme_unreleased_note.py."
    )
