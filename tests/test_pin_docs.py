"""What the README, the guides and the demo recording say about the pin and the output streams."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _read(*parts: str) -> str:
    return REPO_ROOT.joinpath(*parts).read_text(encoding="utf-8")


def _row(text: str, start: str) -> str:
    match = re.search(rf"^\| {re.escape(start)}.*$", text, re.M)
    assert match, f"no row that starts with {start!r}"
    return match.group(0)


def test_the_readme_verify_row_says_a_top_level_pin_exits_1_and_moves_with_accept():
    row = _row(_read("README.md"), "`verify TOOLS_JSON MANIFEST`")
    assert "top-level pin: exit 1" in row
    assert "`--accept` moves it under `subject`" in row


def test_each_coverage_row_that_names_tests_names_files_that_exist():
    guide = _read("docs", "MANUAL-TEST.md")
    for start in ("Merge an AVE mitigation stanza", "The `verify` command", "Integrity pinning"):
        named = re.findall(r"`(tests/[\w/]+\.py)`", _row(guide, start))
        assert named, f"the row {start!r} names no test file"
        for path in named:
            assert (REPO_ROOT / path).is_file(), path
    assert "tests/test_m3_integrity.py" in _row(guide, "Merge an AVE mitigation stanza")


def test_the_testing_guide_lists_the_console_url_before_the_banner():
    guide = _read("docs", "TESTING.md")
    heading = "Expected output (the banner is on stderr, the console URL on stdout):"
    block = guide.split(heading, 1)[1].split("```", 2)[1]
    lines = [line for line in block.splitlines() if line.strip()]
    assert lines[0].startswith("console: http://")
    assert lines[1] == "bawbel-gate: enforcement mode active"


def test_the_p05_negative_capture_counts_no_stdout_line_that_is_not_json():
    guide = _read("docs", "MANUAL-TEST.md")
    step = guide.split("### STEP P-05", 1)[1].split("### STEP ", 1)[0]
    assert "stdout lines that are not JSON: 0" in step
    assert "stdout lines that are not JSON: 1" not in step


def test_the_demo_recording_shows_the_banner_on_stderr():
    cast = _read("examples", "demo", "demo.cast")
    banner = "bawbel-gate: enforcement mode active"
    assert f"gate stderr: {banner}" in cast
    assert f"(gate stdout, not JSON-RPC)    {banner}" not in cast
