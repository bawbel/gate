"""The S-01 step says the same thing in the runner, the guide and the checklist."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (REPO_ROOT / "scripts" / "manual_test.sh").read_text(encoding="utf-8")
GUIDE = (REPO_ROOT / "docs" / "MANUAL-TEST.md").read_text(encoding="utf-8")


def _script_title() -> str:
    return re.search(r'^step S-01 "(.*)"$', SCRIPT, re.M).group(1)


def _guide_title() -> str:
    return re.search(r"^### STEP S-01  (.*)$", GUIDE, re.M).group(1)


def test_the_runner_and_the_guide_give_s01_the_same_title():
    assert _script_title() == _guide_title()


def test_the_title_says_what_goes_to_stderr_and_that_the_console_url_is_excluded():
    title = _guide_title()
    assert "stderr" in title and "--console" in title


def test_the_coverage_row_for_s01_names_the_console_exception():
    row = re.search(r"^\|(.*)\| `serve` \| S-01 \| covered \|$", GUIDE, re.M)
    assert row, "no coverage row for S-01"
    assert "--console" in row.group(1) and "JSON-RPC only" not in row.group(1)


def test_the_checklist_row_for_s01_is_a_pass():
    row = re.search(r"^\| S-01 \| .* \| (\w+) \| (\w+) \| (.*) \|$", GUIDE, re.M)
    assert row, "no checklist row for S-01"
    assert row.group(1) == "ok" and row.group(2) == "ok" and row.group(3).startswith("PASS")


def test_the_guide_does_not_say_a_step_fails_when_no_row_of_its_checklist_is_a_failure():
    rows = r"^\| [A-Z]+-\d+ \| .* \| (?:ok|FAILED) \| (?:ok|FAILED) \| (.*) \|$"
    verdicts = re.findall(rows, GUIDE, re.M)
    assert verdicts, "no checklist rows found"
    if not any(v.startswith("FAIL") for v in verdicts):
        assert "one step fails" not in GUIDE


def test_the_integrity_row_names_the_replay_that_reads_a_manifest_file():
    row = re.search(r"^\| Integrity pinning and drift reports .*$", GUIDE, re.M)
    assert row, "no coverage row for integrity pinning"
    assert "tests/replay/test_tool_schema_pin_in_manifest_file.py" in row.group(0)
