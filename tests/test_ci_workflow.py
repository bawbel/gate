"""ci.yml runs macOS and Windows on a pull request only with the label full-matrix (#333)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
RAW = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")
CONTRIBUTING = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
WORKFLOW = yaml.safe_load(RAW)
JOB_NAME = "test (py${{ matrix.python }}, ${{ matrix.os }})"
CONDITION = (
    "github.event_name == 'push' || "
    "contains(github.event.pull_request.labels.*.name, 'full-matrix')"
)


def _job(name: str) -> dict:
    jobs = WORKFLOW["jobs"]
    assert name in jobs, f"ci.yml has no job {name!r}; it has {sorted(jobs)}"
    return jobs[name]


def _names(job: dict) -> set[str]:
    """The job names GitHub shows, one for each matrix combination."""
    matrix = job["strategy"]["matrix"]
    oses, pythons = matrix.get("os", []), matrix.get("python", [])
    combos = [{"os": o, "python": p} for o in oses for p in pythons]
    combos += matrix.get("include", [])
    return {job["name"].replace("${{ matrix.python }}", c["python"]).replace(
        "${{ matrix.os }}", c["os"]) for c in combos}


def test_the_label_event_starts_the_workflow():
    triggers = WORKFLOW.get("on", WORKFLOW.get(True))  # YAML 1.1 reads the key `on` as True
    assert triggers["pull_request"]["types"] == ["opened", "synchronize", "reopened", "labeled"]
    assert triggers["pull_request"]["branches"] == ["develop", "main"]
    assert triggers["push"]["branches"] == ["develop", "main"]


def test_job_test_runs_ubuntu_only():
    job = _job("test")
    matrix = job["strategy"]["matrix"]
    assert matrix["os"] == ["ubuntu-latest"]
    assert matrix["python"] == ["3.10", "3.11", "3.12"]
    assert "include" not in matrix
    assert "if" not in job
    assert _names(job) == {f"test (py{v}, ubuntu-latest)" for v in ("3.10", "3.11", "3.12")}


def test_job_test_other_os_runs_macos_and_windows_with_the_same_job_names():
    job = _job("test-other-os")
    assert job["strategy"]["matrix"]["include"] == [
        {"os": "macos-latest", "python": "3.12", "experimental": False},
        {"os": "windows-latest", "python": "3.12", "experimental": False},
    ]
    assert job["name"] == JOB_NAME == _job("test")["name"]
    assert _names(job) == {"test (py3.12, macos-latest)", "test (py3.12, windows-latest)"}
    assert job["runs-on"] == "${{ matrix.os }}"
    assert job["continue-on-error"] == "${{ matrix.experimental }}"
    assert job["strategy"]["fail-fast"] is False


def test_job_test_other_os_runs_on_a_push_or_with_the_label():
    assert _job("test-other-os")["if"] == CONDITION


def test_both_test_jobs_have_the_same_steps_and_action_pins():
    assert _job("test-other-os")["steps"] == _job("test")["steps"]
    pins = [s["uses"] for s in _job("test")["steps"] if "uses" in s]
    assert pins and all(len(p.split("@")[1]) == 40 for p in pins), pins


def test_a_windows_failure_fails_the_workflow_and_no_stale_comment_is_left():
    # Windows met the rule of #116: its job was green for two weeks.
    include = _job("test-other-os")["strategy"]["matrix"]["include"]
    assert [e["experimental"] for e in include if e["os"] == "windows-latest"] == [False]
    assert "Windows is unproven" not in RAW
    assert "(issue #105)" not in RAW


def _experimental_flags() -> dict[str, bool]:
    """CI job name -> whether a failure of that job is allowed not to fail the workflow."""
    flags = {}
    matrix = _job("test")["strategy"]["matrix"]
    for os_name in matrix["os"]:
        for python in matrix["python"]:
            flags[f"test (py{python}, {os_name})"] = matrix["experimental"][0]
    for entry in _job("test-other-os")["strategy"]["matrix"]["include"]:
        flags[f"test (py{entry['python']}, {entry['os']})"] = entry["experimental"]
    return flags


def test_the_readme_table_lists_every_ci_job_and_says_supported_for_the_blocking_ones():
    rows = re.findall(r"^\| \w+ \| [\d.]+ \| `(test \([^`]+\))` \| (.+?) \|$", README, re.M)
    flags = _experimental_flags()
    assert {name for name, _ in rows} == set(flags)
    for name, status in rows:
        assert status.startswith("supported") == (not flags[name]), (name, status)


def test_the_docs_do_not_call_windows_experimental():
    assert "Windows runs as an experimental job" not in README
    assert "an experimental job that does not fail the workflow" not in CONTRIBUTING


@pytest.mark.parametrize("name", ["lint", "wheel", "typecheck"])
def test_the_other_jobs_are_not_conditional(name):
    assert "if" not in _job(name)


def test_the_windows_row_says_it_is_untried_under_an_mcp_client_and_links_the_report_form():
    row = re.search(r"^\| Windows \| 3\.12 \| .*$", README, re.M).group(0)
    assert "supported (the test suite passes in CI on every run)" in row
    assert "Not yet tried under an MCP client on Windows" in row
    assert "https://github.com/bawbel/gate/issues/new?template=first-run-report.yml" in row
