"""ci.yml runs macOS and Windows on a pull request only with the label full-matrix (#333)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

RAW = (Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml").read_text(
    encoding="utf-8"
)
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
        {"os": "windows-latest", "python": "3.12", "experimental": True},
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


def test_the_windows_entry_keeps_its_comment():
    assert "Windows is unproven for a stdio proxy" in RAW
    assert "(issue #105)" in RAW


@pytest.mark.parametrize("name", ["lint", "wheel", "typecheck"])
def test_the_other_jobs_are_not_conditional(name):
    assert "if" not in _job(name)
