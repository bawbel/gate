"""learn synthesize writes drafts inside --out only, whatever the observations file holds (#312)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

CLI = [sys.executable, "-c", "from bawbel_gate.cli import main; main()"]


def _write(workdir: Path, *servers: str) -> None:
    arg = {"arg_path": "path", "value_type": "str", "length_bucket": "1-8", "char_class": "alpha"}
    lines = [
        json.dumps({"server": name, "tool": "get_file", "call_count": 1,
                    "last_seen": "2026-01-01", "arg_observations": [arg]})
        for name in servers
    ]
    (workdir / "learn.observations.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _synthesize(workdir: Path) -> subprocess.CompletedProcess:
    run = [*CLI, "learn", "synthesize", "--out", "drafts"]
    return subprocess.run(run, capture_output=True, text=True, timeout=60, cwd=workdir)


def _drafts(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*.cap.yaml"))


@pytest.mark.parametrize(
    "name", ["../escaped", "a/b", "ABSOLUTE", "..", ".", ""],
    ids=["parent", "separator", "absolute", "dotdot", "dot", "empty"],
)
def test_a_server_name_that_is_not_a_plain_file_name_gets_no_draft(tmp_path, name):
    workdir = tmp_path / "work"
    workdir.mkdir()
    bad = str(tmp_path / "abs-escaped") if name == "ABSOLUTE" else name
    _write(workdir, "files", bad)
    proc = _synthesize(workdir)
    assert proc.returncode == 0, proc.stderr
    assert _drafts(tmp_path) == ["work/drafts/files.cap.yaml"]
    assert repr(bad) in proc.stderr


@pytest.mark.parametrize("name", ["files", "my-server.v2", "files_2"])
def test_an_ordinary_server_name_still_gets_its_draft(tmp_path, name):
    _write(tmp_path, name)
    proc = _synthesize(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert _drafts(tmp_path) == [f"drafts/{name}.cap.yaml"]
    assert proc.stderr == ""


def test_uppercase_server_name_is_skipped(tmp_path):
    _write(tmp_path, "Files")
    proc = _synthesize(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert _drafts(tmp_path) == []
    assert "skipped server 'Files'" in proc.stderr
