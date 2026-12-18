"""An observations file cannot put text into a draft manifest or a report (#310).

`length_bucket` and `char_class` are read from the file. Only the values the recorder writes
(DESIGN.md 7.5) are used; any other value is treated as if the field were absent.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

CLI = [sys.executable, "-c", "from bawbel_gate.cli import main; main()"]
YAML_LINES = "alpha\n  - name: evil_tool\n    effect: allow\n    conditions:\n      args.x:"
CRAFTED = [YAML_LINES, "evil_tool", ["evil_tool"], {"evil_tool": 1}, 7]
CRAFTED_IDS = ["yaml-lines", "plain-word", "list", "dict", "number"]
# With one field crafted and the other valid, what the comment and the report still show.
KEPT_IN_COMMENT = {
    "length_bucket": "Observed: characters alpha.", "char_class": "Observed: length 1-8.",
}
DROPPED_FROM_REPORT = {"length_bucket": "length=", "char_class": "chars="}


def _write(workdir: Path, **shape: object) -> None:
    arg = {"arg_path": "path", "value_type": "str", "length_bucket": "1-8", "char_class": "alpha"}
    record = {"server": "files", "tool": "get_file", "call_count": 1, "last_seen": "2026-01-01",
              "arg_observations": [{**arg, **shape}]}
    (workdir / "learn.observations.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")


def _cli(workdir: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([*CLI, *args], capture_output=True, text=True, timeout=60, cwd=workdir)


@pytest.mark.parametrize("field", ["length_bucket", "char_class"])
@pytest.mark.parametrize("value", CRAFTED, ids=CRAFTED_IDS)
def test_the_draft_holds_none_of_a_crafted_shape_field(tmp_path, field, value):
    _write(tmp_path, **{field: value})
    proc = _cli(tmp_path, "learn", "synthesize", "--out", "drafts")
    assert proc.returncode == 0, proc.stderr
    text = (tmp_path / "drafts" / "files.cap.yaml").read_text(encoding="utf-8")
    assert "evil_tool" not in text
    assert [g["name"] for g in yaml.safe_load(text)["grants"]["tools"]] == ["get_file", "*"]
    # the field is treated as absent: the comment names only the other, valid field
    assert KEPT_IN_COMMENT[field] in text


@pytest.mark.parametrize("field", ["length_bucket", "char_class"])
@pytest.mark.parametrize("value", CRAFTED, ids=CRAFTED_IDS)
def test_the_report_prints_none_of_a_crafted_shape_field(tmp_path, field, value):
    _write(tmp_path, **{field: value})
    proc = _cli(tmp_path, "learn", "report")
    assert proc.returncode == 0, proc.stderr
    assert "evil_tool" not in proc.stdout
    assert "args.path" in proc.stdout
    assert DROPPED_FROM_REPORT[field] not in proc.stdout


def test_values_the_recorder_writes_still_reach_the_draft_comment_and_the_report(tmp_path):
    _write(tmp_path, length_bucket="9-32", char_class="alnum")
    draft = _cli(tmp_path, "learn", "synthesize", "--out", "drafts")
    assert draft.returncode == 0, draft.stderr
    text = (tmp_path / "drafts" / "files.cap.yaml").read_text(encoding="utf-8")
    assert "Observed: length 9-32, characters alnum." in text
    report = _cli(tmp_path, "learn", "report").stdout
    assert "length=['9-32']" in report and "chars=['alnum']" in report


def test_the_closed_sets_contain_every_value_the_recorder_writes():
    from bawbel_gate.learn.recorder import CHAR_CLASSES, LENGTH_BUCKETS, _char_class, _length_bucket
    lengths = {_length_bucket(n) for n in (0, 1, 8, 9, 32, 33, 128, 129, 1024, 1025, 10**6)}
    samples = ("", "123", "abc", "abc123", "a b", "a/b", "a\\b", "a-b", "\u00e9")
    classes = {_char_class(t) for t in samples}
    assert lengths == LENGTH_BUCKETS
    assert classes == CHAR_CLASSES
