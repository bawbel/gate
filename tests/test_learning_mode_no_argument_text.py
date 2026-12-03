"""Learning mode records the shape of argument values and never their text.

The fixtures are a value shaped like a key and a short password. In the default mode neither may
appear in any file the gate writes, in the output of `learn report` or `learn synthesize`, or in a
draft manifest, including when the observations file comes from an earlier version.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from bawbel_gate.learn.recorder import LearnRecorder

FIXTURES = Path(__file__).parent / "fixtures"
FAKE_SERVER = FIXTURES / "fake_mcp_server.py"
MANIFEST = FIXTURES / "proxy_test.cap.yaml"
CLI = [sys.executable, "-c", "from bawbel_gate.cli import main; main()"]

# Built from parts so that no secret scanner sees a literal.
KEY_SHAPED = "AK" + "IA" + "IOSFODNN7" + "EXAMPLE"
PASSWORD = "hunter" + "2"
PLACEHOLDER = "EDIT-ME-NO-VALUE-MATCHES"


def _gate_dir(tmp_path: Path) -> Path:
    for source in (FAKE_SERVER, MANIFEST):
        shutil.copy(source, tmp_path / source.name)
    (tmp_path / "gate.yaml").write_text(yaml.safe_dump({
        "schema": "bawbel/gate-config/v1", "audit_log": "audit.jsonl",
        "servers": [{"name": "files", "command": sys.executable,
                     "args": [FAKE_SERVER.name], "manifest": MANIFEST.name}],
    }), encoding="utf-8")
    return tmp_path


def _cli(workdir: Path, *args: str, stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run([*CLI, *args], input=stdin, capture_output=True, text=True,
                          timeout=60, cwd=workdir)


def _session_input() -> str:
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "files__get_file",
                    "arguments": {"path": KEY_SHAPED, "owner": PASSWORD, "count": 3}}},
    ]
    return "".join(json.dumps(m) + "\n" for m in messages)


def _learn_session(workdir: Path, *extra: str) -> subprocess.CompletedProcess:
    return _cli(workdir, "serve", "--config", "gate.yaml", "--learn", *extra,
                stdin=_session_input())


def _text_of_every_file(workdir: Path) -> str:
    return "\n".join(
        path.read_bytes().decode("utf-8", errors="replace")
        for path in sorted(workdir.rglob("*")) if path.is_file()
    )


def _records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class TestLearningModeRecordsShape:
    def test_the_recorder_writes_shape_and_no_text(self, tmp_path):
        recorder = LearnRecorder()
        recorder.record_call("files", "get_file",
                             {"path": KEY_SHAPED, "owner": PASSWORD, "count": 3})
        observations = tmp_path / "learn.observations.jsonl"
        recorder.flush(observations)
        text = observations.read_text(encoding="utf-8")
        assert KEY_SHAPED not in text and PASSWORD not in text
        assert "sample_prefix" not in text
        arguments = {a["arg_path"]: a for a in _records(observations)[0]["arg_observations"]}
        assert arguments["path"]["value_type"] == "str"
        assert arguments["path"]["length_bucket"] == "9-32"
        assert arguments["path"]["char_class"] == "alnum"
        assert arguments["count"]["value_type"] == "int"

    def test_the_recorder_holds_no_argument_text_in_memory_by_default(self):
        recorder = LearnRecorder()
        recorder.record_call("files", "get_file", {"path": KEY_SHAPED})
        observed = recorder.all_observations()[0].arg_observations[0]
        assert observed.sample_prefix == "" and observed.sample_len == 0

    def test_with_the_flag_the_recorder_holds_the_first_32_characters(self):
        recorder = LearnRecorder(keep_values=True)
        recorder.record_call("files", "get_file", {"path": KEY_SHAPED + "x" * 20})
        assert recorder.all_observations()[0].arg_observations[0].sample_prefix == (
            (KEY_SHAPED + "x" * 20)[:32]
        )

    @pytest.mark.parametrize("value,bucket,char_class", [
        ("", "0", "empty"),
        ("12345", "1-8", "digits"),
        ("abc", "1-8", "alpha"),
        (PASSWORD, "1-8", "alnum"),
        (KEY_SHAPED, "9-32", "alnum"),
        ("src/a.py", "1-8", "path"),
        ("a b", "1-8", "text"),
        ("a-b", "1-8", "other"),
        ("x" * 40, "33-128", "alpha"),
        ("x" * 200, "129-1024", "alpha"),
        ("x" * 2000, "1025+", "alpha"),
    ])
    def test_the_shape_of_a_string_value(self, tmp_path, value, bucket, char_class):
        recorder = LearnRecorder()
        recorder.record_call("files", "get_file", {"v": value})
        observations = tmp_path / "learn.observations.jsonl"
        recorder.flush(observations)
        shape = _records(observations)[0]["arg_observations"][0]
        assert (shape["length_bucket"], shape["char_class"]) == (bucket, char_class)


class TestNoArgumentTextInAnyFile:
    def test_a_learning_session_with_report_and_draft_writes_neither_value(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        session = _learn_session(workdir)
        assert session.returncode == 0, session.stderr
        report = _cli(workdir, "learn", "report")
        draft = _cli(workdir, "learn", "synthesize", "--out", "drafts")
        assert report.returncode == 0 and draft.returncode == 0, report.stderr + draft.stderr
        files = _text_of_every_file(workdir)
        for text in (files, report.stdout, report.stderr, draft.stdout, draft.stderr):
            assert KEY_SHAPED not in text and PASSWORD not in text

    def test_the_report_shows_the_shape_of_each_argument(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        _learn_session(workdir)
        report = _cli(workdir, "learn", "report").stdout
        assert "args.path" in report and "alnum" in report and "9-32" in report

    def test_an_observations_file_from_an_earlier_version_is_not_copied(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        old_format = {
            "server": "files", "tool": "get_file", "call_count": 2, "last_seen": "2026-01-01",
            "arg_observations": [
                {"arg_path": "path", "value_type": "str", "sample_prefix": KEY_SHAPED,
                 "sample_len": len(KEY_SHAPED)},
                {"arg_path": "owner", "value_type": "str", "sample_prefix": PASSWORD,
                 "sample_len": len(PASSWORD)},
            ],
        }
        (workdir / "learn.observations.jsonl").write_text(
            json.dumps(old_format) + "\n", encoding="utf-8")
        report = _cli(workdir, "learn", "report")
        draft = _cli(workdir, "learn", "synthesize", "--out", "drafts")
        assert report.returncode == 0 and draft.returncode == 0, report.stderr + draft.stderr
        written = "\n".join(p.read_text(encoding="utf-8") for p in (workdir / "drafts").glob("*"))
        for text in (report.stdout, report.stderr, draft.stdout, draft.stderr, written):
            assert KEY_SHAPED not in text and PASSWORD not in text

    def test_the_draft_has_a_placeholder_and_a_comment_for_each_string_argument(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        _learn_session(workdir)
        _cli(workdir, "learn", "synthesize", "--out", "drafts")
        draft = (workdir / "drafts" / "files.cap.yaml").read_text(encoding="utf-8")
        assert draft.count(f"pattern: {PLACEHOLDER}") == 2  # path and owner, not the integer
        assert draft.count("# Edit this pattern") == 2
        assert "Argument text was not recorded" in draft
        grants = yaml.safe_load(draft)["grants"]["tools"]
        conditions = next(g for g in grants if g["name"] == "get_file")["conditions"]
        assert conditions["args.path"] == {"pattern": PLACEHOLDER}


class TestKeepArgumentValues:
    def test_the_flag_warns_writes_a_header_and_keeps_the_prefix(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        session = _learn_session(workdir, "--keep-argument-values")
        assert session.returncode == 0, session.stderr
        assert "--keep-argument-values" in session.stderr and "clear text" in session.stderr
        records = _records(workdir / "learn.observations.jsonl")
        assert records[0].get("record") == "header"
        assert "argument text" in records[0]["note"]
        text = (workdir / "learn.observations.jsonl").read_text(encoding="utf-8")
        assert KEY_SHAPED in text and PASSWORD in text

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
    def test_the_observations_file_is_mode_0600(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        _learn_session(workdir, "--keep-argument-values")
        mode = (workdir / "learn.observations.jsonl").stat().st_mode & 0o777
        assert mode == 0o600

    def test_the_report_and_the_draft_still_copy_no_text(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        session = _learn_session(workdir, "--keep-argument-values")
        assert session.returncode == 0, session.stderr
        kept = (workdir / "learn.observations.jsonl").read_text(encoding="utf-8")
        assert KEY_SHAPED in kept and PASSWORD in kept  # the flag kept the text in this file only
        report = _cli(workdir, "learn", "report")
        draft = _cli(workdir, "learn", "synthesize", "--out", "drafts")
        assert report.returncode == 0 and draft.returncode == 0, report.stderr + draft.stderr
        written = "\n".join(p.read_text(encoding="utf-8") for p in (workdir / "drafts").glob("*"))
        for text in (report.stdout, draft.stdout, written):
            assert KEY_SHAPED not in text and PASSWORD not in text

    def test_the_flag_without_learn_is_refused(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        proc = _cli(workdir, "serve", "--config", "gate.yaml", "--keep-argument-values")
        assert proc.returncode != 0
        assert "--keep-argument-values" in proc.stderr and "--learn" in proc.stderr
