"""Learning mode records the shape of argument values and never their text.

The fixtures are a value shaped like a key and a short password. In the default mode neither may
appear in any file the gate writes, in the output of `learn report` or `learn synthesize`, or in a
draft manifest, including when the observations file comes from an earlier version.
"""

from __future__ import annotations

import json
import shlex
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


class TestArgumentNames:
    def test_names_below_the_top_level_are_recorded_as_a_star(self, tmp_path):
        recorder = LearnRecorder()
        recorder.record_call("files", "get_file", {"headers": {KEY_SHAPED: "x"}, "path": "a"})
        observations = tmp_path / "learn.observations.jsonl"
        recorder.flush(observations)
        assert KEY_SHAPED not in observations.read_text(encoding="utf-8")
        paths = {a["arg_path"] for a in _records(observations)[0]["arg_observations"]}
        assert paths == {"headers.*", "path"}

    @pytest.mark.parametrize("name", ["user@example.com", "a b", "x\ny: z", "1abc"])
    def test_a_top_level_name_that_is_not_an_identifier_is_recorded_as_key(self, tmp_path, name):
        recorder = LearnRecorder()
        recorder.record_call("files", "get_file", {name: "v"})
        observations = tmp_path / "learn.observations.jsonl"
        recorder.flush(observations)
        assert name not in observations.read_text(encoding="utf-8")
        paths = {a["arg_path"] for a in _records(observations)[0]["arg_observations"]}
        assert paths == {"<key>"}

    def test_a_path_with_a_newline_cannot_add_a_line_to_a_draft(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        crafted = {"server": "files", "tool": "get_file", "call_count": 1, "last_seen": "x",
                   "arg_observations": [{"arg_path": "a\nINJECTED: yes", "value_type": "str",
                                         "length_bucket": "1-8", "char_class": "alpha"}]}
        (workdir / "learn.observations.jsonl").write_text(
            json.dumps(crafted) + "\n", encoding="utf-8")
        draft = _cli(workdir, "learn", "synthesize", "--out", "drafts")
        assert draft.returncode == 0, draft.stderr
        text = (workdir / "drafts" / "files.cap.yaml").read_text(encoding="utf-8")
        assert "INJECTED" not in text
        assert yaml.safe_load(text)["grants"]["tools"]


class TestOldObservationsFiles:
    @staticmethod
    def _old_file(workdir: Path) -> None:
        old_format = {
            "server": "files", "tool": "get_file", "call_count": 1, "last_seen": "2026-01-01",
            "arg_observations": [{"arg_path": "path", "value_type": "str",
                                  "sample_prefix": PASSWORD, "sample_len": len(PASSWORD)}],
        }
        (workdir / "learn.observations.jsonl").write_text(
            json.dumps(old_format) + "\n", encoding="utf-8")

    def test_report_and_synthesize_say_the_file_holds_argument_text(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        self._old_file(workdir)
        report = _cli(workdir, "learn", "report")
        draft = _cli(workdir, "learn", "synthesize", "--out", "drafts")
        for proc in (report, draft):
            assert proc.returncode == 0, proc.stderr
            assert "holds argument text" in proc.stderr
            assert "learn.observations.jsonl" in proc.stderr
            assert PASSWORD not in proc.stderr

    def test_serve_learn_warns_when_the_file_it_appends_to_holds_argument_text(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        self._old_file(workdir)
        session = _learn_session(workdir)
        assert session.returncode == 0, session.stderr
        assert "holds argument text" in session.stderr and "delete" in session.stderr


class TestObservationsFileSafety:
    def test_the_flag_writes_a_header_before_text_added_to_an_existing_file(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        _learn_session(workdir)
        _learn_session(workdir, "--keep-argument-values")
        lines = (workdir / "learn.observations.jsonl").read_text(encoding="utf-8").splitlines()
        first_text = next(i for i, line in enumerate(lines) if PASSWORD in line)
        headers = [i for i, line in enumerate(lines) if json.loads(line).get("record") == "header"]
        assert headers and max(h for h in headers if h < first_text) < first_text

    def test_the_warning_says_the_mode_applies_on_posix_systems(self, tmp_path):
        session = _learn_session(_gate_dir(tmp_path), "--keep-argument-values")
        assert "0600" in session.stderr and "POSIX" in session.stderr

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
    def test_an_existing_file_is_set_to_0600_with_the_flag(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        observations = workdir / "learn.observations.jsonl"
        observations.write_text("", encoding="utf-8")
        observations.chmod(0o644)
        _learn_session(workdir, "--keep-argument-values")
        assert observations.stat().st_mode & 0o777 == 0o600

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX symbolic links and modes")
    def test_a_symbolic_link_is_not_followed_with_the_flag(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        target = workdir / "elsewhere.txt"
        target.write_text("", encoding="utf-8")
        target.chmod(0o644)
        (workdir / "learn.observations.jsonl").symlink_to(target)
        session = _learn_session(workdir, "--keep-argument-values")
        assert session.returncode == 0, session.stderr
        assert target.read_text(encoding="utf-8") == ""
        assert target.stat().st_mode & 0o777 == 0o644
        assert "not written" in session.stderr

    def test_the_default_mode_session_prints_neither_value_on_stderr(self, tmp_path):
        session = _learn_session(_gate_dir(tmp_path))
        assert KEY_SHAPED not in session.stderr and PASSWORD not in session.stderr


class TestShapeEdges:
    @pytest.mark.parametrize("length,bucket", [
        (8, "1-8"), (9, "9-32"), (32, "9-32"), (33, "33-128"), (128, "33-128"),
        (129, "129-1024"), (1024, "129-1024"), (1025, "1025+"),
    ])
    def test_the_edges_of_each_length_bucket(self, tmp_path, length, bucket):
        recorder = LearnRecorder()
        recorder.record_call("files", "get_file", {"v": "x" * length})
        observations = tmp_path / "learn.observations.jsonl"
        recorder.flush(observations)
        assert _records(observations)[0]["arg_observations"][0]["length_bucket"] == bucket

    def test_a_value_that_is_not_a_string_has_no_character_class(self, tmp_path):
        recorder = LearnRecorder()
        recorder.record_call("files", "get_file", {"n": 5})
        observations = tmp_path / "learn.observations.jsonl"
        recorder.flush(observations)
        assert _records(observations)[0]["arg_observations"][0]["char_class"] == ""


class TestPlaceholderMatching:
    def test_a_draft_loads_and_only_the_placeholder_text_satisfies_its_conditions(self, tmp_path):
        from bawbel_gate.policy.manifest import load_manifest
        workdir = _gate_dir(tmp_path)
        _learn_session(workdir)
        _cli(workdir, "learn", "synthesize", "--out", "drafts")
        manifest = load_manifest(workdir / "drafts" / "files.cap.yaml", "files")
        grant = manifest.match_grant("get_file")
        assert grant is not None and grant.conditions
        assert not grant.conditions_ok({"path": "README.md", "owner": "someone"})
        assert not grant.conditions_ok({"path": KEY_SHAPED, "owner": PASSWORD})
        assert grant.conditions_ok({"path": PLACEHOLDER, "owner": PLACEHOLDER})


def _delete_command(path: Path) -> str:
    if sys.platform == "win32":
        return f'del "{path}"'
    return f"rm {shlex.quote(str(path))}"


class TestOldFileIsLeftAlone:
    """The gate names the file and the delete command. It does not delete or rewrite the file."""

    @staticmethod
    def _old_file(workdir: Path) -> Path:
        old = {"server": "files", "tool": "get_file", "call_count": 1, "last_seen": "2026-01-01",
               "arg_observations": [{"arg_path": "path", "value_type": "str",
                                     "sample_prefix": PASSWORD, "sample_len": len(PASSWORD)}]}
        path = workdir / "learn.observations.jsonl"
        path.write_text(json.dumps(old) + "\n", encoding="utf-8")
        return path

    def test_the_warning_names_the_exact_path_and_the_delete_command(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        exact = self._old_file(workdir).resolve()
        outputs = [
            _cli(workdir, "learn", "report").stderr,
            _cli(workdir, "learn", "synthesize", "--out", "drafts").stderr,
            _learn_session(workdir).stderr,
        ]
        for stderr in outputs:
            assert str(exact) in stderr
            assert _delete_command(exact) in stderr

    @pytest.mark.parametrize(
        "platform, command",
        [("linux", "rm '{path}'"), ("win32", 'del "{path}"')],
        ids=["posix-rm", "windows-del"],
    )
    def test_the_printed_delete_command_is_exactly_rm_or_del_and_the_file_is_not_rewritten(
        self, tmp_path, capsys, monkeypatch, platform, command
    ):
        from bawbel_gate.cli import _warn_if_argument_text
        workdir = tmp_path / "with space"
        workdir.mkdir()
        old = self._old_file(workdir)
        before = old.read_bytes()
        monkeypatch.setattr("bawbel_gate.cli.sys.platform", platform)
        _warn_if_argument_text(old)
        stderr = capsys.readouterr().err
        assert command.format(path=old.resolve()) in stderr
        assert "never rewrites or deletes this file, and serve --learn only appends to it" in stderr
        assert "does not change this file" not in stderr
        assert old.read_bytes() == before

    def test_report_and_synthesize_leave_the_old_file_unchanged(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        path = self._old_file(workdir)
        before = path.read_bytes()
        mode = path.stat().st_mode & 0o777
        _cli(workdir, "learn", "report")
        _cli(workdir, "learn", "synthesize", "--out", "drafts")
        assert path.read_bytes() == before
        assert path.stat().st_mode & 0o777 == mode

    def test_serve_learn_keeps_the_old_text_and_the_mode_and_only_appends(self, tmp_path):
        workdir = _gate_dir(tmp_path)
        path = self._old_file(workdir)
        if sys.platform != "win32":
            path.chmod(0o644)
        before = path.read_bytes()
        _learn_session(workdir)
        after = path.read_bytes()
        assert after.startswith(before) and len(after) > len(before)
        if sys.platform != "win32":
            assert path.stat().st_mode & 0o777 == 0o644
