"""A grant that matches no tool gives one warning line (DESIGN.md 5.4, issue #425).

The line is written on standard error after `tools/list`, in enforcement and in learning mode,
and by `bawbel-gate verify`. It changes no decision, exit status, audit record or standard
output. These tests were committed before the code that makes them pass.
"""

from __future__ import annotations

import importlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st

from bawbel_gate.integrity.pinning import pin_tool_schema
from bawbel_gate.mux.config import ApprovalConfig, GateConfig, ServerConfig
from bawbel_gate.mux.proxy import run_learn
from tests.pin_helpers import (
    BASE_MANIFEST,
    CLI,
    FAKE_SERVER,
    live_tools,
    run_cli,
    session_input,
    write_gate_yaml,
    write_tools_file,
)
from tests.proxy_harness import run_enforce_session

PREFIX = "bawbel-gate: warning: "
ANSWER = "the tools/list answer"
MARK = "matches no tool"

# What the fixture server offers: get_file, send_email, delete_all.
FIXTURE_TOOLS = ["get_file", "send_email", "delete_all"]


def _unmatched():
    """The module of DESIGN.md 5.4. Imported here, so that a test fails with "not built"."""
    return importlib.import_module("bawbel_gate.policy.unmatched")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _grants(*pairs: tuple[str, str]) -> list[dict]:
    return [{"name": name, "effect": effect} for name, effect in pairs]


TYPO = _grants(("get_file", "allow"), ("delete_allx", "deny"), ("*", "allow"))
NO_TYPO = _grants(("get_file", "allow"), ("*", "allow"))


def _manifest(tmp_path: Path, grants: list[dict], *, pin: str | None = None) -> Path:
    raw = yaml.safe_load(BASE_MANIFEST.read_text(encoding="utf-8"))
    raw["grants"]["tools"] = grants
    if pin is not None:
        raw["subject"]["tool_schema_integrity"] = pin
    path = tmp_path / "files.cap.yaml"
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    return path


def _cfg(tmp_path: Path, manifest: Path, *, name: str = "files", args: list[str] | None = None):
    server = ServerConfig(
        name=name, command=sys.executable,
        args=args if args is not None else [str(FAKE_SERVER)], manifest=manifest,
    )
    return GateConfig(
        audit_log=tmp_path / "audit.jsonl", servers=[server],
        approval=ApprovalConfig(channel="terminal", timeout_seconds=5),
    )


HOST = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
     "params": {"name": "files__delete_all", "arguments": {}}},
]


def _enforce(tmp_path, capfd, grants, **kw):
    manifest = _manifest(tmp_path, grants, pin=kw.pop("pin", None))
    replies = run_enforce_session(_cfg(tmp_path, manifest, **kw), HOST)
    return capfd.readouterr().err, replies


def _marked(err: str) -> list[str]:
    return [line for line in err.splitlines() if MARK in line or "not shown" in line]


def _records(tmp_path: Path) -> list[tuple]:
    """What the audit log says about the session, without the values that change each run."""
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    return [
        (r["event"], r.get("tool"), r.get("effect"), r.get("reason"))
        for r in map(json.loads, lines)
    ]


def _rule_line(rule: str, server: str = "files") -> str:
    return f'{PREFIX}server "{server}": rule "{rule}" {MARK} in {ANSWER}'


# A stand-in server. `error` answers tools/list with an error, `empty` with no tools.
SERVER = '''
import json, sys
MODE = sys.argv[1]
for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message:
        continue
    if message["method"] == "initialize":
        reply = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                 "serverInfo": {"name": "s", "version": "0"}}
        out = {"jsonrpc": "2.0", "id": message["id"], "result": reply}
    elif message["method"] == "tools/list" and MODE == "error":
        out = {"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32603, "message": "x"}}
    elif message["method"] == "tools/list":
        out = {"jsonrpc": "2.0", "id": message["id"], "result": {"tools": []}}
    else:
        out = {"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "x"}}
    sys.stdout.write(json.dumps(out) + "\\n")
    sys.stdout.flush()
'''


def _server_file(tmp_path: Path) -> str:
    path = tmp_path / "stand_in_server.py"
    path.write_text(SERVER, encoding="utf-8")
    return str(path)


# ---------------------------------------------------------------------------
# the line
# ---------------------------------------------------------------------------

class TestOneLineForEachGrantThatMatchesNoTool:
    def test_enforcement_names_the_server_and_the_rule_once(self, tmp_path, capfd):
        err, _ = _enforce(tmp_path, capfd, TYPO)
        assert _marked(err) == [_rule_line("delete_allx")]

    def test_learning_mode_writes_the_same_line(self, tmp_path, capfd):
        manifest = _manifest(tmp_path, TYPO)
        host_in = io.StringIO("".join(json.dumps(m) + "\n" for m in HOST[:2]))
        run_learn(_cfg(tmp_path, manifest), host_in=host_in, host_out=io.StringIO(),
                  obs_path=tmp_path / "learn.observations.jsonl")
        assert _marked(capfd.readouterr().err) == [_rule_line("delete_allx")]

    def test_each_such_grant_gets_its_own_line_in_the_order_of_the_manifest(
        self, tmp_path, capfd
    ):
        grants = _grants(("zeta", "deny"), ("get_file", "allow"), ("alpha", "deny"), ("*", "deny"))
        err, _ = _enforce(tmp_path, capfd, grants)
        assert _marked(err) == [_rule_line("zeta"), _rule_line("alpha")]

    def test_a_grant_that_names_a_tool_gives_no_line_and_neither_does_the_wildcard(
        self, tmp_path, capfd
    ):
        every = _grants(*((name, "allow") for name in FIXTURE_TOOLS), ("*", "deny"))
        err, _ = _enforce(tmp_path, capfd, every)
        assert _marked(err) == []
        only_wildcard = _grants(("*", "deny"))
        err, _ = _enforce(tmp_path, capfd, only_wildcard)
        assert _marked(err) == []

    def test_the_comparison_is_exact_and_keeps_case(self, tmp_path, capfd):
        err, _ = _enforce(tmp_path, capfd, _grants(("Get_File", "allow"), ("*", "deny")))
        assert _marked(err) == [_rule_line("Get_File")]


class TestNoDecisionChanges:
    def test_the_call_the_typo_was_meant_for_gets_the_effect_it_got_before(
        self, tmp_path, capfd
    ):
        with_typo = tmp_path / "with"
        without = tmp_path / "without"
        with_typo.mkdir()
        without.mkdir()
        _, replies_a = _enforce(with_typo, capfd, TYPO)
        _, replies_b = _enforce(without, capfd, NO_TYPO)
        call_a = next(m for m in replies_a if m.get("id") == 3)
        call_b = next(m for m in replies_b if m.get("id") == 3)
        assert "result" in call_a and "result" in call_b  # the `*` grant allows it, as before
        assert _records(with_typo) == _records(without)

    def test_the_log_of_the_session_has_the_same_records_with_the_line_and_without_it(
        self, tmp_path, capfd
    ):
        with_typo = tmp_path / "with"
        without = tmp_path / "without"
        with_typo.mkdir()
        without.mkdir()
        _enforce(with_typo, capfd, TYPO)
        _enforce(without, capfd, NO_TYPO)
        events = [record[0] for record in _records(with_typo)]
        assert events == [record[0] for record in _records(without)]
        assert events == ["SESSION_START", "CALL_DECIDED", "SESSION_END"]


# ---------------------------------------------------------------------------
# when the gate read no tool list
# ---------------------------------------------------------------------------

class TestNoLineWhenTheGateReadNoToolList:
    def test_a_server_that_ends_before_it_answers_is_suspended_and_gives_no_line(
        self, tmp_path, capfd
    ):
        err, _ = _enforce(tmp_path, capfd, TYPO, args=["-c", "import sys; sys.exit(0)"])
        assert "suspended" in err
        assert _marked(err) == []

    def test_an_error_answer_to_tools_list_gives_no_line(self, tmp_path, capfd):
        err, _ = _enforce(tmp_path, capfd, TYPO, args=[_server_file(tmp_path), "error"])
        assert "suspended" not in err
        assert _marked(err) == []

    def test_a_server_suspended_for_drift_gives_no_line(self, tmp_path, capfd):
        err, _ = _enforce(tmp_path, capfd, TYPO, pin="sha256:" + "0" * 64)
        assert "DRIFT_DETECTED" in [record[0] for record in _records(tmp_path)]
        assert _marked(err) == []

    def test_an_answer_with_no_tools_is_a_tool_list_and_every_rule_matches_nothing(
        self, tmp_path, capfd
    ):
        grants = _grants(("get_file", "allow"), ("send_email", "deny"), ("*", "deny"))
        err, _ = _enforce(tmp_path, capfd, grants, args=[_server_file(tmp_path), "empty"])
        assert _marked(err) == [_rule_line("get_file"), _rule_line("send_email")]


# ---------------------------------------------------------------------------
# the text in the line
# ---------------------------------------------------------------------------

class TestTheTextInTheLine:
    def test_a_server_name_with_a_newline_and_an_escape_sequence_is_one_escaped_line(
        self, tmp_path, capfd
    ):
        manifest = _manifest(tmp_path, TYPO)
        cfg = _cfg(tmp_path, manifest, name="bad\nname\x1b[31m")
        run_enforce_session(cfg, HOST[:2])
        lines = _marked(capfd.readouterr().err)
        assert lines == [
            PREFIX + 'server "bad\\nname\\u001b[31m": rule "delete_allx" '
            + f"{MARK} in {ANSWER}"
        ]
        assert lines[0].isascii() and "\x1b" not in lines[0]

    def test_a_server_name_outside_ascii_is_written_as_an_escape(self, tmp_path, capfd):
        manifest = _manifest(tmp_path, TYPO)
        run_enforce_session(_cfg(tmp_path, manifest, name="café"), HOST[:2])
        lines = _marked(capfd.readouterr().err)
        assert lines == [_rule_line("delete_allx", server="caf\\u00e9")]

    def test_a_rule_name_of_more_than_80_characters_is_cut_and_marked(self, tmp_path, capfd):
        long_name = "a" * 200
        err, _ = _enforce(tmp_path, capfd, _grants((long_name, "deny"), ("*", "deny")))
        assert _marked(err) == [
            f'{PREFIX}server "files": rule "{"a" * 80}"... {MARK} in {ANSWER}'
        ]


class TestTheNumberOfLines:
    @staticmethod
    def _many(count: int) -> list[dict]:
        return _grants(*((f"nothing_{i:02d}", "deny") for i in range(count)), ("*", "deny"))

    def test_25_grants_give_20_rule_lines_and_one_line_with_the_number_5(self, tmp_path, capfd):
        err, _ = _enforce(tmp_path, capfd, self._many(25))
        lines = _marked(err)
        assert lines[:20] == [_rule_line(f"nothing_{i:02d}") for i in range(20)]
        assert lines[20:] == [
            f'{PREFIX}server "files": more rules that {MARK.replace("matches", "match")} '
            "are not shown (5)"
        ]

    def test_20_grants_give_20_lines_and_no_line_about_more(self, tmp_path, capfd):
        err, _ = _enforce(tmp_path, capfd, self._many(20))
        assert len(_marked(err)) == 20
        assert "not shown" not in err

    def test_21_grants_give_20_lines_and_one_with_the_number_1(self, tmp_path, capfd):
        err, _ = _enforce(tmp_path, capfd, self._many(21))
        lines = _marked(err)
        assert len(lines) == 21 and lines[-1].endswith("are not shown (1)")


# ---------------------------------------------------------------------------
# bawbel-gate serve, through the real command
# ---------------------------------------------------------------------------

class TestThroughTheRealCommand:
    @pytest.mark.parametrize("extra", [[], ["--learn"]], ids=["enforce", "learn"])
    def test_serve_writes_the_line_to_stderr_and_nothing_of_it_to_stdout(self, tmp_path, extra):
        manifest = _manifest(tmp_path, TYPO)
        gate_yaml = write_gate_yaml(tmp_path, manifest)
        proc = run_cli("serve", "--config", str(gate_yaml), *extra, cwd=tmp_path,
                       stdin=session_input())
        assert proc.returncode == 0, proc.stderr
        assert _marked(proc.stderr) == [_rule_line("delete_allx")]
        assert all(json.loads(line)["jsonrpc"] == "2.0" for line in proc.stdout.splitlines())
        assert MARK not in proc.stdout


# ---------------------------------------------------------------------------
# bawbel-gate verify
# ---------------------------------------------------------------------------

def _verify_line(rule: str, manifest: str = "files.cap.yaml", tools: str = "tools.json") -> str:
    return f'{PREFIX}manifest "{manifest}": rule "{rule}" {MARK} in "{tools}"'


class TestVerify:
    def _run(self, tmp_path, grants, tools=None, *extra, tools_name="tools.json"):
        pin = pin_tool_schema(live_tools())
        manifest = _manifest(tmp_path, grants, pin=pin)
        tools_file = tmp_path / tools_name
        if tools is None:
            tools = live_tools()
        tools_file.write_text(json.dumps(tools), encoding="utf-8")
        return run_cli("verify", str(tools_file), str(manifest), *extra, cwd=tmp_path)

    def test_it_writes_the_line_and_keeps_its_exit_status_and_stdout(self, tmp_path):
        with_typo = tmp_path / "with"
        without = tmp_path / "without"
        with_typo.mkdir()
        without.mkdir()
        a = self._run(with_typo, TYPO)
        b = self._run(without, NO_TYPO)
        assert (a.returncode, b.returncode) == (0, 0)
        assert a.stdout == b.stdout and a.stdout.startswith("ok: no drift")
        assert a.stderr.splitlines() == [_verify_line("delete_allx")]
        assert b.stderr == ""

    def test_a_drifted_pin_still_exits_1_and_the_line_is_written_once(self, tmp_path):
        tools = live_tools() + [{"name": "extra", "description": "x", "inputSchema": {}}]
        proc = self._run(tmp_path, TYPO, tools)
        assert proc.returncode == 1
        assert _marked(proc.stderr) == [_verify_line("delete_allx")]
        assert "DRIFT DETECTED" in proc.stderr

    def test_an_entry_without_a_name_is_not_a_tool(self, tmp_path):
        entries = [{"description": "no name"}, {"name": "get_file"}]
        grants = _grants(("get_file", "allow"), ("send_email", "deny"), ("*", "deny"))
        proc = self._run(tmp_path, grants, entries)
        assert "Traceback" not in proc.stderr
        assert _marked(proc.stderr) == [_verify_line("send_email")]

    def test_the_helper_counts_only_objects_with_a_string_name_as_tools(self, tmp_path, capfd):
        from bawbel_gate.cli import _warn_grants_matching_no_tool

        manifest_raw = {"grants": {"tools": _grants(
            ("get_file", "allow"), ("send_email", "deny"), ("*", "deny"),
        )}}
        junk = [1, "x", None, {"name": 5}, {"name": "get_file"}]
        _warn_grants_matching_no_tool(
            manifest_raw, Path("files.cap.yaml"), junk, Path("tools.json"),
        )
        assert _marked(capfd.readouterr().err) == [_verify_line("send_email")]

    def test_a_tools_file_that_is_not_a_list_gives_its_message_and_no_line(self, tmp_path):
        manifest = _manifest(tmp_path, TYPO, pin=pin_tool_schema(live_tools()))
        tools_file = write_tools_file(tmp_path, {"not": "a list"})  # type: ignore[arg-type]
        proc = run_cli("verify", str(tools_file), str(manifest), cwd=tmp_path)
        assert proc.returncode == 1
        assert "must be a list" in proc.stderr
        assert _marked(proc.stderr) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="a file name cannot hold a newline there")
    def test_a_file_name_with_a_newline_is_written_as_an_escape(self, tmp_path):
        proc = self._run(tmp_path, TYPO, tools_name="t\nools.json")
        assert proc.returncode == 0
        assert proc.stderr.splitlines() == [_verify_line("delete_allx", tools="t\\nools.json")]

    # What the manifest holds under `grants` is not checked by `verify`: it reads the file as
    # text, and the schema is not applied. A shape that is not the one of the schema gives no
    # line and no error from the rule, and the command ends as it ends without the rule.
    ODD_GRANTS = [
        pytest.param("some text", id="grants-is-text"),
        pytest.param([1, 2], id="grants-is-a-list"),
        pytest.param(None, id="grants-is-null"),
        pytest.param(7, id="grants-is-a-number"),
        pytest.param({"tools": 5}, id="tools-is-5"),
        pytest.param({"tools": True}, id="tools-is-true"),
        pytest.param({"tools": "abc"}, id="tools-is-text"),
        pytest.param({"tools": {"a": "b"}}, id="tools-is-a-mapping"),
        pytest.param(
            {"tools": [1, None, ["a"], {"effect": "allow"}, {"name": 5}]}, id="tools-hold-junk",
        ),
    ]

    @pytest.mark.parametrize("grants", ODD_GRANTS)
    @pytest.mark.parametrize("extra", [(), ("--accept",)], ids=["check", "accept"])
    def test_a_grants_member_of_another_shape_gives_no_line_and_no_traceback(
        self, tmp_path, grants, extra,
    ):
        raw = yaml.safe_load(BASE_MANIFEST.read_text(encoding="utf-8"))
        raw["grants"] = grants
        raw["subject"]["tool_schema_integrity"] = pin_tool_schema(live_tools())
        manifest = tmp_path / "files.cap.yaml"
        manifest.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
        tools_file = write_tools_file(tmp_path, live_tools())
        proc = run_cli("verify", str(tools_file), str(manifest), *extra, cwd=tmp_path)
        assert "Traceback" not in proc.stderr
        assert proc.returncode == 0
        assert proc.stdout.startswith("ok: no drift")
        assert _marked(proc.stderr) == []

    def test_accept_still_writes_the_pin_and_the_line_is_written_once(self, tmp_path):
        tools = live_tools() + [{"name": "extra", "description": "x", "inputSchema": {}}]
        proc = self._run(tmp_path, TYPO, tools, "--accept")
        assert proc.returncode == 0
        assert proc.stdout.startswith("accepted: pin updated to sha256:")
        assert _marked(proc.stderr) == [_verify_line("delete_allx")]


# ---------------------------------------------------------------------------
# the rule and the text, as code (property tests, written before the code)
# ---------------------------------------------------------------------------

NAMES = st.text(alphabet="abcdefghijklmnopqrstuvwxyz_0123456789*", max_size=6)


class TestTheRule:
    @given(grants=st.lists(NAMES, max_size=12), tools=st.lists(NAMES, max_size=12))
    def test_property_it_is_the_grants_other_than_the_wildcard_that_no_tool_is_equal_to(
        self, grants, tools
    ):
        got = _unmatched().grants_matching_no_tool(grants, tools)
        assert got == [g for g in grants if g != "*" and g not in set(tools)]

    @given(tools=st.lists(NAMES, max_size=12))
    def test_property_the_wildcard_is_never_reported(self, tools):
        assert _unmatched().grants_matching_no_tool(["*"], tools) == []


class TestTheText:
    @given(text=st.text(max_size=300))
    def test_property_the_quoted_text_is_one_bounded_line_of_printable_ascii(self, text):
        quoted = _unmatched().quote(text)
        assert quoted.isascii() and quoted.isprintable()
        assert "\n" not in quoted and "\r" not in quoted
        # 80 characters, each at most two escapes of 6 characters (an astral one), two quotes, "..."
        assert len(quoted) <= 80 * 12 + 2 + 3

    @given(text=st.text(max_size=300))
    def test_property_the_quoted_text_decodes_to_the_first_80_characters(self, text):
        quoted = _unmatched().quote(text)
        cut = len(text) > 80
        body = quoted[:-3] if cut else quoted
        assert cut == quoted.endswith('"...')
        assert json.loads(body) == text[:80]

    def test_a_lone_surrogate_is_written_as_an_escape(self):
        assert _unmatched().quote("\ud800x") == '"\\ud800x"'

    @given(rules=st.lists(st.text(alphabet="abc_", min_size=1, max_size=5), max_size=60))
    def test_property_there_are_at_most_20_rule_lines_and_one_more_line(self, rules):
        lines = _unmatched().warning_lines("server", "files", rules, ANSWER)
        assert len(lines) == min(len(rules), 20) + (1 if len(rules) > 20 else 0)
        assert all("\n" not in line for line in lines)


class TestTheReadme:
    def test_the_line_the_readme_shows_is_the_line_the_code_writes(self):
        unmatched = _unmatched()
        line = PREFIX + unmatched.warning_lines(
            "manifest", "github-mcp.cap.yaml", ["delete_issue_typo"],
            unmatched.quote("github-tools.json"),
        )[0]
        readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
        assert line in readme
        assert f"at most {unmatched.MAX_RULE_LINES} rules of a server" in " ".join(readme.split())


class TestWithoutStandardError:
    """With no file descriptor 2, `sys.stderr` is None and `print(file=None)` writes to stdout,
    which is the JSON-RPC channel (DESIGN.md 3.3). A warning is dropped then, not redirected."""

    def test_warn_writes_nothing_to_stdout_when_there_is_no_stderr(self, monkeypatch, capsys):
        from bawbel_gate.mux.transport import warn

        monkeypatch.setattr(sys, "stderr", None)
        warn("a line")
        assert capsys.readouterr().out == ""

    @pytest.mark.skipif(sys.platform == "win32", reason="the test closes descriptor 2 of a child")
    def test_serve_without_descriptor_2_writes_only_json_rpc_to_stdout(self, tmp_path):
        manifest = _manifest(tmp_path, TYPO)
        gate_yaml = write_gate_yaml(tmp_path, manifest)
        proc = subprocess.run(
            [*CLI, "serve", "--config", str(gate_yaml)], input=session_input(), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=tmp_path, timeout=30,
            preexec_fn=lambda: os.close(2),  # noqa: PLW1509 -- a one-line child setup
        )
        assert proc.stdout.strip(), "the session gave no answer at all"
        assert all(json.loads(line)["jsonrpc"] == "2.0" for line in proc.stdout.splitlines())
