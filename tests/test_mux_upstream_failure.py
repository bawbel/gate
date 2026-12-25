"""Issue #375: an upstream that fails does not end the gate (DESIGN.md 3.3).

Every run has a second, working upstream next to the failing one, listed before it and after it.
The failing upstream is tests/fixtures/flaky_upstream_server.py, one mode per failure. The
failures are the ones in the issue: the command cannot be found, the process exits at once, in
the middle of the handshake or during a call, it writes output that is not JSON or not text,
it answers `tools/list` with no list of tools, and it closes its input (a broken pipe on write).

These tests were committed failing, before the change. On `develop` each failing run ends in a
traceback (`StopIteration`, `UnicodeDecodeError`, `TypeError`, `FileNotFoundError`) or, for a
broken pipe, in an exit with no message. The class named Controls passes before and after.
"""

from __future__ import annotations

import contextlib
import io
import itertools
import json
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from bawbel_gate._const import JSONRPC_DENY_CODE
from bawbel_gate.audit.writer import verify_chain
from bawbel_gate.mux.config import ApprovalConfig, GateConfig, ServerConfig
from bawbel_gate.mux.proxy import _hash_args, _send_and_recv, run_enforce, run_learn
from bawbel_gate.policy.manifest import ManifestError
from tests.fixtures.flaky_upstream_server import NOISE
from tests.proxy_harness import empty_console_state

FIXTURES = Path(__file__).parent / "fixtures"
FLAKY = FIXTURES / "flaky_upstream_server.py"
PROBE = FIXTURES / "handshake_probe_server.py"
DECLARED = FIXTURES / "handshake_probe.cap.yaml"  # has `environment: allow: []`; echo allowed
UNDECLARED = FIXTURES / "flaky_no_environment.cap.yaml"  # no `environment` member; echo allowed
UNAVAILABLE = "upstream_unavailable"
HINT = (
    "started with the baseline only, because its manifest has no environment member; "
    "list the variables it needs in environment.allow"
)

# What the one stderr line says, for each failure (DESIGN.md 3.3, "An upstream that fails").
AT_START = {
    "not_found": "its command was not found, server suspended",
    "exit_at_start": "exited before it answered initialize (exit status 3), server suspended",
    "exit_on_initialize": "exited before it answered initialize (exit status 3), server suspended",
    "exit_on_tools_list": "exited before it answered tools/list (exit status 3), server suspended",
    "noise_then_exit": "exited before it answered initialize (exit status 3), server suspended",
    "binary_then_exit": "wrote output that is not text before it answered initialize, "
                        "server suspended",
    "close_stdout_on_initialize": "closed its output before it answered initialize, "
                                  "server suspended",
    "tools_list_not_a_list": "answered tools/list with a result that has no list of tools, "
                             "server suspended",
    "deep_on_initialize": "wrote JSON nested too deeply to read before it answered initialize, "
                          "server suspended",
    "deep_on_tools_list": "wrote JSON nested too deeply to read before it answered tools/list, "
                          "server suspended",
}
DURING_A_CALL = {
    "exit_on_call": "exited during a call (exit status 3), server suspended",
    "noise_on_call_then_exit": "exited during a call (exit status 3), server suspended",
    "binary_on_call_then_exit": "wrote output that is not text during a call, server suspended",
    "close_stdin_before_call": "closed its input during a call, server suspended",
    "close_stdout_on_call": "closed its output during a call, server suspended",
    "deep_on_call": "wrote JSON nested too deeply to read during a call, server suspended",
    "number_on_call": "wrote a number with too many digits to read during a call, "
                      "server suspended",
}
ORDERS = [True, False]  # the failing server is listed before the good one, or after it


def _order_id(bad_first: bool) -> str:
    return "bad-first" if bad_first else "good-first"


@dataclass
class Outcome:
    responses: dict[int, dict]
    records: list[dict]
    stderr: str
    state: object
    starts: int
    log: Path
    mode: str = ""

    def decided(self, server: str) -> list[dict]:
        return [r for r in self.records if r["event"] == "CALL_DECIDED" and r["server"] == server]

    def named(self) -> list[str]:
        """The stderr lines that name the failing server `bad`, not what it wrote itself."""
        return [line for line in self.stderr.splitlines() if "upstream bad:" in line]

    def tool_names(self) -> list[str]:
        return sorted(tool["name"] for tool in self.responses[2]["result"]["tools"])

    @property
    def session(self):
        return next(iter(self.state.sessions.values()))

    def everything(self) -> str:
        return self.stderr + json.dumps(list(self.responses.values()))


def _call(request_id: int, server: str, text: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": f"{server}__echo", "arguments": {"text": text}}}


def _config(tmp_path: Path, mode: str, *, bad_first: bool, bad_manifest: Path) -> GateConfig:
    good = ServerConfig(
        name="good", command=sys.executable,
        args=[str(PROBE), "strict", str(tmp_path / "good.log")], manifest=DECLARED,
    )
    if mode == "not_found":
        bad = ServerConfig(
            name="bad", command=str(tmp_path / "no-such-server"), args=[], manifest=bad_manifest,
        )
    else:
        bad = ServerConfig(
            name="bad", command=sys.executable,
            args=[str(FLAKY), mode, str(tmp_path / "bad.starts")], manifest=bad_manifest,
        )
    return GateConfig(
        audit_log=tmp_path / "audit.jsonl",
        servers=[bad, good] if bad_first else [good, bad],
        approval=ApprovalConfig(channel="terminal", timeout_seconds=5),
    )


def _run(
    tmp_path: Path, mode: str, *, bad_first: bool, bad_manifest: Path = DECLARED,
    learn: bool = False,
) -> Outcome:
    """Run one gate session: the handshake, then a call to good, two to bad, one to good, a list."""
    cfg = _config(tmp_path, mode, bad_first=bad_first, bad_manifest=bad_manifest)
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        _call(10, "good", "one"),
        _call(11, "bad", "two"),
        _call(12, "bad", "three"),
        _call(13, "good", "four"),
        {"jsonrpc": "2.0", "id": 14, "method": "tools/list", "params": {}},
    ]
    host_in = io.StringIO("".join(json.dumps(m) + "\n" for m in messages))
    host_out = io.StringIO()
    state = empty_console_state(cfg)
    # A real file, not a StringIO: the upstream processes inherit it as their stderr.
    with open(tmp_path / "stderr.txt", "w+", encoding="utf-8") as err:
        with contextlib.redirect_stderr(err):
            if learn:
                run_learn(
                    cfg, console_state=state, host_in=host_in, host_out=host_out,
                    obs_path=tmp_path / "observations.jsonl",
                )
            else:
                run_enforce(cfg, console_state=state, host_in=host_in, host_out=host_out)
        err.flush()
        err.seek(0)
        stderr = err.read()
    sent = [json.loads(line) for line in host_out.getvalue().splitlines()]
    responses = {message["id"]: message for message in sent}
    log = tmp_path / "audit.jsonl"
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    starts_file = tmp_path / "bad.starts"
    starts = len(starts_file.read_text().splitlines()) if starts_file.exists() else 0
    return Outcome(responses, records, stderr, state, starts, log, mode)


def _params(modes: dict[str, str]):
    return [pytest.param((mode, bad_first), id=f"{mode}-{_order_id(bad_first)}")
            for mode, bad_first in itertools.product(modes, ORDERS)]


@pytest.fixture(scope="class", params=_params(AT_START))
def at_start(request, tmp_path_factory) -> Outcome:
    mode, bad_first = request.param
    return _run(tmp_path_factory.mktemp("start"), mode, bad_first=bad_first)


@pytest.fixture(scope="class", params=_params(AT_START))
def at_start_no_environment(request, tmp_path_factory) -> Outcome:
    mode, bad_first = request.param
    return _run(
        tmp_path_factory.mktemp("start_undeclared"), mode, bad_first=bad_first,
        bad_manifest=UNDECLARED,
    )


@pytest.fixture(scope="class", params=_params(DURING_A_CALL))
def during_a_call(request, tmp_path_factory) -> Outcome:
    mode, bad_first = request.param
    return _run(
        tmp_path_factory.mktemp("call"), mode, bad_first=bad_first, bad_manifest=UNDECLARED,
    )


@pytest.fixture(scope="class", params=_params({**AT_START, **DURING_A_CALL}))
def learning_mode(request, tmp_path_factory) -> Outcome:
    mode, bad_first = request.param
    return _run(tmp_path_factory.mktemp("learn"), mode, bad_first=bad_first, learn=True)


class TestAnUpstreamThatFailsAtStartIsSuspendedAndTheOthersWork:
    def test_the_good_server_keeps_its_tool_and_answers_before_and_after(self, at_start):
        assert at_start.responses[1]["result"]["serverInfo"]["name"] == "bawbel-gate"
        assert at_start.tool_names() == ["good__echo"]
        assert at_start.responses[10]["result"]["content"][0]["text"] == "one"
        assert at_start.responses[13]["result"]["content"][0]["text"] == "four"

    def test_a_call_to_the_failed_server_is_denied_as_unavailable(self, at_start):
        for request_id in (11, 12):
            error = at_start.responses[request_id]["error"]
            assert error["code"] == JSONRPC_DENY_CODE
            assert error["data"]["reason"] == UNAVAILABLE
            assert "result" not in at_start.responses[request_id]

    def test_each_denial_is_recorded_and_the_chain_verifies(self, at_start):
        denials = at_start.decided("bad")
        assert [(r["effect"], r["reason"]) for r in denials] == [("deny", UNAVAILABLE)] * 2
        assert verify_chain(at_start.log).ok

    def test_the_other_server_is_recorded_as_forwarded(self, at_start):
        decided = at_start.decided("good")
        assert [(r["effect"], r["args_sha256"]) for r in decided] == [
            ("allow", _hash_args({"text": "one"})), ("allow", _hash_args({"text": "four"})),
        ]

    def test_one_stderr_line_names_the_server_and_the_reason(self, at_start):
        lines = at_start.named()
        assert len(lines) == 1, at_start.stderr
        assert lines[0].endswith(AT_START[at_start.mode]), lines[0]

    def test_no_traceback_and_nothing_the_upstream_wrote_is_repeated(self, at_start):
        assert "Traceback" not in at_start.stderr
        assert NOISE not in at_start.everything()

    def test_the_session_lists_the_server_as_suspended(self, at_start):
        assert at_start.session.suspended == {"bad"}

    def test_the_failed_upstream_is_not_started_again_by_the_calls_that_follow(self, at_start):
        assert at_start.starts == (0 if at_start.mode == "not_found" else 1)

    def test_session_start_names_the_environment_only_of_a_server_that_was_started(self, at_start):
        session_start = next(r for r in at_start.records if r["event"] == "SESSION_START")
        started = "bad" in session_start["upstream_env"]
        assert started == (at_start.mode != "not_found")
        assert "good" in session_start["upstream_env"]


class TestTheEnvironmentHintAtStart:
    """DESIGN.md 3.4 point 8 applies to a server that was started and failed at start."""

    def test_a_manifest_with_no_environment_member_gets_the_second_line(
        self, at_start_no_environment,
    ):
        lines = at_start_no_environment.named()
        if at_start_no_environment.mode == "not_found":
            assert len(lines) == 1, "the command was not found: no variable could have helped"
            assert "environment.allow" not in lines[0]
        else:
            assert len(lines) == 2, at_start_no_environment.stderr
            assert lines[0].endswith(AT_START[at_start_no_environment.mode])
            assert lines[1].endswith(HINT)

    def test_the_other_server_works_and_the_hint_names_no_value(self, at_start_no_environment):
        assert at_start_no_environment.responses[13]["result"]["content"][0]["text"] == "four"
        assert NOISE not in at_start_no_environment.everything()


class TestAnUpstreamThatFailsDuringACall:
    def test_the_host_gets_an_error_for_that_call(self, during_a_call):
        error = during_a_call.responses[11]["error"]
        assert error["code"] == JSONRPC_DENY_CODE
        assert error["data"]["reason"] == UNAVAILABLE
        assert "may have reached the server" in error["message"]
        assert "result" not in during_a_call.responses[11]

    def test_the_other_server_answers_before_and_after(self, during_a_call):
        assert during_a_call.responses[10]["result"]["content"][0]["text"] == "one"
        assert during_a_call.responses[13]["result"]["content"][0]["text"] == "four"

    def test_the_record_of_the_call_stays_as_written(self, during_a_call):
        first, later = during_a_call.decided("bad")
        assert (first["effect"], first["reason"]) == ("allow", "resolved")
        assert first["args_sha256"] == _hash_args({"text": "two"})
        assert first["tool"] == "echo"

    def test_a_later_call_is_denied_as_unavailable_and_recorded_as_a_denial(self, during_a_call):
        error = during_a_call.responses[12]["error"]
        assert error["code"] == JSONRPC_DENY_CODE
        assert error["data"]["reason"] == UNAVAILABLE
        _first, later = during_a_call.decided("bad")
        assert (later["effect"], later["reason"]) == ("deny", UNAVAILABLE)
        assert later["args_sha256"] == _hash_args({"text": "three"})

    def test_there_are_two_records_for_the_failing_server_and_the_chain_verifies(
        self, during_a_call,
    ):
        assert len(during_a_call.decided("bad")) == 2
        assert verify_chain(during_a_call.log).ok

    def test_one_stderr_line_names_the_server_and_the_reason(self, during_a_call):
        lines = during_a_call.named()
        assert len(lines) == 1, during_a_call.stderr
        assert lines[0].endswith(DURING_A_CALL[during_a_call.mode]), lines[0]
        assert "Traceback" not in during_a_call.stderr
        assert NOISE not in during_a_call.everything()

    def test_the_server_is_suspended_and_no_taint_comes_from_an_answer_that_never_came(
        self, during_a_call,
    ):
        assert during_a_call.session.suspended == {"bad"}
        assert during_a_call.session.tainted_by == {"tool.response.probe"}, (
            "only the good server answered; the failed server's provenance class is not added"
        )

    def test_the_failed_upstream_is_not_started_again_by_the_call_that_follows(self, during_a_call):
        assert during_a_call.starts == 1

    def test_the_tools_list_is_not_rebuilt_during_the_session(self, during_a_call):
        names = sorted(tool["name"] for tool in during_a_call.responses[14]["result"]["tools"])
        assert names == ["bad__echo", "good__echo"]


class TestLearningModeFollowsTheSameRules:
    def test_the_gate_keeps_running_and_the_other_server_works(self, learning_mode):
        assert learning_mode.responses[10]["result"]["content"][0]["text"] == "one"
        assert learning_mode.responses[13]["result"]["content"][0]["text"] == "four"

    def test_a_call_to_the_failed_server_is_an_error_with_the_same_reason(self, learning_mode):
        error = learning_mode.responses[12]["error"]
        assert error["data"]["reason"] == UNAVAILABLE
        assert "result" not in learning_mode.responses[12]

    def test_one_stderr_line_names_the_server_and_nothing_the_upstream_wrote_is_repeated(
        self, learning_mode,
    ):
        lines = learning_mode.named()
        assert len(lines) == 1, learning_mode.stderr
        expected = {**AT_START, **DURING_A_CALL}[learning_mode.mode]
        assert lines[0].endswith(expected), lines[0]
        assert "Traceback" not in learning_mode.stderr
        assert NOISE not in learning_mode.everything()


class TestWhatIsNotAnUpstreamFailure:
    def test_a_message_the_pipe_cannot_encode_is_not_blamed_on_the_upstream(self):
        class Pipe:
            def write(self, text):
                raise UnicodeEncodeError("charmap", text, 0, 1, "character maps to <undefined>")

            def flush(self):
                pass

        class Proc:
            stdin = Pipe()
            stdout = io.StringIO()

        with pytest.raises(UnicodeEncodeError):
            _send_and_recv(Proc(), "bad", {"jsonrpc": "2.0", "id": 3, "method": "tools/call"})


class TestControlsThatDoNotChange:
    def test_two_working_servers_both_answer_and_the_gate_says_nothing_about_upstreams(
        self, tmp_path,
    ):
        outcome = _run(tmp_path, "works", bad_first=True)

        for request_id, text in ((10, "one"), (11, "two"), (12, "three"), (13, "four")):
            assert outcome.responses[request_id]["result"]["content"][0]["text"] == text
        assert [line for line in outcome.stderr.splitlines() if "upstream" in line] == []

    def test_a_manifest_that_does_not_load_still_ends_the_gate(self, tmp_path):
        broken = tmp_path / "broken.cap.yaml"
        broken.write_text("schema: not-a-manifest\n", encoding="utf-8")

        with pytest.raises(ManifestError):
            _run(tmp_path, "works", bad_first=True, bad_manifest=broken)

    def test_a_broken_pipe_to_the_host_still_ends_the_gate(self, tmp_path):
        class HostGone(io.StringIO):
            def write(self, text):
                raise BrokenPipeError

        cfg = _config(tmp_path, "works", bad_first=False, bad_manifest=DECLARED)
        host_in = io.StringIO(json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        ) + "\n")

        with open(tmp_path / "stderr.txt", "w+", encoding="utf-8") as err:
            with contextlib.redirect_stderr(err), pytest.raises(BrokenPipeError):
                run_enforce(cfg, host_in=host_in, host_out=HostGone())
