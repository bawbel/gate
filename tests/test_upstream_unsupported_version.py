"""Issue #378: a server that answers `initialize` with -32022 is suspended, and the line says why.

DESIGN.md 3.3, "Gate to upstream". MCP 2026-07-28 (basic/versioning, "Protocol Version Negotiation")
says a server that does not implement the requested version MUST answer with error -32022 and the
versions it supports in `error.data.supported`. The gate sends one version in `initialize`. Before
this change the server was suspended with `initialize failed, server suspended`, and, for a
manifest with no `environment` member, the line about `environment.allow`, which is not the cause.

Every run has a second, working server next to the one that answers -32022, listed before it and
after it. These tests were committed failing, before the change: the tests that check the line on
stderr fail, and the others pass, because they pin what must not change (the other server works,
the denial and its record, nothing the upstream wrote is repeated). The class named
TestUnsupportedVersionControls passes before and after.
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

from bawbel_gate._const import JSONRPC_DENY_CODE, MCP_PROTOCOL_VERSION
from bawbel_gate.mux.config import ApprovalConfig, GateConfig, ServerConfig
from bawbel_gate.mux.proxy import run_enforce, run_learn
from tests.fixtures.handshake_probe_server import REJECT_TEXT
from tests.proxy_harness import empty_console_state

FIXTURES = Path(__file__).parent / "fixtures"
PROBE = FIXTURES / "handshake_probe_server.py"
DECLARED = FIXTURES / "handshake_probe.cap.yaml"  # has `environment: allow: []`
UNDECLARED = FIXTURES / "handshake_probe_no_environment.cap.yaml"  # no `environment` member
HINT = (
    "started with the baseline only, because its manifest has no environment member; "
    "list the variables it needs in environment.allow"
)
SENT = MCP_PROTOCOL_VERSION


def _line(supported: str) -> str:
    return (
        f"does not support MCP version {SENT} (error -32022; {supported}), server suspended"
    )


# What the one stderr line says for each mode of the fixture upstream.
EXPECTED = {
    "unsupported": _line("it supports 2026-07-28, 2025-11-25"),
    "unsupported_hostile": _line("it supports 2026-07-28"),
    "unsupported_no_list": _line("it did not say which versions it supports"),
    "unsupported_many": _line("it supports " + ", ".join(f"2026-{m:02d}-01" for m in range(1, 9))),
}
ORDERS = [True, False]  # the server that answers -32022 is listed before the good one, or after it


@dataclass
class Outcome:
    mode: str
    responses: dict[int, dict]
    records: list[dict]
    stderr: str
    state: object
    bad_log: Path

    def named(self) -> list[str]:
        return [line for line in self.stderr.splitlines() if "upstream bad:" in line]

    def received_by_bad(self) -> list[str]:
        """The methods the -32022 server received, in order (the fixture logs each message)."""
        entries = [json.loads(line) for line in self.bad_log.read_text().splitlines()]
        return [entry["recv"]["method"] for entry in entries if "recv" in entry]

    def everything(self) -> str:
        return self.stderr + json.dumps(list(self.responses.values()))

    @property
    def session(self):
        return next(iter(self.state.sessions.values()))


def _call(request_id: int, server: str, text: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": f"{server}__echo", "arguments": {"text": text}}}


def _run(
    tmp_path: Path, mode: str, *, bad_first: bool, manifest: Path, learn: bool = False,
) -> Outcome:
    good = ServerConfig(
        name="good", command=sys.executable,
        args=[str(PROBE), "strict", str(tmp_path / "good.log")], manifest=DECLARED,
    )
    bad = ServerConfig(
        name="bad", command=sys.executable,
        args=[str(PROBE), mode, str(tmp_path / "bad.log")], manifest=manifest,
    )
    cfg = GateConfig(
        audit_log=tmp_path / "audit.jsonl", servers=[bad, good] if bad_first else [good, bad],
        approval=ApprovalConfig(channel="terminal", timeout_seconds=5),
    )
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        _call(10, "good", "one"), _call(11, "bad", "two"), _call(13, "good", "four"),
    ]
    host_in = io.StringIO("".join(json.dumps(m) + "\n" for m in messages))
    host_out = io.StringIO()
    state = empty_console_state(cfg)
    with open(tmp_path / "stderr.txt", "w+", encoding="utf-8") as err:
        with contextlib.redirect_stderr(err):
            if learn:
                run_learn(cfg, console_state=state, host_in=host_in, host_out=host_out,
                          obs_path=tmp_path / "observations.jsonl")
            else:
                run_enforce(cfg, console_state=state, host_in=host_in, host_out=host_out)
        err.flush()
        err.seek(0)
        stderr = err.read()
    sent = [json.loads(line) for line in host_out.getvalue().splitlines()]
    records = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    return Outcome(mode, {m["id"]: m for m in sent}, records, stderr, state, tmp_path / "bad.log")


def _params(modes, manifests):
    params = []
    for mode, bad_first, (name, manifest) in itertools.product(modes, ORDERS, manifests):
        order = "bad-first" if bad_first else "good-first"
        params.append(pytest.param((mode, bad_first, manifest), id=f"{mode}-{order}-{name}"))
    return params


BOTH_MANIFESTS = [("declared", DECLARED), ("undeclared", UNDECLARED)]


@pytest.fixture(scope="class", params=_params(EXPECTED, BOTH_MANIFESTS))
def answered(request, tmp_path_factory) -> Outcome:
    mode, bad_first, manifest = request.param
    return _run(tmp_path_factory.mktemp("v"), mode, bad_first=bad_first, manifest=manifest)


LEARNING_MODES = ["unsupported", "unsupported_hostile"]


@pytest.fixture(scope="class", params=_params(LEARNING_MODES, BOTH_MANIFESTS[1:]))
def answered_in_learning_mode(request, tmp_path_factory) -> Outcome:
    mode, bad_first, manifest = request.param
    return _run(
        tmp_path_factory.mktemp("vl"), mode, bad_first=bad_first, manifest=manifest, learn=True,
    )


class TestAServerThatAnswersInitializeWithMinus32022:
    def test_the_other_server_keeps_its_tool_and_answers_before_and_after(self, answered):
        tools = [tool["name"] for tool in answered.responses[2]["result"]["tools"]]
        assert tools == ["good__echo"]
        assert answered.responses[10]["result"]["content"][0]["text"] == "one"
        assert answered.responses[13]["result"]["content"][0]["text"] == "four"

    def test_a_call_to_it_is_denied_and_the_denial_is_recorded(self, answered):
        error = answered.responses[11]["error"]
        assert error["code"] == JSONRPC_DENY_CODE
        assert error["data"]["reason"] == "drift:suspended"
        decided = [r for r in answered.records if r["event"] == "CALL_DECIDED"]
        denials = [r for r in decided if r["server"] == "bad"]
        assert [(r["effect"], r["reason"]) for r in denials] == [("deny", "drift:suspended")]

    def test_one_line_names_the_server_and_the_versions_and_there_is_no_environment_line(
        self, answered,
    ):
        lines = answered.named()
        assert len(lines) == 1, answered.stderr
        assert lines[0].endswith(EXPECTED[answered.mode]), lines[0]
        assert "environment.allow" not in answered.stderr

    def test_nothing_else_the_upstream_wrote_is_repeated(self, answered):
        assert REJECT_TEXT not in answered.everything()
        assert "forged line" not in answered.everything()
        assert "Unsupported protocol version" not in answered.everything()

    def test_the_session_lists_the_server_as_suspended(self, answered):
        assert answered.session.suspended == {"bad"}

    def test_the_gate_does_not_retry_the_server_receives_one_initialize_and_nothing_more(
        self, answered,
    ):
        assert answered.received_by_bad() == ["initialize"], (
            "no notifications/initialized, no tools/list, no second initialize with another version"
        )


class TestLearningModeFollowsTheSameRule:
    def test_the_other_server_works_and_one_line_names_the_versions(
        self, answered_in_learning_mode,
    ):
        outcome = answered_in_learning_mode
        assert outcome.responses[10]["result"]["content"][0]["text"] == "one"
        assert outcome.responses[13]["result"]["content"][0]["text"] == "four"
        lines = outcome.named()
        assert len(lines) == 1, outcome.stderr
        assert lines[0].endswith(EXPECTED[outcome.mode])
        assert "environment.allow" not in outcome.stderr
        received = outcome.received_by_bad()
        assert received[0] == "initialize"
        assert "notifications/initialized" not in received and "tools/list" not in received, (
            "learning mode forwards a call to a server that refused its handshake, as it did, "
            "but the handshake itself is not retried"
        )


class TestUnsupportedVersionControls:
    def test_an_initialize_error_with_another_code_still_gets_the_line_it_got(self, tmp_path):
        outcome = _run(tmp_path, "reject", bad_first=True, manifest=DECLARED)

        assert [line.split("upstream bad: ")[1] for line in outcome.named()] == [
            "initialize failed, server suspended"
        ]
        assert outcome.responses[11]["error"]["data"]["reason"] == "drift:suspended"
        assert outcome.responses[13]["result"]["content"][0]["text"] == "four"

    def test_and_a_manifest_with_no_environment_member_still_gets_the_environment_line(
        self, tmp_path,
    ):
        outcome = _run(tmp_path, "reject", bad_first=False, manifest=UNDECLARED)

        lines = outcome.named()
        assert len(lines) == 2, outcome.stderr
        assert lines[1].endswith(HINT)
        assert REJECT_TEXT not in outcome.everything()
