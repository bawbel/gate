"""Issue #390: learning mode does not forward a call to a server that refused its handshake.

DESIGN.md 3.3, "An upstream that fails", point 3: a server whose `initialize` was answered with
an error is suspended, and a `tools/call` to it is denied with the reason `drift:suspended`.
Point 5: learning mode follows the same rules, and a call to a suspended server is answered with
the same error and is not forwarded. Learning mode forwarded it, recorded it as allowed, and wrote
an observation of it.

Every test starts the stdlib handshake probe server twice: `good`, which completes the handshake,
and `bad`, which refuses it in one of three ways (an error, the error -32022 of a protocol version
it does not support, or a result that is not an object). The host asks for `tools/list` and then
calls `bad__echo` and `good__echo`. The first test class runs enforcement, which has done the
right thing since #27, as the reference. These tests were committed failing, before the change:
the learning-mode tests of the second and third class fail on `develop`.
"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from bawbel_gate._const import JSONRPC_DENY_CODE
from bawbel_gate.mux.config import ApprovalConfig, GateConfig, ServerConfig
from bawbel_gate.mux.proxy import run_learn
from tests.proxy_harness import run_enforce_session

FIXTURES = Path(__file__).parent / "fixtures"
PROBE = FIXTURES / "handshake_probe_server.py"
MANIFEST = FIXTURES / "handshake_probe.cap.yaml"  # grants `echo: allow`, denies the rest
REFUSALS = ["reject", "malformed", "unsupported"]


def _cfg(tmp_path: Path, bad_mode: str) -> GateConfig:
    return GateConfig(
        audit_log=tmp_path / "audit.jsonl",
        servers=[
            ServerConfig(
                name=name, command=sys.executable,
                args=[str(PROBE), mode, str(tmp_path / f"{name}.log")], manifest=MANIFEST,
            )
            for name, mode in (("good", "strict"), ("bad", bad_mode))
        ],
        approval=ApprovalConfig(channel="terminal", timeout_seconds=5),
    )


MESSAGES = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    {"jsonrpc": "2.0", "id": 10, "method": "tools/call",
     "params": {"name": "bad__echo", "arguments": {"text": "to bad"}}},
    {"jsonrpc": "2.0", "id": 11, "method": "tools/call",
     "params": {"name": "good__echo", "arguments": {"text": "to good"}}},
]


def _session(tmp_path: Path, bad_mode: str, *, learn: bool) -> dict[int, dict]:
    cfg = _cfg(tmp_path, bad_mode)
    if not learn:
        return {m["id"]: m for m in run_enforce_session(cfg, MESSAGES)}
    host_out = io.StringIO()
    run_learn(
        cfg, host_out=host_out, obs_path=tmp_path / "observations.jsonl",
        host_in=io.StringIO("".join(json.dumps(m) + "\n" for m in MESSAGES)),
    )
    return {m["id"]: m for m in (json.loads(line) for line in host_out.getvalue().splitlines())}


def _received(tmp_path: Path, name: str) -> list[str]:
    """The methods the server received, in order."""
    lines = (tmp_path / f"{name}.log").read_text(encoding="utf-8").splitlines()
    return [json.loads(line)["recv"]["method"] for line in lines if "recv" in json.loads(line)]


def _decided(tmp_path: Path) -> list[tuple]:
    records = [json.loads(line) for line in
               (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    return [(r["server"], r["tool"], r["effect"], r["reason"])
            for r in records if r["event"] == "CALL_DECIDED"]


def _observed(tmp_path: Path) -> list[tuple]:
    path = tmp_path / "observations.jsonl"
    if not path.exists():
        return []
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return [(r["server"], r["tool"]) for r in records if "server" in r]


@pytest.mark.parametrize("bad_mode", REFUSALS)
class TestEnforcementDeniesACallToAServerThatRefusedItsHandshake:
    """The reference: what learning mode is asked to do as well."""

    def test_the_host_gets_32031_with_the_reason_drift_suspended(self, tmp_path, bad_mode):
        responses = _session(tmp_path, bad_mode, learn=False)

        error = responses[10]["error"]
        assert error["code"] == JSONRPC_DENY_CODE
        assert error["data"]["reason"] == "drift:suspended"

    def test_the_server_receives_only_the_initialize(self, tmp_path, bad_mode):
        _session(tmp_path, bad_mode, learn=False)

        assert _received(tmp_path, "bad") == ["initialize"]

    def test_the_denial_is_recorded(self, tmp_path, bad_mode):
        _session(tmp_path, bad_mode, learn=False)

        assert _decided(tmp_path) == [
            ("bad", "echo", "deny", "drift:suspended"), ("good", "echo", "allow", "resolved"),
        ]


@pytest.mark.parametrize("bad_mode", REFUSALS)
class TestLearningModeDeniesACallToAServerThatRefusedItsHandshake:
    def test_the_host_gets_the_error_that_enforcement_gives(self, tmp_path, bad_mode):
        (tmp_path / "enforce").mkdir()
        enforcing = _session(tmp_path / "enforce", bad_mode, learn=False)
        learning = _session(tmp_path, bad_mode, learn=True)

        assert "result" not in learning[10], learning[10]
        assert learning[10]["error"] == enforcing[10]["error"]

    def test_the_server_receives_only_the_initialize(self, tmp_path, bad_mode):
        _session(tmp_path, bad_mode, learn=True)

        assert _received(tmp_path, "bad") == ["initialize"], (
            "a refused handshake gets no tools/call, in learning mode as well"
        )

    def test_the_denial_is_recorded_and_the_call_is_not_recorded_as_allowed(
        self, tmp_path, bad_mode,
    ):
        _session(tmp_path, bad_mode, learn=True)

        assert _decided(tmp_path) == [
            ("bad", "echo", "deny", "drift:suspended"), ("good", "echo", "allow", "resolved"),
        ]

    def test_nothing_is_observed_about_a_call_that_was_not_forwarded(self, tmp_path, bad_mode):
        _session(tmp_path, bad_mode, learn=True)

        assert _observed(tmp_path) == [("good", "echo")]


@pytest.mark.parametrize("bad_mode", REFUSALS)
class TestTheHealthyServerStillWorksInLearningMode:
    """Pass before and after the change: they pin what must not change."""

    def test_the_other_server_is_listed_and_answers_its_call(self, tmp_path, bad_mode):
        responses = _session(tmp_path, bad_mode, learn=True)

        assert [tool["name"] for tool in responses[2]["result"]["tools"]] == ["good__echo"]
        assert responses[11]["result"]["content"][0]["text"] == "to good"
        assert _received(tmp_path, "good").count("tools/call") == 1
