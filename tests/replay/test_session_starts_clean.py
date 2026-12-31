"""Replay test: a new session starts without the taint of the last one (issue #401).

This records what the gate does today. It does not say that it should. Session state is made when
the gate starts (DESIGN.md 11.1): the taint set, `private_touched` and `untrusted_seen` live in the
memory of one gate process, and the only thing the gate reads from the audit log at start is the
chain head (8.6). So an attack that stores something in one session and uses it in the next gets
no help from taint at the start of the second session. DESIGN.md 10 and the README say so.

Two sessions run through the real mux (`run_enforce`) over one config and one audit log, against
the stand-in server of tests/fixtures/fake_mcp_server.py:

  session 1: `get_file` (allowed) taints the session, then `send_email` meets the third leg of the
             trifecta, and the person at the prompt answers no;
  session 2: a new run, `send_email` first.

The approval prompt is what the person sees: it names the reason and the taint classes. If a later
design keeps taint for a workspace across sessions, this is the test that changes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from bawbel_gate._const import JSONRPC_DENY_CODE, REASON_APPROVAL_DENIED
from bawbel_gate.audit.writer import verify_chain
from bawbel_gate.mux.config import ApprovalConfig, GateConfig, ServerConfig
from tests.proxy_harness import empty_console_state, run_enforce_session

FIXTURES = Path(__file__).parent.parent / "fixtures"
FAKE_SERVER = FIXTURES / "fake_mcp_server.py"
MANIFEST = FIXTURES / "proxy_test.cap.yaml"

INITIALIZE = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}


def _call(message_id: int, name: str, arguments: dict) -> dict:
    return {
        "jsonrpc": "2.0", "id": message_id, "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


GET_FILE = _call(2, "files__get_file", {"path": "a.txt"})
SEND_EMAIL_FIRST = _call(2, "files__send_email", {"to": "x@example.com"})
SEND_EMAIL_SECOND = _call(3, "files__send_email", {"to": "x@example.com"})


def _cfg(audit_log: Path) -> GateConfig:
    server = ServerConfig(
        name="files", command=sys.executable, args=[str(FAKE_SERVER)], manifest=MANIFEST,
    )
    return GateConfig(
        audit_log=audit_log, servers=[server],
        approval=ApprovalConfig(channel="terminal", timeout_seconds=5),
    )


def _session(cfg: GateConfig, messages: list[dict]):
    """One run of the gate. Returns the answers by id and the live session state."""
    state = empty_console_state(cfg)
    sent = run_enforce_session(cfg, messages, console_state=state, approval_input_fn=lambda: "n")
    (session,) = state.sessions.values()
    return {m["id"]: m for m in sent}, session


def _records(audit_log: Path) -> list[dict]:
    return [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines()]


def _decisions(records: list[dict], session_id: str) -> list[dict]:
    return [r for r in records if r["event"] == "CALL_DECIDED" and r["session"] == session_id]


class TestANewSessionStartsWithoutTheTaintOfTheLastOne:
    def test_the_second_session_decides_the_call_as_a_fresh_gate_does(self, tmp_path, capfd):
        shared = _cfg(tmp_path / "shared.jsonl")

        first_answers, first = _session(shared, [INITIALIZE, GET_FILE, SEND_EMAIL_SECOND])
        first_prompt = capfd.readouterr().err
        assert "result" in first_answers[2]  # get_file was allowed and forwarded
        assert first_answers[3]["error"]["code"] == JSONRPC_DENY_CODE
        assert first_answers[3]["error"]["data"]["reason"] == REASON_APPROVAL_DENIED
        assert "Reason:  trifecta_third_leg" in first_prompt
        assert "Taint:   tool.response.files" in first_prompt
        assert first.tainted_by == {"tool.response.files"}
        assert first.private_touched and first.untrusted_seen

        second_answers, second = _session(shared, [INITIALIZE, SEND_EMAIL_FIRST])
        second_prompt = capfd.readouterr().err
        assert "Reason:  resolved" in second_prompt
        assert "Taint:   (none)" in second_prompt
        assert second.session_id != first.session_id
        assert second.tainted_by == set()
        assert not second.private_touched and not second.untrusted_seen

        fresh = _cfg(tmp_path / "fresh.jsonl")
        fresh_answers, _ = _session(fresh, [INITIALIZE, SEND_EMAIL_FIRST])
        capfd.readouterr()
        assert second_answers[2]["error"] == fresh_answers[2]["error"]

    def test_the_record_of_the_first_call_of_the_second_session_holds_no_taint(self, tmp_path):
        shared = _cfg(tmp_path / "audit.jsonl")
        _, first = _session(shared, [INITIALIZE, GET_FILE, SEND_EMAIL_SECOND])
        _, second = _session(shared, [INITIALIZE, SEND_EMAIL_FIRST])

        records = _records(shared.audit_log)
        first_decided = _decisions(records, first.session_id)
        second_decided = _decisions(records, second.session_id)
        assert [r["taint"] for r in first_decided] == [[], ["tool.response.files"]]
        assert [r["taint"] for r in second_decided] == [[]]
        assert [r["event"] for r in records if r["session"] == second.session_id] == [
            "SESSION_START", "CALL_DECIDED", "SESSION_END",
        ]

    def test_the_log_of_both_sessions_is_one_chain_that_verifies(self, tmp_path):
        shared = _cfg(tmp_path / "audit.jsonl")
        _session(shared, [INITIALIZE, GET_FILE, SEND_EMAIL_SECOND])
        _session(shared, [INITIALIZE, SEND_EMAIL_FIRST])

        result = verify_chain(shared.audit_log)
        assert result.ok, result.error
        assert result.records == 7  # 4 records of the first session and 3 of the second
