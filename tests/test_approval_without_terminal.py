"""Issue #408: a call that needs approval is denied at once when standard input is not a terminal.

DESIGN.md 7.5, "Without a terminal". When an MCP client starts the gate, standard input is the
client's stream of messages. The prompt used to be answered from that stream, so the client's next
message was read as the answer, and when the client sent several messages in one write, every
message that had already arrived behind the call was lost too.

The rule these tests pin: if standard input is not a terminal, the gate asks nobody and reads
nothing from standard input as an answer. It denies the call at once with the reason
`approval_unavailable`, writes one line to standard error, records the denial, and answers every
other message as it would. No input that is not a terminal can grant.

The tests that start the real `serve` command send one call that needs approval and five other
messages in one write, and read what comes back. The tests on a pseudo-terminal are in
tests/test_approval_terminal_pty.py.

These tests were committed failing, before the change.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

from bawbel_gate._const import JSONRPC_DENY_CODE
from bawbel_gate.ops.posture import compute_posture, render_posture_report
from bawbel_gate.policy import approval
from tests.pin_helpers import BASE_MANIFEST, CLI, FAKE_SERVER

UNAVAILABLE = "approval_unavailable"


def _message(request_id: int, method: str, params: dict | None = None) -> dict:
    message = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        message["params"] = params
    return message


def _call(request_id: int, tool: str, **arguments) -> dict:
    return _message(request_id, "tools/call", {"name": tool, "arguments": arguments})


def _lines(*messages: dict) -> str:
    return "".join(json.dumps(message) + "\n" for message in messages)


# One initialize, one call that is allowed, one call that needs approval, three more requests.
FIRST = (
    _message(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}}),
    _call(2, "files__get_file", path="/a"),
    _call(3, "files__send_email", to="x@example.com"),
)
REST = (_message(4, "tools/list"), _message(5, "tools/list"), _message(6, "tools/list"))


def _gate_yaml(tmp_path: Path) -> Path:
    path = tmp_path / "gate.yaml"
    path.write_text(yaml.safe_dump({
        "schema": "bawbel/gate-config/v1",
        "audit_log": str(tmp_path / "audit.jsonl"),
        "approval": {"channel": "terminal", "timeout_seconds": 5, "on_timeout": "deny"},
        "servers": [{
            "name": "files", "command": sys.executable, "args": [str(FAKE_SERVER)],
            "manifest": str(BASE_MANIFEST),
        }],
    }), encoding="utf-8")
    return path


def _serve(tmp_path: Path, **stdin) -> subprocess.CompletedProcess:
    """The real `serve`, with `input=` text or `stdin=` an open file."""
    return subprocess.run(
        [*CLI, "serve", "-c", str(_gate_yaml(tmp_path))], capture_output=True, text=True,
        timeout=60, cwd=tmp_path, **stdin,
    )


def _answers(proc: subprocess.CompletedProcess) -> dict:
    messages = [json.loads(line) for line in proc.stdout.splitlines() if line.startswith("{")]
    return {message["id"]: message for message in messages}


def _reason(answers: dict, request_id: int) -> str | None:
    """The reason in the deny error that answered a request, or None when it was not denied."""
    return answers.get(request_id, {}).get("error", {}).get("data", {}).get("reason")


def _decided(tmp_path: Path) -> list[dict]:
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    return [r for r in map(json.loads, lines) if r["event"] == "CALL_DECIDED"]


def _the_send_email_record(tmp_path: Path) -> dict:
    (record,) = [r for r in _decided(tmp_path) if r["tool"] == "send_email"]
    return record


# ---------------------------------------------------------------------------
# The channel, without a process
# ---------------------------------------------------------------------------


class _NeverRead:
    """Standard input that is not a terminal and fails the test if anything reads it."""

    def isatty(self) -> bool:
        return False

    def readline(self) -> str:
        raise AssertionError("standard input was read")

    @property
    def buffer(self):
        raise AssertionError("standard input was read")


def _ask(monkeypatch, stdin, **kwargs):
    monkeypatch.setattr(sys, "stdin", stdin)
    shown: list[str] = []
    began = time.monotonic()
    outcome = approval.request_approval(
        "send_email", {"to": "x@example.com"}, {"tool.response.files"}, "trifecta_third_leg", [],
        timeout_s=30, output_fn=shown.append, **kwargs,
    )
    return outcome, time.monotonic() - began, shown


def test_a_stream_that_is_not_a_terminal_is_denied_at_once_and_is_not_read(monkeypatch):
    outcome, seconds, shown = _ask(monkeypatch, _NeverRead())
    assert outcome == UNAVAILABLE
    assert seconds < 5, f"waited {seconds:.1f} s for an answer nobody can give"
    assert not any("Grant?" in text for text in shown), shown


def test_the_one_line_for_the_operator_says_why_and_that_the_call_is_denied(monkeypatch):
    _outcome, _seconds, shown = _ask(monkeypatch, _NeverRead())
    text = "".join(shown)
    assert text.count("\n") == 1, repr(text)
    assert "approval unavailable" in text
    assert "standard input is not a terminal" in text
    assert "denied" in text


@pytest.mark.parametrize("make", [lambda: None, lambda: _closed()], ids=["none", "closed"])
def test_a_missing_or_closed_standard_input_is_not_a_terminal(monkeypatch, make):
    outcome, seconds, _shown = _ask(monkeypatch, make())
    assert outcome == UNAVAILABLE
    assert seconds < 5


def _closed() -> io.StringIO:
    stream = io.StringIO()
    stream.close()
    return stream


# ---------------------------------------------------------------------------
# The real command, over pipes
# ---------------------------------------------------------------------------


def test_one_call_that_needs_approval_and_five_other_messages_in_one_write_all_get_an_answer(
    tmp_path,
):
    proc = _serve(tmp_path, input=_lines(*FIRST, *REST))
    answers = _answers(proc)
    assert sorted(answers) == [1, 2, 3, 4, 5, 6], f"no answer for {set(range(1, 7)) - set(answers)}"
    for request_id in (1, 2, 4, 5, 6):
        assert "result" in answers[request_id], answers[request_id]
    error = answers[3]["error"]
    assert error["code"] == JSONRPC_DENY_CODE
    assert error["data"]["reason"] == UNAVAILABLE
    assert "result" not in answers[3], "the call was forwarded"
    assert proc.returncode == 0, proc.stderr


def test_the_denial_is_recorded_with_the_new_reason_and_the_call_is_not_executed(tmp_path):
    proc = _serve(tmp_path, input=_lines(*FIRST, *REST))
    record = _the_send_email_record(tmp_path)
    assert (record["effect"], record["reason"]) == ("deny", UNAVAILABLE)
    assert not any(r["effect"] == "approve" for r in _decided(tmp_path)), "an approval was recorded"
    assert "Grant?" not in proc.stderr
    assert "approval unavailable" in proc.stderr
    verify = subprocess.run(
        [*CLI, "audit", "verify", str(tmp_path / "audit.jsonl")], capture_output=True, text=True,
    )
    assert verify.returncode == 0, verify.stdout + verify.stderr


@pytest.mark.parametrize("where", ["right after the call", "at the end"])
def test_a_line_that_says_y_is_not_read_as_the_answer(tmp_path, where):
    """The old way to approve: another line on the same stream, such as `echo y`."""
    if where == "right after the call":
        sent = _lines(*FIRST) + "y\n" + _lines(*REST)
    else:
        sent = _lines(*FIRST, *REST) + "y\n"
    proc = _serve(tmp_path, input=sent)
    answers = _answers(proc)
    assert _reason(answers, 3) == UNAVAILABLE
    assert "result" not in answers[3], "the call was granted by a line on the same stream"
    assert sorted(answers) == [1, 2, 3, 4, 5, 6], f"answers for {sorted(answers)}"
    assert _the_send_email_record(tmp_path)["effect"] == "deny"


def test_standard_input_from_a_file_is_not_a_terminal(tmp_path):
    messages = tmp_path / "messages.jsonl"
    messages.write_text(_lines(*FIRST, *REST) + "y\n", encoding="utf-8")
    with messages.open("rb") as stdin:
        proc = _serve(tmp_path, stdin=stdin)
    answers = _answers(proc)
    assert _reason(answers, 3) == UNAVAILABLE
    assert sorted(answers) == [1, 2, 3, 4, 5, 6]
    assert _the_send_email_record(tmp_path)["effect"] == "deny"


# ---------------------------------------------------------------------------
# posture counts the new reason
# ---------------------------------------------------------------------------


def _log(tmp_path: Path, *reasons: str) -> Path:
    log = tmp_path / "posture.jsonl"
    log.write_text("".join(
        json.dumps({"event": "CALL_DECIDED", "effect": "deny", "reason": reason}) + "\n"
        for reason in reasons
    ), encoding="utf-8")
    return log


def test_posture_counts_the_calls_denied_for_want_of_a_terminal(tmp_path):
    stats = compute_posture(_log(tmp_path, UNAVAILABLE, "approval_denied", UNAVAILABLE, "no_grant"))
    assert stats.approval_unavailable == 2
    assert stats.deny_count == 4, "they are denials, and counted as denials too"


def test_posture_shows_the_count_in_the_text_and_in_the_json(tmp_path):
    stats = compute_posture(_log(tmp_path, UNAVAILABLE, UNAVAILABLE, UNAVAILABLE))
    text = render_posture_report(stats)
    assert [line for line in text.splitlines() if "approval unavailable" in line][0].endswith("3")
    assert json.loads(render_posture_report(stats, "json"))["approval_unavailable"] == 3


def test_posture_reads_zero_when_no_call_was_denied_for_want_of_a_terminal(tmp_path):
    stats = compute_posture(_log(tmp_path, "approval_denied", "approval_timeout"))
    assert stats.approval_unavailable == 0


def test_posture_counts_the_denial_that_a_real_run_recorded(tmp_path):
    _serve(tmp_path, input=_lines(*FIRST, *REST))
    assert compute_posture(tmp_path / "audit.jsonl").approval_unavailable == 1
