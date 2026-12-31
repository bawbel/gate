"""Issue #395: what the gate does when the lock between processes cannot be taken (DESIGN.md 8.6).

Each append takes an exclusive lock on the side file `<audit_log>.lock`, reads the last record of
the log again, writes one record and lets go. These tests run real `serve` processes and a real
process that holds the lock, and they cover the cases the decision answers once a gate is running:
the lock is not free in time, its holder is killed, the lock file cannot be opened, the last line of
the log is incomplete, and `clear` meets a lock that is not free. In each, a call whose record
cannot be written is not forwarded (no record, no forward). The same causes at the start of a
session are in tests/test_audit_lock_start.py, and the link in tests/test_audit_lock_link.py.

They were committed failing, before the change: `develop` took no lock, so each of them failed on
it.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

from bawbel_gate._const import JSONRPC_DENY_CODE
from tests.fixtures import lock_probe
from tests.pin_helpers import CLI
from tests.test_audit_two_gates import (
    _assert_log_holds_every_forwarded_call,
    _assert_verifies,
    _Gate,
    _records,
)

PROBE = Path(lock_probe.__file__)
UNAVAILABLE = "audit_unavailable"
HALF_A_RECORD = b'{"seq":9,"ts":"2026-12-29T09:14:03.220Z","session":"s","event":"CALL_DE'
LINE_WAIT_SECONDS = 5.0  # the line on stderr is waited for this long


def _lock_path(audit: Path) -> Path:
    return audit.with_name(audit.name + ".lock")


def _hold(lock: Path, seconds: float = 120) -> subprocess.Popen:
    """A process that holds the lock on `lock` until it is killed or `seconds` pass."""
    proc = subprocess.Popen([sys.executable, str(PROBE), "hold", str(lock), str(seconds)],
                            stdout=subprocess.PIPE, text=True)
    assert proc.stdout.readline().strip() == "held"
    return proc


def _call_answer(gate: _Gate, message_id: int) -> dict:
    return gate.ask(message_id, "tools/call", {
        "name": "probe__echo", "arguments": {"text": f"{gate.name}-{message_id}"},
    })


def _audit_lines(gate: _Gate) -> list[str]:
    return [line for line in gate.stderr if "audit" in line.lower()]


def _wait_for_audit_lines(gate: _Gate, count: int) -> list[str]:
    """The audit lines on stderr, once there are `count` of them or after LINE_WAIT_SECONDS.

    The answer to a call is read from stdout and the stderr of the gate is read by another thread
    of the helper, so on a busy machine the line can come after the answer. Counting right after
    the answer is a race in the test: the gate has written the line, and the test has not read it.
    """
    deadline = time.monotonic() + LINE_WAIT_SECONDS
    lines = _audit_lines(gate)
    while len(lines) < count and time.monotonic() < deadline:
        time.sleep(0.05)
        lines = _audit_lines(gate)
    return lines


def _assert_denied_as_unavailable(answer: dict) -> None:
    assert "error" in answer, f"the call was answered with a result: {answer}"
    assert answer["error"]["code"] == JSONRPC_DENY_CODE, answer
    assert answer["error"]["data"]["reason"] == UNAVAILABLE, answer


class TestALockThatIsNotFree:
    def test_the_call_is_denied_and_nothing_is_forwarded_and_the_gate_goes_on(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        assert gate.call(3) == "result"
        lines_before = len(_audit_lines(gate))
        holder = _hold(_lock_path(audit))
        try:
            answer = _call_answer(gate, 4)  # waits for the lock for as long as the limit allows
            _assert_denied_as_unavailable(answer)
            assert [a["text"] for a in gate.forwarded()] == ["one-3"]
            assert len(_wait_for_audit_lines(gate, lines_before + 1)) == lines_before + 1
        finally:
            holder.kill()
            holder.wait()

        assert gate.call(5) == "result"  # not stopped: the next call is recorded and forwarded
        gate.end()

        _assert_verifies(audit)
        _assert_log_holds_every_forwarded_call(audit, [gate])
        assert [a["text"] for a in gate.forwarded()] == ["one-3", "one-5"]
        decided = [r for r in _records(audit) if r["event"] == "CALL_DECIDED"]
        assert len(decided) == 2  # the denied call has no record: the write is what failed

    def test_a_holder_that_is_killed_does_not_keep_the_lock(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        assert gate.call(3) == "result"
        holder = _hold(_lock_path(audit))
        _assert_denied_as_unavailable(_call_answer(gate, 4))
        holder.kill()
        holder.wait()

        assert gate.call(5) == "result"
        gate.end()

        _assert_verifies(audit)

    def test_clear_fails_and_writes_nothing(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        assert gate.call(3) == "result"
        session = _records(audit)[0]["session"]
        before = audit.read_bytes()
        holder = _hold(_lock_path(audit))
        try:
            done = subprocess.run(
                [*CLI, "clear", "--session", session, "--confirm", "--audit-log", str(audit)],
                capture_output=True, text=True, timeout=120, cwd=tmp_path,
                env={**os.environ, "HOME": str(tmp_path)},
            )
        finally:
            holder.kill()
            holder.wait()

        assert done.returncode != 0, done.stdout
        assert audit.read_bytes() == before
        gate.end()
        _assert_verifies(audit)


class TestALockFileThatCannotBeOpened:
    """A gate that is running when the lock file becomes unusable. At the start the same cause ends
    the start: tests/test_audit_lock_start.py."""

    def test_the_call_is_denied_and_nothing_is_forwarded(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        lock = _lock_path(audit)
        lock.unlink(missing_ok=True)  # a directory where the lock file has to be
        lock.mkdir()

        answer = _call_answer(gate, 3)
        gate.end()

        _assert_denied_as_unavailable(answer)
        assert gate.forwarded() == []
        decided = [r for r in _records(audit) if r["event"] == "CALL_DECIDED"]
        assert decided == []


class TestALogThatEndsInAnIncompleteLine:
    """What another gate leaves if it dies in the middle of its one write."""

    def test_the_gate_does_not_append_to_it_and_forwards_nothing(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        assert gate.call(3) == "result"
        with audit.open("ab") as fh:
            fh.write(HALF_A_RECORD)
        before = audit.read_bytes()

        answer = _call_answer(gate, 4)

        _assert_denied_as_unavailable(answer)
        assert audit.read_bytes() == before  # the file is not changed, not even to repair it
        assert [a["text"] for a in gate.forwarded()] == ["one-3"]
        gate.end()

    def test_the_gate_goes_on_once_the_incomplete_bytes_are_cut_off(self, tmp_path):
        """What a person does with the repair #374 proposes: cut the bytes that are no record."""
        audit = tmp_path / "audit.jsonl"
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        assert gate.call(3) == "result"
        complete = audit.read_bytes()
        audit.write_bytes(complete + HALF_A_RECORD)
        _assert_denied_as_unavailable(_call_answer(gate, 4))

        audit.write_bytes(complete)

        assert gate.call(5) == "result"  # the next call reads the log again: no restart
        gate.end()
        _assert_verifies(audit)
        _assert_log_holds_every_forwarded_call(audit, [gate])
        assert [a["text"] for a in gate.forwarded()] == ["one-3", "one-5"]
