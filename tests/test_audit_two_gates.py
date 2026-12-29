"""Issue #395: two gates that write one audit log, and `clear` during a live session.

Each gate is a real `bawbel-gate serve` process. Two of them are given configs that name the same
`audit_log`, and `clear` is the real command. Each gate keeps the chain head it read when it
started and appends after it, so two records follow the same record and `audit verify` fails on a
log that nobody touched.

These tests say what must hold whichever way DESIGN.md 8.6 settles it (a lock between processes,
one file for each gate, or a refusal to start): after normal use, `audit verify` accepts what the
gates wrote, and every call the upstream received has a record. They were committed failing,
before any change. The tests of the classes TestTwoGatesOneLog and TestClearDuringALiveSession
fail on `develop`; TestControls passes before and after and pins what must not change.

What changes with the decision, and where: `_verify` takes the path the config names and, if the
decision is one file for each gate, a folder. `_Gate.start` fails if a gate refuses to start, so a
decision that makes the second gate refuse (option C) turns the tests with two gates into tests
that read its message.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from bawbel_gate.mux.proxy import _hash_args
from tests.pin_helpers import CLI

FIXTURES = Path(__file__).parent / "fixtures"
PROBE = FIXTURES / "handshake_probe_server.py"
MANIFEST = FIXTURES / "handshake_probe.cap.yaml"  # grants echo: allow, denies the rest
WAIT_SECONDS = 90  # an answer is waited for this long (a start on Windows can take a while)


class _Gate:
    """One live `serve` process, driven as an MCP client does: a line in, the answer read by id."""

    def __init__(self, tmp_path: Path, name: str, audit: Path) -> None:
        self.name = name
        self.tmp_path = tmp_path
        self.upstream_log = tmp_path / f"upstream-{name}.log"
        self.config = tmp_path / f"gate-{name}.json"
        self.config.write_text(json.dumps({
            "schema": "bawbel/gate-config/v1", "audit_log": str(audit),
            "servers": [{"name": "probe", "command": sys.executable,
                         "args": [str(PROBE), "strict", str(self.upstream_log)],
                         "manifest": str(MANIFEST)}],
        }), encoding="utf-8")
        self.proc = subprocess.Popen(
            [*CLI, "serve", "--config", str(self.config)], cwd=tmp_path, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
            env={**os.environ, "HOME": str(tmp_path)},
        )
        self.answers: queue.Queue = queue.Queue()
        self.seen: dict[int, dict] = {}
        self.stderr: list[str] = []
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self) -> None:
        for line in self.proc.stdout:
            with contextlib.suppress(ValueError):
                self.answers.put(json.loads(line))
        self.answers.put(None)  # end of output

    def _read_stderr(self) -> None:
        for line in self.proc.stderr:
            self.stderr.append(line.rstrip())

    def ask(self, message_id: int, method: str, params: dict | None = None) -> dict:
        message = {"jsonrpc": "2.0", "id": message_id, "method": method, "params": params or {}}
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()
        while message_id not in self.seen:
            try:
                got = self.answers.get(timeout=WAIT_SECONDS)
            except queue.Empty:
                pytest.fail(f"gate {self.name}: no answer to id {message_id}: {self.stderr[-3:]}")
            if got is None:
                pytest.fail(f"gate {self.name} ended before it answered id {message_id}: "
                            f"{self.stderr[-3:]}")
            self.seen[got.get("id")] = got
        return self.seen[message_id]

    def start(self) -> None:
        self.ask(1, "initialize")
        self.ask(2, "tools/list")

    def call(self, message_id: int) -> str:
        """One normal call, with text that names this gate and the call. Returns its outcome."""
        answer = self.ask(message_id, "tools/call", {
            "name": "probe__echo", "arguments": {"text": f"{self.name}-{message_id}"},
        })
        return "result" if "result" in answer else f"error {answer['error'].get('code')}"

    def end(self) -> int:
        self.proc.stdin.close()
        try:
            return self.proc.wait(timeout=WAIT_SECONDS)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            pytest.fail(f"gate {self.name} did not end when its input closed")

    def forwarded(self) -> list[dict]:
        """The arguments of every tools/call the upstream of this gate received."""
        if not self.upstream_log.exists():
            return []
        rows = [json.loads(x) for x in self.upstream_log.read_text(encoding="ascii").splitlines()]
        return [r["recv"]["params"]["arguments"] for r in rows
                if "recv" in r and r["recv"].get("method") == "tools/call"]


def _verify(audit: Path) -> tuple[int, str]:
    """`audit verify` on what the config names. The decision may make this a folder."""
    done = subprocess.run([*CLI, "audit", "verify", str(audit)], capture_output=True, text=True,
                          timeout=120)
    return done.returncode, (done.stdout + done.stderr).strip()


def _records(audit: Path) -> list[dict]:
    return [json.loads(x) for x in audit.read_text(encoding="utf-8").splitlines() if x.strip()]


def _assert_log_holds_every_forwarded_call(audit: Path, gates: list[_Gate]) -> None:
    """No record, no forward: each call an upstream received has an allow record with its hash."""
    forwarded = sorted(_hash_args(a) for g in gates for a in g.forwarded())
    allowed = sorted(r["args_sha256"] for r in _records(audit)
                     if r["event"] == "CALL_DECIDED" and r["effect"] == "allow")
    assert forwarded == allowed


def _assert_verifies(audit: Path) -> None:
    code, text = _verify(audit)
    assert code == 0, text


class TestTwoGatesOneLog:
    def test_two_gates_that_start_together_and_call_in_turn(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        first, second = _Gate(tmp_path, "one", audit), _Gate(tmp_path, "two", audit)
        first.start()
        second.start()
        for message_id in (3, 4, 5):
            assert first.call(message_id) == "result"
            assert second.call(message_id) == "result"
        first.end()
        second.end()

        _assert_verifies(audit)
        _assert_log_holds_every_forwarded_call(audit, [first, second])

    def test_a_second_gate_that_starts_after_the_first_has_made_a_call(self, tmp_path):
        """The case measured on develop and on 0.2.0rc2: `audit verify` fails at seq 3."""
        audit = tmp_path / "audit.jsonl"
        first = _Gate(tmp_path, "one", audit)
        first.start()
        assert first.call(3) == "result"
        second = _Gate(tmp_path, "two", audit)
        second.start()
        assert second.call(3) == "result"
        assert first.call(4) == "result"
        assert second.call(4) == "result"
        first.end()
        second.end()

        _assert_verifies(audit)
        _assert_log_holds_every_forwarded_call(audit, [first, second])

    def test_three_gates_make_ten_calls_each_in_turn(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gates = [_Gate(tmp_path, name, audit) for name in ("one", "two", "three")]
        for gate in gates:
            gate.start()
        for message_id in range(3, 13):
            for gate in gates:
                assert gate.call(message_id) == "result"
        for gate in gates:
            gate.end()

        _assert_verifies(audit)
        _assert_log_holds_every_forwarded_call(audit, gates)
        decided = [r for r in _records(audit) if r["event"] == "CALL_DECIDED"]
        assert len(decided) == 30

    def test_the_first_gate_ends_while_the_second_goes_on(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        first, second = _Gate(tmp_path, "one", audit), _Gate(tmp_path, "two", audit)
        first.start()
        second.start()
        assert first.call(3) == "result"
        assert second.call(3) == "result"
        first.end()
        assert second.call(4) == "result"
        assert second.call(5) == "result"
        second.end()

        _assert_verifies(audit)
        _assert_log_holds_every_forwarded_call(audit, [first, second])


class TestClearDuringALiveSession:
    def test_clear_between_two_calls_of_a_live_gate(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        assert gate.call(3) == "result"
        session = _records(audit)[0]["session"]

        done = subprocess.run(
            [*CLI, "clear", "--session", session, "--confirm", "--audit-log", str(audit)],
            capture_output=True, text=True, timeout=120, cwd=tmp_path,
            env={**os.environ, "HOME": str(tmp_path)},
        )
        assert done.returncode == 0, done.stderr
        assert gate.call(4) == "result"
        gate.end()

        _assert_verifies(audit)
        _assert_log_holds_every_forwarded_call(audit, [gate])
        assert [r["event"] for r in _records(audit)].count("SESSION_CLEAR") == 1

    def test_clear_while_two_gates_are_live(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        first, second = _Gate(tmp_path, "one", audit), _Gate(tmp_path, "two", audit)
        first.start()
        second.start()
        assert first.call(3) == "result"
        session = _records(audit)[0]["session"]
        done = subprocess.run(
            [*CLI, "clear", "--session", session, "--confirm", "--audit-log", str(audit)],
            capture_output=True, text=True, timeout=120, cwd=tmp_path,
            env={**os.environ, "HOME": str(tmp_path)},
        )
        assert done.returncode == 0, done.stderr
        assert second.call(3) == "result"
        assert first.call(4) == "result"
        first.end()
        second.end()

        _assert_verifies(audit)
        _assert_log_holds_every_forwarded_call(audit, [first, second])


class TestControls:
    """What works today and must go on working."""

    def test_one_gate_alone(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        for message_id in (3, 4, 5):
            assert gate.call(message_id) == "result"
        gate.end()

        _assert_verifies(audit)
        _assert_log_holds_every_forwarded_call(audit, [gate])

    def test_a_second_gate_that_starts_after_the_first_has_ended(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        first = _Gate(tmp_path, "one", audit)
        first.start()
        assert first.call(3) == "result"
        first.end()
        second = _Gate(tmp_path, "two", audit)
        second.start()
        assert second.call(3) == "result"
        second.end()

        _assert_verifies(audit)
        _assert_log_holds_every_forwarded_call(audit, [first, second])
        assert [r["seq"] for r in _records(audit)] == list(range(1, 7))

    def test_clear_when_no_gate_is_live(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        assert gate.call(3) == "result"
        gate.end()
        session = _records(audit)[0]["session"]

        done = subprocess.run(
            [*CLI, "clear", "--session", session, "--confirm", "--audit-log", str(audit)],
            capture_output=True, text=True, timeout=120, cwd=tmp_path,
            env={**os.environ, "HOME": str(tmp_path)},
        )

        assert done.returncode == 0, done.stderr
        _assert_verifies(audit)
