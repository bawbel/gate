"""Issue #417: a gate that is stopped with SIGTERM ends its session as it does on SIGINT.

DESIGN.md 6.2, "How a session ends": the end of input, SIGINT and SIGTERM each end the upstream
servers, write SESSION_END, print the chain head and exit with status 0. After the first SIGTERM
the gate has a limit of 5 seconds and 2 more for each upstream server, and then exits with status
1. A later SIGTERM does not interrupt the end. These tests run real `serve` processes and send them
real signals, so most of them are for POSIX; the last test is the Windows one, where a process
stopped with `terminate()` runs no code.

They were committed failing, before the change: on `develop` a gate stopped with SIGTERM is killed
by the signal and writes no SESSION_END.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from tests.test_audit_lock_fail_closed import _hold, _lock_path
from tests.test_audit_lock_start import _command, _is_running
from tests.test_audit_two_gates import _assert_verifies, _Gate, _records

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="SIGTERM is a POSIX signal")
WAIT = 25  # seconds to wait for a gate to end before the test gives up and kills it


class _Serve:
    """One `serve` process on the server that stays alive, driven by lines on its input."""

    def __init__(self, tmp_path: Path, audit: Path, *, learn: bool = False,
                 read_stderr: bool = True) -> None:
        self.audit = audit
        self.pid_path = tmp_path / "upstream.pid"
        self.stderr: list[str] = []
        self.answers: dict[int, dict] = {}
        self.proc = subprocess.Popen(
            _command(tmp_path, audit, learn=learn, pid_path=self.pid_path), cwd=tmp_path,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            encoding="utf-8", env={**os.environ, "HOME": str(tmp_path)},
        )
        threading.Thread(target=self._read_stdout, daemon=True).start()
        if read_stderr:
            threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self) -> None:
        for line in self.proc.stdout:
            try:
                message = json.loads(line)
            except ValueError:
                continue
            self.answers[message.get("id")] = message

    def _read_stderr(self) -> None:
        for line in self.proc.stderr:
            self.stderr.append(line.rstrip())

    def send(self, message_id: int, method: str, params: dict | None = None) -> None:
        message = {"jsonrpc": "2.0", "id": message_id, "method": method, "params": params or {}}
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

    def wait_for(self, what, description: str, seconds: float = WAIT) -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if what():
                return
            time.sleep(0.02)
        self.proc.kill()
        pytest.fail(f"waited {seconds} s for {description}; stderr: {self.stderr[-3:]}")

    def start(self) -> None:
        self.send(1, "initialize")
        self.wait_for(lambda: 1 in self.answers, "the answer to initialize")
        self.send(2, "tools/list")
        self.wait_for(lambda: 2 in self.answers, "the answer to tools/list")

    def events(self) -> list[str]:
        return [r["event"] for r in _records(self.audit)] if self.audit.exists() else []

    def stop_with(self, how: int) -> int:
        """Send a signal and wait for the gate to end. Kills it, and fails, if it does not."""
        self.proc.send_signal(how)
        return self.ended()

    def ended(self) -> int:
        try:
            return self.proc.wait(timeout=WAIT)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            pytest.fail(f"the gate did not end within {WAIT} s; stderr: {self.stderr[-3:]}")

    def upstream_pid(self) -> int:
        self.wait_for(lambda: self.pid_path.exists() and self.pid_path.read_text().strip() != "",
                      "the upstream to write its process id")
        return int(self.pid_path.read_text(encoding="ascii"))


@posix_only
class TestSigtermEndsTheSession:
    def test_a_gate_at_rest_writes_session_end_prints_the_head_and_exits_0(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        assert gate.call(3) == "result"

        gate.proc.send_signal(signal.SIGTERM)
        status = gate.proc.wait(timeout=WAIT)
        time.sleep(0.3)  # the thread that reads stderr

        assert status == 0, status
        assert [r["event"] for r in _records(audit)] == [
            "SESSION_START", "CALL_DECIDED", "SESSION_END"]
        assert len([x for x in gate.stderr if "session end -- chain head" in x]) == 1, gate.stderr
        _assert_verifies(audit)

    def test_the_same_with_the_learning_mode(self, tmp_path):
        serve = _Serve(tmp_path, tmp_path / "audit.jsonl", learn=True)
        serve.start()

        status = serve.stop_with(signal.SIGTERM)

        assert status == 0, status
        assert serve.events() == ["SESSION_START", "SESSION_END"]
        _assert_verifies(serve.audit)

    def test_a_call_that_waits_for_its_upstream_gets_no_answer_and_the_session_ends(
            self, tmp_path):
        serve = _Serve(tmp_path, tmp_path / "audit.jsonl")
        serve.start()
        pid = serve.upstream_pid()
        serve.send(3, "tools/call", {"name": "probe__echo", "arguments": {"text": "wait"}})
        serve.wait_for(lambda: "CALL_DECIDED" in serve.events(), "the record of the call")

        status = serve.stop_with(signal.SIGTERM)

        assert status == 0, status
        assert serve.events() == ["SESSION_START", "CALL_DECIDED", "SESSION_END"]
        assert 3 not in serve.answers, "the call was waiting for its upstream and has no answer"
        _assert_verifies(serve.audit)
        deadline = time.monotonic() + 10
        while _is_running(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not _is_running(pid), "the gate ended and left its upstream server running"

    def test_a_second_sigterm_does_not_interrupt_the_end(self, tmp_path):
        serve = _Serve(tmp_path, tmp_path / "audit.jsonl")
        serve.start()
        serve.upstream_pid()  # the server ignores the closing of its input: the end takes 2 s

        serve.proc.send_signal(signal.SIGTERM)
        time.sleep(0.5)
        assert serve.proc.poll() is None, "the end was over before the second signal"
        serve.proc.send_signal(signal.SIGTERM)
        status = serve.ended()

        assert status == 0, status
        assert serve.events()[-1] == "SESSION_END"
        _assert_verifies(serve.audit)

    def test_a_gate_whose_upstream_is_already_gone_still_writes_session_end(self, tmp_path):
        serve = _Serve(tmp_path, tmp_path / "audit.jsonl")
        serve.start()
        pid = serve.upstream_pid()
        os.kill(pid, signal.SIGKILL)
        serve.wait_for(lambda: not _is_running(pid), "the upstream to end")

        status = serve.stop_with(signal.SIGTERM)

        assert status == 0, status
        assert serve.events()[-1] == "SESSION_END"
        _assert_verifies(serve.audit)

    def test_a_session_end_that_cannot_be_written_is_one_line_and_status_0(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        assert gate.call(3) == "result"
        before = audit.read_bytes()
        holder = _hold(_lock_path(audit))
        try:
            gate.proc.send_signal(signal.SIGTERM)
            status = gate.proc.wait(timeout=WAIT)
        finally:
            holder.kill()
            holder.wait()
        time.sleep(0.3)

        assert status == 0, status
        assert len([x for x in gate.stderr if "session end could not be written" in x]) == 1
        assert audit.read_bytes() == before
        _assert_verifies(audit)


@posix_only
class TestSigtermOnALogThatOthersWrite:
    def test_two_gates_on_one_log_each_write_session_end(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        first, second = _Gate(tmp_path, "one", audit), _Gate(tmp_path, "two", audit)
        for gate in (first, second):
            gate.start()
        assert first.call(3) == "result" and second.call(3) == "result"

        for gate in (first, second):
            gate.proc.send_signal(signal.SIGTERM)
        statuses = [gate.proc.wait(timeout=WAIT) for gate in (first, second)]

        assert statuses == [0, 0], statuses
        events = [r["event"] for r in _records(audit)]
        assert events.count("SESSION_END") == 2, events
        _assert_verifies(audit)

    def test_a_new_gate_continues_the_chain_after_a_gate_that_was_stopped(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        first = _Gate(tmp_path, "one", audit)
        first.start()
        assert first.call(3) == "result"
        first.proc.send_signal(signal.SIGTERM)
        assert first.proc.wait(timeout=WAIT) == 0

        second = _Gate(tmp_path, "two", audit)
        second.start()
        assert second.call(3) == "result"
        second.end()

        events = [r["event"] for r in _records(audit)]
        assert events == ["SESSION_START", "CALL_DECIDED", "SESSION_END",
                          "SESSION_START", "CALL_DECIDED", "SESSION_END"], events
        _assert_verifies(audit)


@posix_only
class TestTheLimitOfTheEnd:
    def test_a_gate_that_cannot_write_its_last_line_ends_when_the_limit_has_passed(self, tmp_path):
        """The pipe that holds the gate's stderr is full and nobody reads it: the last line of the
        end blocks for ever. After SIGTERM the gate ends after the limit, 7 seconds for one
        upstream server, with status 1. SESSION_END is in the log: it is written before the line."""
        serve = _Serve(tmp_path, tmp_path / "audit.jsonl", read_stderr=False)
        serve.start()

        def flood() -> None:  # a line that is not a JSON object: one line on stderr for each
            try:
                for _ in range(20000):
                    serve.proc.stdin.write("[1]\n")
                    serve.proc.stdin.flush()
            except (OSError, ValueError):
                pass

        threading.Thread(target=flood, daemon=True).start()
        time.sleep(3.0)  # the gate is now blocked in a write to a stderr that nobody reads
        assert serve.proc.poll() is None

        started = time.monotonic()
        status = serve.stop_with(signal.SIGTERM)
        seconds = time.monotonic() - started

        assert status == 1, status
        assert 6.0 <= seconds < 20.0, seconds  # not at once, and not for ever
        assert serve.events()[-1] == "SESSION_END"


class TestTheLimitAsCode:
    def test_the_limit_is_5_seconds_and_2_for_each_upstream_server(self):
        from bawbel_gate.mux.stop import limit_seconds

        assert [limit_seconds(n) for n in (0, 1, 3, 10)] == [5.0, 7.0, 11.0, 25.0]

    def test_the_limit_calls_exit_with_status_1_after_its_time_and_says_so_once(self):
        from bawbel_gate.mux.stop import Limit

        exits: list[int] = []
        said: list[str] = []
        limit = Limit(0.2, exit_fn=exits.append, say=said.append)
        limit.start()
        time.sleep(0.05)
        assert exits == [], "the limit has not passed"
        deadline = time.monotonic() + 5
        while not exits and time.monotonic() < deadline:
            time.sleep(0.02)

        assert exits == [1]
        assert len(said) == 1 and "0.2 seconds" in said[0], said  # the line names the limit

    def test_a_limit_that_is_cancelled_does_not_exit(self):
        from bawbel_gate.mux.stop import Limit

        exits: list[int] = []
        limit = Limit(0.1, exit_fn=exits.append, say=lambda line: None)
        limit.start()
        limit.cancel()
        time.sleep(0.4)

        assert exits == []

    def test_a_line_that_cannot_be_said_does_not_hold_the_exit(self):
        from bawbel_gate.mux.stop import Limit

        exits: list[int] = []
        never = threading.Event()
        limit = Limit(0.05, exit_fn=exits.append, say=lambda line: never.wait(), say_seconds=0.2)
        limit.start()
        deadline = time.monotonic() + 5
        while not exits and time.monotonic() < deadline:
            time.sleep(0.02)
        never.set()

        assert exits == [1]


@pytest.mark.skipif(sys.platform != "win32", reason="records what terminate() does on Windows")
class TestWindowsTerminate:
    def test_a_gate_stopped_with_terminate_runs_no_code_and_writes_no_session_end(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        assert gate.call(3) == "result"

        gate.proc.terminate()
        gate.proc.wait(timeout=WAIT)

        assert [r["event"] for r in _records(audit)] == ["SESSION_START", "CALL_DECIDED"]
