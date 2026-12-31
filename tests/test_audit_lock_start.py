"""Issue #395: the start and the end of a session when the audit log cannot be written (8.6).

If `SESSION_START` cannot be written, because the lock is not free within 2 seconds, the lock file
cannot be opened, or the log ends in a line with no newline, the gate starts no session: it ends
the upstream servers it had started, writes no `SESSION_END`, writes one line to stderr that names
the reason, and exits with status 1. A `DRIFT_DETECTED` record that cannot be written while the
servers start ends the start in the same way. A `SESSION_END` that cannot be written gives one line
on stderr, as before, and the exit status does not change. This holds with and without `--learn`.

Each test runs the real `serve` command. The upstream is tests/fixtures/stay_alive_server.py, which
does not end when its input closes, so a server that is still running after the gate has exited
shows that the gate did not end it. Another process holds the lock where the cause is the lock.

These tests were committed failing, before the change: `develop` took no lock and, when its first
write failed, ended with a Python traceback.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.fixtures import stay_alive_server
from tests.pin_helpers import CLI, FAKE_SERVER, manifest_with_pin
from tests.test_audit_lock_fail_closed import HALF_A_RECORD, _hold, _lock_path
from tests.test_audit_two_gates import (
    MANIFEST,
    _assert_verifies,
    _Gate,
    _records,
)

STAY_ALIVE = Path(stay_alive_server.__file__)
WAIT = 2.0  # DESIGN.md 8.6, rule 3: the wait for the lock, in seconds
OTHER_PIN = "sha256:" + "0" * 64


def _command(tmp_path: Path, audit: Path, *, learn: bool = False, pin: str | None = None,
             pid_path: Path | None = None) -> list[str]:
    """The `serve` command line. With a pin, the fixture server of the pin tests, whose tools the
    pin does not match; otherwise the server that stays alive."""
    if pin is None:
        name, manifest = "probe", MANIFEST
        args = [str(STAY_ALIVE), str(pid_path or tmp_path / "upstream.pid")]
    else:
        name, manifest, args = "files", manifest_with_pin(tmp_path, pin), [str(FAKE_SERVER)]
    config = tmp_path / "gate-start.json"
    config.write_text(json.dumps({
        "schema": "bawbel/gate-config/v1", "audit_log": str(audit),
        "servers": [{"name": name, "command": sys.executable, "args": args,
                     "manifest": str(manifest)}],
    }), encoding="utf-8")
    return [*CLI, "serve", "--config", str(config), *(["--learn"] if learn else [])]


class _Start:
    """One `serve` run whose host closes its input at once, and what it did."""

    def __init__(self, tmp_path: Path, audit: Path, *, learn: bool = False,
                 pin: str | None = None) -> None:
        self.pid_path = tmp_path / "upstream.pid"
        began = time.monotonic()
        self.done = subprocess.run(
            _command(tmp_path, audit, learn=learn, pin=pin, pid_path=self.pid_path),
            input="", capture_output=True, text=True, encoding="utf-8", timeout=120,
            cwd=tmp_path, env={**os.environ, "HOME": str(tmp_path)},
        )
        self.seconds = time.monotonic() - began
        self.stderr = self.done.stderr.splitlines()

    def upstream_pid(self) -> int | None:
        if not self.pid_path.exists():
            return None
        return int(self.pid_path.read_text(encoding="ascii"))


def _state(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()[0]
    except OSError:
        out = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
        return out.stdout.strip()[:1]


def _is_running(pid: int) -> bool:
    if sys.platform == "win32":
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            return bool(kernel32.GetExitCodeProcess(handle, ctypes.byref(code))) \
                and code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # not running: ended and not yet collected ("Z"), or ended between the two steps ("")
    return _state(pid) not in ("Z", "")


@pytest.mark.skipif(sys.platform == "win32", reason="the state is read from /proc or ps")
class TestAProcessThatHasJustEnded:
    """Between `os.kill(pid, 0)` and the read of the state, the process may end. There is then no
    /proc entry and `ps` prints nothing: the state is empty, and an empty state is an ended process
    (issue #410)."""

    def test_an_empty_state_is_not_running(self, monkeypatch):
        monkeypatch.setattr(sys.modules[__name__], "_state", lambda pid: "")
        assert not _is_running(os.getpid())

    def test_a_process_that_is_running_is_running(self):
        assert _is_running(os.getpid())


def _assert_upstream_ended(start: _Start) -> None:
    pid = start.upstream_pid()
    assert pid is not None, "the upstream was never started, so the test shows nothing"
    deadline = time.monotonic() + 10
    while _is_running(pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    still = _is_running(pid)
    if still and sys.platform == "win32":  # do not leave a sleeping server behind a failed test
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
    elif still:
        os.kill(pid, 9)
    assert not still, "the gate exited and left its upstream server running"


def _assert_no_session_started(start: _Start, audit: Path, before: bytes = b"") -> None:
    """Exit 1, nothing on stdout, no traceback, and the log as it was (`before`): no record."""
    assert start.done.returncode == 1, (start.done.returncode, start.done.stderr)
    assert start.done.stdout == ""  # the host got no JSON-RPC output: no session was opened
    assert "Traceback" not in start.done.stderr, start.done.stderr
    assert (audit.read_bytes() if audit.exists() else b"") == before


def _reason_lines(start: _Start, *words: str) -> list[str]:
    """The lines of stderr that carry the reason: one line, naming each of the words."""
    return [x for x in start.stderr if all(w in x.lower() for w in words)]


def _a_log_with_one_session(tmp_path: Path, audit: Path) -> bytes:
    gate = _Gate(tmp_path, "first", audit)
    gate.start()
    assert gate.call(3) == "result"
    gate.end()
    _assert_verifies(audit)
    return audit.read_bytes()


class TestTheStartWhenTheLockIsNotFree:
    def test_the_gate_starts_no_session_and_ends_its_upstream(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        holder = _hold(_lock_path(audit))
        try:
            start = _Start(tmp_path, audit)
        finally:
            holder.kill()
            holder.wait()

        _assert_no_session_started(start, audit)
        assert start.seconds >= WAIT - 0.1  # it waited for the lock as long as the limit allows
        assert len(_reason_lines(start, "lock", "2 seconds")) == 1, start.stderr
        _assert_upstream_ended(start)

    def test_the_same_in_learning_mode(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        holder = _hold(_lock_path(audit))
        try:
            start = _Start(tmp_path, audit, learn=True)
        finally:
            holder.kill()
            holder.wait()

        _assert_no_session_started(start, audit)
        assert len(_reason_lines(start, "lock", "2 seconds")) == 1, start.stderr
        _assert_upstream_ended(start)

    def test_a_holder_that_lets_go_in_time_does_not_stop_the_start(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        holder = _hold(_lock_path(audit))
        pid_path = tmp_path / "upstream.pid"
        gate = subprocess.Popen(
            _command(tmp_path, audit, pid_path=pid_path), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
            cwd=tmp_path, env={**os.environ, "HOME": str(tmp_path)},
        )
        try:
            deadline = time.monotonic() + 90
            while not pid_path.exists() and time.monotonic() < deadline:
                time.sleep(0.05)  # the upstream has started: the gate is next at the lock
            time.sleep(0.5)
            assert gate.poll() is None, "the gate did not wait for the lock"
            assert not audit.exists() or audit.read_bytes() == b"", "it wrote without the lock"
            holder.kill()
            holder.wait()
            while time.monotonic() < deadline and not (audit.exists() and audit.stat().st_size):
                time.sleep(0.05)  # the lock is free: the gate writes SESSION_START and goes on
            _, err = gate.communicate(input="", timeout=120)
        finally:
            gate.kill()
            holder.kill()

        assert gate.returncode == 0, err
        assert [r["event"] for r in _records(audit)] == ["SESSION_START", "SESSION_END"]
        _assert_verifies(audit)

    def test_a_holder_that_was_killed_does_not_stop_the_start(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        holder = _hold(_lock_path(audit))
        holder.kill()
        holder.wait()

        start = _Start(tmp_path, audit)

        assert start.done.returncode == 0, start.done.stderr
        _assert_verifies(audit)


class TestTheStartWhenTheLockFileCannotBeOpened:
    def test_the_gate_starts_no_session_and_ends_its_upstream(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        _lock_path(audit).mkdir()  # a directory where the lock file has to be

        start = _Start(tmp_path, audit)

        _assert_no_session_started(start, audit)
        assert len(_reason_lines(start, "lock file")) == 1, start.stderr
        _assert_upstream_ended(start)


class TestTheStartWhenTheLogEndsInAnIncompleteLine:
    def test_the_gate_starts_no_session_names_the_byte_offset_and_leaves_the_file(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        complete = _a_log_with_one_session(tmp_path, audit)
        audit.write_bytes(complete + HALF_A_RECORD)
        before = audit.read_bytes()

        start = _Start(tmp_path, audit)

        _assert_no_session_started(start, audit, before)  # not repaired, not appended to
        lines = _reason_lines(start, "incomplete line")
        assert len(lines) == 1 and f"byte {len(complete)}" in lines[0], start.stderr
        _assert_upstream_ended(start)

    def test_the_same_in_learning_mode(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        complete = _a_log_with_one_session(tmp_path, audit)
        audit.write_bytes(complete + HALF_A_RECORD)
        before = audit.read_bytes()

        start = _Start(tmp_path, audit, learn=True)

        _assert_no_session_started(start, audit, before)
        lines = _reason_lines(start, "incomplete line")
        assert len(lines) == 1 and f"byte {len(complete)}" in lines[0], start.stderr
        _assert_upstream_ended(start)

    def test_the_gate_starts_once_a_person_has_cut_the_incomplete_bytes_off(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        complete = _a_log_with_one_session(tmp_path, audit)
        audit.write_bytes(complete + HALF_A_RECORD)
        assert _Start(tmp_path, audit).done.returncode == 1

        audit.write_bytes(complete)
        start = _Start(tmp_path, audit)

        assert start.done.returncode == 0, start.done.stderr
        _assert_verifies(audit)
        assert [r["event"] for r in _records(audit)].count("SESSION_START") == 2


class TestADriftRecordThatCannotBeWrittenWhileTheServersStart:
    def test_the_start_ends_in_the_same_way(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        holder = _hold(_lock_path(audit))
        try:
            start = _Start(tmp_path, audit, pin=OTHER_PIN)
        finally:
            holder.kill()
            holder.wait()

        _assert_no_session_started(start, audit)
        assert len(_reason_lines(start, "lock", "2 seconds")) == 1, start.stderr

    def test_the_pin_of_this_manifest_does_drift_when_the_log_can_be_written(self, tmp_path):
        """The control: with no lock held, the same config records the drift and starts."""
        audit = tmp_path / "audit.jsonl"

        start = _Start(tmp_path, audit, pin=OTHER_PIN)

        assert start.done.returncode == 0, start.done.stderr
        events = [r["event"] for r in _records(audit)]
        assert events[:2] == ["DRIFT_DETECTED", "SESSION_START"]


class TestTheEndOfASessionWhenTheLockIsNotFree:
    def test_a_session_end_that_cannot_be_written_is_one_line_and_not_an_error(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        assert gate.call(3) == "result"
        before = audit.read_bytes()
        holder = _hold(_lock_path(audit))
        try:
            status = gate.end()  # the input closes: the gate waits for the lock to end
        finally:
            holder.kill()
            holder.wait()

        assert status == 0  # the exit status is the one it had
        lines = [x for x in gate.stderr if "session end could not be written" in x]
        assert len(lines) == 1, gate.stderr
        assert not [x for x in gate.stderr if "chain head" in x]  # no head to print
        assert audit.read_bytes() == before  # no SESSION_END, nothing else
        _assert_verifies(audit)
