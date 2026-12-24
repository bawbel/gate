"""Review of #358: a write that fails halfway must not leave a partial record behind.

DESIGN.md 8.6, point 4. A size limit on the audit file made `append` raise `OSError` with 60 bytes
of the line already in the file. After the limit was lifted the next record was glued to the partial
line, so a call was forwarded with no readable record and `audit verify` failed at that line for
good. A write can also fail on close after the whole line is on disk. These tests were committed
failing, before the fix. In each one they check what the upstream received and what
`audit verify` says.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import textwrap

import pytest

from bawbel_gate.audit.writer import AuditWriter, verify_chain
from tests.test_audit_record_before_forward import (
    DELETE,
    EMAIL,
    EXC_TEXT,
    GET,
    UNAVAILABLE,
    Fault,
    _faulty_appends,
    _hash_args,
    _reason,
    _session,
)

GET2 = ("files__get_file", {"n": 2})
GET3 = ("files__get_file", {"n": 3})
FIRST_CALL = 1  # the append-mode open that writes the record of the first call (0 is SESSION_START)


def _complete_lines(data: bytes) -> None:
    assert data.endswith(b"\n"), "the file ends in a partial line"
    for line in data.splitlines():
        json.loads(line)


def _ids(case: dict) -> list[str]:
    return sorted(case)


class TestAWriteThatFailsHalfwayIsRemoved:
    def test_the_next_call_is_forwarded_and_recorded_after_a_partial_write(self, tmp_path):
        fault = Fault(keep=60)
        run = _session(tmp_path, [GET, GET2], faults={FIRST_CALL: fault})
        assert fault.fired
        assert _reason(run.responses[2]) == UNAVAILABLE
        assert "result" in run.responses[3]
        assert [a["arguments"] for a in run.received] == [GET2[1]], "what the upstream received"
        (arrival,) = run.received
        assert [d["args_sha256"] for d in arrival["on_disk"]] == [_hash_args(GET2[1])], (
            "the record of the forwarded call was readable when the upstream got the call"
        )
        _complete_lines(run.log_bytes)
        assert run.log_bytes.count(b'"seq":2,') == 1, "the 60 bytes were removed, not kept"
        assert [r["seq"] for r in run.records] == [1, 2, 3]
        result = verify_chain(tmp_path / "audit.jsonl")
        assert result.ok and result.records == 3, result.error
        assert len(run.audit_lines) == 1, run.stderr

    def test_a_denied_calls_partial_record_is_removed_too(self, tmp_path):
        fault = Fault(keep=60)
        run = _session(tmp_path, [DELETE, GET2], faults={FIRST_CALL: fault})
        assert fault.fired
        assert _reason(run.responses[2]) != UNAVAILABLE, "the denial stands with its own reason"
        assert "result" in run.responses[3]
        assert [a["arguments"] for a in run.received] == [GET2[1]]
        _complete_lines(run.log_bytes)
        result = verify_chain(tmp_path / "audit.jsonl")
        assert result.ok and result.records == 3, result.error

    def test_a_partial_write_in_learning_mode_is_removed_too(self, tmp_path):
        fault = Fault(keep=60)
        run = _session(tmp_path, [GET, GET2], faults={FIRST_CALL: fault}, mode="learn")
        assert _reason(run.responses[2]) == UNAVAILABLE
        assert [a["arguments"] for a in run.received] == [GET2[1]]
        _complete_lines(run.log_bytes)
        assert verify_chain(tmp_path / "audit.jsonl").ok


class TestAnErrorOnCloseIsAFailedWrite:
    """The whole line can be on disk although an error was raised. The call was denied, so a
    record that says it was decided to forward must not stay."""

    def test_the_line_is_removed_and_the_call_is_denied(self, tmp_path):
        fault = Fault(close=True)
        run = _session(tmp_path, [GET, GET2], faults={FIRST_CALL: fault})
        assert fault.fired and fault.left.endswith(b"\n"), "the whole line was on disk"
        assert _hash_args(GET[1]) in fault.left.decode()
        assert _reason(run.responses[2]) == UNAVAILABLE
        assert [a["arguments"] for a in run.received] == [GET2[1]]
        assert _hash_args(GET[1]) not in run.log_bytes.decode(), "no record of the denied call"
        _complete_lines(run.log_bytes)
        assert [r["seq"] for r in run.records] == [1, 2, 3], "the failed write used no seq"
        result = verify_chain(tmp_path / "audit.jsonl")
        assert result.ok and result.records == 3, result.error

    def test_a_denied_call_stays_denied_and_its_line_is_removed(self, tmp_path):
        fault = Fault(close=True)
        run = _session(tmp_path, [DELETE, GET2], faults={FIRST_CALL: fault})
        assert fault.fired
        assert _reason(run.responses[2]) != UNAVAILABLE
        assert [a["arguments"] for a in run.received] == [GET2[1]]
        _complete_lines(run.log_bytes)
        assert verify_chain(tmp_path / "audit.jsonl").ok


NOT_ROOT_OR_WINDOWS = pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="a read-only file stops a non-root user on a system with POSIX permissions",
)
CANNOT_UNDO = {
    "another writer appended to the file": lambda: Fault(keep=60, other=b"X" * 2000 + b"\n"),
    "the file became read-only": lambda: Fault(keep=60, readonly=True),
}
CANNOT_UNDO_PARAMS = [
    pytest.param(name, id=name, marks=[NOT_ROOT_OR_WINDOWS] if "read-only" in name else [])
    for name in sorted(CANNOT_UNDO)
]


class TestAWriteThatCannotBeUndone:
    """If the bytes cannot be removed, or cannot be confirmed as the gate's own, the writer
    appends nothing more until the gate is restarted."""

    CALLS = [GET, GET2, DELETE, EMAIL, GET3]

    @pytest.mark.parametrize("name", CANNOT_UNDO_PARAMS)
    def test_every_later_call_it_would_forward_is_denied_and_nothing_reaches_the_upstream(
        self, tmp_path, name,
    ):
        fault = CANNOT_UNDO[name]()
        run = _session(tmp_path, self.CALLS, faults={FIRST_CALL: fault}, answers="y")
        assert fault.fired
        assert [_reason(run.responses[n]) for n in (2, 3, 5, 6)] == [UNAVAILABLE] * 4
        assert _reason(run.responses[4]) != UNAVAILABLE, "a denial stands with its own reason"
        assert run.received == [], "what the upstream received"

    @pytest.mark.parametrize("name", CANNOT_UNDO_PARAMS)
    def test_nothing_is_appended_after_the_damage(self, tmp_path, name):
        fault = CANNOT_UNDO[name]()
        run = _session(tmp_path, self.CALLS, faults={FIRST_CALL: fault}, answers="y")
        assert run.log_bytes == fault.left, "the file is as the failed write left it"
        assert run.appends == FIRST_CALL + 1, "the log was not opened to append to again"

    @pytest.mark.parametrize("name", CANNOT_UNDO_PARAMS)
    def test_audit_verify_reports_the_damaged_line_and_nothing_else(self, tmp_path, name):
        fault = CANNOT_UNDO[name]()
        run = _session(tmp_path, self.CALLS, faults={FIRST_CALL: fault}, answers="y")
        result = verify_chain(tmp_path / "audit.jsonl")
        assert not result.ok
        assert result.records == 1, "SESSION_START verifies"
        assert "line 2" in (result.error or ""), result.error
        assert len(run.log_bytes.splitlines()) == 2, "no record follows the damaged line"

    @pytest.mark.parametrize("name", CANNOT_UNDO_PARAMS)
    def test_each_call_writes_one_line_and_the_session_ends_without_a_traceback(
        self, tmp_path, name,
    ):
        fault = CANNOT_UNDO[name]()
        run = _session(tmp_path, self.CALLS, faults={FIRST_CALL: fault}, answers="y")
        lines = run.stderr.splitlines()
        assert len([ln for ln in lines if "audit" in ln.lower() and "session end" not in ln]) == 5
        ended = [ln for ln in lines if "session end" in ln and "could not be written" in ln]
        assert len(ended) == 1, run.stderr
        assert "Traceback" not in run.stderr
        assert EXC_TEXT not in run.stderr


class TestTheWriterOnItsOwn:
    @staticmethod
    @contextlib.contextmanager
    def _writer(tmp_path, faults):
        log = tmp_path / "audit.jsonl"
        writer = AuditWriter(log)
        with _faulty_appends(log, faults) as opened:
            first = writer.append({"event": "SESSION_START", "session": "s"})
            yield log, writer, first, opened

    def test_a_partial_write_is_removed_and_the_next_record_follows(self, tmp_path):
        with self._writer(tmp_path, {1: Fault(keep=60)}) as (log, writer, first, _):
            size = log.stat().st_size
            with pytest.raises(OSError):
                writer.append({"event": "CALL_DECIDED", "session": "s", "pad": "x" * 200})
            assert log.stat().st_size == size
            assert writer.seq == 1 and writer.head == first
            writer.append({"event": "SESSION_END", "session": "s"})
            assert [json.loads(ln)["seq"] for ln in log.read_bytes().splitlines()] == [1, 2]
            assert verify_chain(log).ok

    def test_an_error_on_close_removes_the_whole_line(self, tmp_path):
        with self._writer(tmp_path, {1: Fault(close=True)}) as (log, writer, first, _):
            size = log.stat().st_size
            with pytest.raises(OSError):
                writer.append({"event": "CALL_DECIDED", "session": "s"})
            assert log.stat().st_size == size
            assert writer.seq == 1 and writer.head == first
            writer.append({"event": "SESSION_END", "session": "s"})
            assert verify_chain(log).ok

    def test_when_the_bytes_cannot_be_removed_every_later_append_is_refused(self, tmp_path):
        fault = Fault(keep=60, other=b"X" * 2000 + b"\n")
        with self._writer(tmp_path, {1: fault}) as (log, writer, first, opened):
            with pytest.raises(OSError):
                writer.append({"event": "CALL_DECIDED", "session": "s", "pad": "x" * 200})
            for _ in range(3):
                with pytest.raises(OSError):
                    writer.append({"event": "SESSION_END", "session": "s"})
            assert log.read_bytes() == fault.left
            assert len(opened) == 2, "no append-mode open after the failed one"
            assert writer.seq == 1 and writer.head == first


LIMIT_SCRIPT = textwrap.dedent('''
    import json, resource, signal, sys
    from pathlib import Path
    from bawbel_gate.audit.writer import AuditWriter, verify_chain

    log = Path(sys.argv[1])
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    writer = AuditWriter(log)
    writer.append({"event": "SESSION_START", "session": "s"})
    size = log.stat().st_size
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (size + 60, hard))
    try:
        writer.append({"event": "CALL_DECIDED", "session": "s", "pad": "x" * 200})
        failed = False
    except OSError:
        failed = True
    resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
    data = log.read_bytes()
    out = {"failed": failed, "left": len(data) - size, "newline": data.endswith(b"\\n")}
    try:
        writer.append({"event": "SESSION_END", "session": "s"})
        out["next"] = "ok"
    except OSError:
        out["next"] = "refused"
    result = verify_chain(log)
    out["verify_ok"], out["records"] = result.ok, result.records
    print(json.dumps(out))
''')


@pytest.mark.skipif(sys.platform == "win32", reason="RLIMIT_FSIZE is a POSIX limit")
class TestTheOperatingSystemLimitOnFileSize:
    """The reproduction from the review, in a child process so the limit stays out of this one."""

    def test_a_limit_60_bytes_past_the_file_leaves_no_partial_line(self, tmp_path):
        done = subprocess.run(
            [sys.executable, "-c", LIMIT_SCRIPT, str(tmp_path / "audit.jsonl")],
            capture_output=True, text=True, timeout=60,
        )
        assert done.returncode == 0, done.stderr
        out = json.loads(done.stdout)
        assert out == {
            "failed": True, "left": 0, "newline": True, "next": "ok", "verify_ok": True,
            "records": 2,
        }
