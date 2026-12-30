"""Issue #395: the lock of DESIGN.md 8.6 on its own, `bawbel_gate.audit.lock.audit_lock`.

The gate's writer takes this lock around each append. The tests here take it directly, with a real
second process as the holder, so they run in a second or two and need no gate. What the gate does
when the lock cannot be taken is in tests/test_audit_lock_fail_closed.py and
tests/test_audit_lock_start.py; the lock file as a link is in tests/test_audit_lock_link.py.

The module under test is imported inside each test, so a missing module fails each test and not the
collection of the file.

They were committed failing, before the change: the module did not exist.
"""

from __future__ import annotations

import inspect
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.fixtures import lock_probe

PROBE = Path(lock_probe.__file__)


def _holder(lock: Path, seconds: float = 120) -> subprocess.Popen:
    proc = subprocess.Popen([sys.executable, str(PROBE), "hold", str(lock), str(seconds)],
                            stdout=subprocess.PIPE, text=True)
    assert proc.stdout.readline().strip() == "held"
    return proc


class TestTheWait:
    def test_the_default_is_two_seconds_and_a_constant(self):
        from bawbel_gate._const import AUDIT_LOCK_WAIT_SECONDS
        from bawbel_gate.audit.lock import audit_lock

        assert AUDIT_LOCK_WAIT_SECONDS == 2.0
        default = inspect.signature(audit_lock).parameters["wait_seconds"].default
        assert default == AUDIT_LOCK_WAIT_SECONDS

    def test_the_lock_is_not_free_while_another_process_holds_it(self, tmp_path):
        from bawbel_gate.audit.errors import LOCK_NOT_FREE, AuditUnavailable
        from bawbel_gate.audit.lock import audit_lock

        lock = tmp_path / "audit.jsonl.lock"
        holder = _holder(lock)
        try:
            began = time.monotonic()
            with pytest.raises(AuditUnavailable) as raised, audit_lock(lock, wait_seconds=0.3):
                pass
            waited = time.monotonic() - began
        finally:
            holder.kill()
            holder.wait()

        assert raised.value.reason == LOCK_NOT_FREE
        assert 0.3 <= waited < 5  # it waited for the time given, and did not wait without a limit

    def test_the_lock_is_free_at_once_after_the_holder_is_killed(self, tmp_path):
        from bawbel_gate.audit.lock import audit_lock

        lock = tmp_path / "audit.jsonl.lock"
        holder = _holder(lock)
        holder.kill()
        holder.wait()

        began = time.monotonic()
        with audit_lock(lock, wait_seconds=0.3):
            pass

        assert time.monotonic() - began < 0.3

    def test_a_holder_that_lets_go_in_time_is_waited_for(self, tmp_path):
        from bawbel_gate.audit.lock import audit_lock

        lock = tmp_path / "audit.jsonl.lock"
        holder = _holder(lock, seconds=0.4)
        try:
            began = time.monotonic()
            with audit_lock(lock, wait_seconds=30):
                waited = time.monotonic() - began
        finally:
            holder.kill()
            holder.wait()

        assert 0.2 <= waited < 20


class TestTakingAndLettingGo:
    def test_the_lock_can_be_taken_again_after_it_was_let_go(self, tmp_path):
        from bawbel_gate.audit.lock import audit_lock

        lock = tmp_path / "audit.jsonl.lock"
        for _ in range(3):
            with audit_lock(lock, wait_seconds=0.3):
                pass

    def test_the_lock_is_let_go_when_the_block_raises(self, tmp_path):
        from bawbel_gate.audit.lock import audit_lock

        lock = tmp_path / "audit.jsonl.lock"
        with pytest.raises(ZeroDivisionError), audit_lock(lock, wait_seconds=0.3):
            raise ZeroDivisionError

        holder = _holder(lock, seconds=0.1)  # a second process can take it at once
        holder.wait()

    def test_the_lock_is_held_while_the_block_runs(self, tmp_path):
        from bawbel_gate.audit.errors import LOCK_NOT_FREE, AuditUnavailable
        from bawbel_gate.audit.lock import audit_lock

        lock = tmp_path / "audit.jsonl.lock"
        with audit_lock(lock, wait_seconds=0.3):
            with pytest.raises(AuditUnavailable) as raised, audit_lock(lock, wait_seconds=0.1):
                pass
        assert raised.value.reason == LOCK_NOT_FREE

    def test_a_missing_lock_file_is_made(self, tmp_path):
        from bawbel_gate.audit.lock import audit_lock

        lock = tmp_path / "audit.jsonl.lock"
        with audit_lock(lock, wait_seconds=0.3):
            pass
        assert lock.is_file()

    @pytest.mark.skipif(sys.platform == "win32", reason="Windows has no file mode bits")
    def test_a_new_lock_file_has_mode_0600(self, tmp_path):
        from bawbel_gate.audit.lock import audit_lock

        lock = tmp_path / "audit.jsonl.lock"
        with audit_lock(lock, wait_seconds=0.3):
            pass
        assert stat.S_IMODE(lock.stat().st_mode) == 0o600

    def test_a_folder_in_place_of_the_lock_file_is_refused(self, tmp_path):
        from bawbel_gate.audit.errors import (
            LOCK_FILE_CANNOT_BE_OPENED,
            LOCK_FILE_NOT_A_FILE,
            AuditUnavailable,
        )
        from bawbel_gate.audit.lock import audit_lock

        lock = tmp_path / "audit.jsonl.lock"
        lock.mkdir()
        with pytest.raises(AuditUnavailable) as raised, audit_lock(lock, wait_seconds=0.3):
            pass
        assert raised.value.reason in (LOCK_FILE_CANNOT_BE_OPENED, LOCK_FILE_NOT_A_FILE)

    def test_a_folder_that_does_not_exist_is_refused(self, tmp_path):
        from bawbel_gate.audit.errors import LOCK_FILE_CANNOT_BE_OPENED, AuditUnavailable
        from bawbel_gate.audit.lock import audit_lock

        lock = tmp_path / "missing" / "audit.jsonl.lock"
        with pytest.raises(AuditUnavailable) as raised, audit_lock(lock, wait_seconds=0.3):
            pass
        assert raised.value.reason == LOCK_FILE_CANNOT_BE_OPENED
