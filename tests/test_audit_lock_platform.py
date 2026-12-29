"""Issue #395: what a lock between processes does on this platform, standard library only.

Option A of DESIGN.md 8.6 (a lock between processes; each append takes it and reads the last
record again) is preferred only if it works on Linux, macOS and Windows with the standard
library. These tests are the evidence the proposal cites. They use tests/fixtures/lock_probe.py,
which holds the smallest form of the idea (`fcntl.flock` on Linux and macOS, `msvcrt.locking` on
Windows, both on a side file) and none of the gate's writer. They pass or fail on each platform
the CI runs. Each prints what it measured as a warning, which the CI log shows at the end of the
run.

They test the platform, not the gate. If the maintainer chooses an option other than A, this file
and the fixture are removed in the pull request that records the decision.
"""

from __future__ import annotations

import platform
import subprocess
import sys
import time
import warnings
from pathlib import Path

import pytest

from bawbel_gate.audit.writer import verify_chain
from tests.fixtures import lock_probe

PROBE = Path(lock_probe.__file__)
WHERE = f"{sys.platform} {platform.release()} python {platform.python_version()}"


def _holder(lock: Path, seconds: float) -> subprocess.Popen:
    """A process that takes the lock, says `held`, and keeps it for `seconds`."""
    proc = subprocess.Popen(
        [sys.executable, str(PROBE), "hold", str(lock), str(seconds)],
        stdout=subprocess.PIPE, text=True,
    )
    assert proc.stdout.readline().strip() == "held"
    return proc


def _say(text: str) -> None:
    warnings.warn(f"lock facts, {WHERE}: {text}", stacklevel=2)


class TestAnotherProcessHoldsTheLock:
    def test_the_lock_is_not_free_while_another_process_holds_it(self, tmp_path):
        lock = tmp_path / "audit.jsonl.lock"
        holder = _holder(lock, 30)
        try:
            fd = lock_probe.open_lock_file(lock)
            assert lock_probe.try_lock(fd) is False
            started = time.monotonic()
            with pytest.raises(lock_probe.LockTimeout):
                lock_probe.acquire(fd, 0.3)
            waited = time.monotonic() - started
            assert 0.25 <= waited < 3
            _say(f"a lock that is not free is reported after {waited * 1000:.0f} ms "
                 f"when 300 ms is allowed")
        finally:
            holder.kill()
            holder.wait()

    def test_the_lock_is_free_again_after_the_holder_is_killed(self, tmp_path):
        """A process that dies while it holds the lock does not keep it."""
        lock = tmp_path / "audit.jsonl.lock"
        holder = _holder(lock, 60)
        fd = lock_probe.open_lock_file(lock)
        assert lock_probe.try_lock(fd) is False

        holder.kill()
        holder.wait()
        killed = time.monotonic()
        lock_probe.acquire(fd, 10)  # LockTimeout, a failure, if it is not free in 10 s

        freed = time.monotonic() - killed
        lock_probe.unlock(fd)
        _say(f"the lock was free {freed * 1000:.0f} ms after the holder was killed")
        assert freed < 10

    def test_the_log_can_be_read_while_the_lock_is_held(self, tmp_path):
        log, lock = tmp_path / "audit.jsonl", tmp_path / "audit.jsonl.lock"
        fd = lock_probe.open_lock_file(lock)
        lock_probe.append(log, fd, "seed", 0)
        holder = _holder(lock, 30)
        try:
            assert lock_probe.last_record(log)[1] == 1
            assert verify_chain(log).ok
            assert len(log.read_text(encoding="utf-8").splitlines()) == 1
            _say("the log was read and verified while another process held the lock")
        finally:
            holder.kill()
            holder.wait()


class TestProcessesThatLockAndReadTheLastRecordAgain:
    @pytest.mark.parametrize("writers", [2, 4])
    def test_they_keep_one_chain(self, tmp_path, writers):
        log, lock = tmp_path / "audit.jsonl", tmp_path / "audit.jsonl.lock"
        per_writer = 150
        started = time.monotonic()
        procs = [
            subprocess.Popen([sys.executable, str(PROBE), "append", str(log), str(lock),
                              str(per_writer), f"w{k}"])
            for k in range(writers)
        ]
        assert [p.wait(timeout=120) for p in procs] == [0] * writers
        took = time.monotonic() - started

        result = verify_chain(log)
        assert result.ok, result.error
        assert result.records == writers * per_writer
        _say(f"{writers} processes appended {writers * per_writer} records in {took:.1f} s "
             f"and the chain verifies")
