"""Issue #395: what a lock between processes does on this platform, standard library only.

DESIGN.md 8.6 decides on a lock between processes: each append takes it and reads the last record
again. These tests are the evidence that it works on Linux, macOS and Windows with the standard
library. They use tests/fixtures/lock_probe.py, which holds the smallest form of the idea
(`fcntl.flock` on Linux and macOS, `msvcrt.locking` on Windows, both on a side file) and none of
the gate's writer. They pass or fail on each platform the CI runs. Each prints what it measured as
a warning, which the CI log shows at the end of the run.

They also show what a writer that takes no lock does next to one that does (a gate from before the
change), that the last record is read from the end of the log and not from the whole file, and the
time of one append on a small log and on a log of 100 MB, with the lock and without.

They test the platform, not the gate. The gate's own lock is in tests/test_audit_lock_unit.py.
"""

from __future__ import annotations

import platform
import shutil
import subprocess
import sys
import time
import warnings
from pathlib import Path

import pytest

from bawbel_gate.audit.writer import AuditWriter, verify_chain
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


class TestAWriterThatTakesNoLock:
    """A gate from before the change reads the last record once, keeps it in memory and appends."""

    def test_it_forks_a_chain_that_writers_with_the_lock_share(self, tmp_path):
        log, lock = tmp_path / "audit.jsonl", tmp_path / "audit.jsonl.lock"
        fd = lock_probe.open_lock_file(lock)
        lock_probe.append(log, fd, "locking", 0)
        old = subprocess.Popen(
            [sys.executable, str(PROBE), "stale", str(log), "old"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        try:
            assert old.stdout.readline().strip() == "ready"  # it holds the head of seq 1
            lock_probe.append(log, fd, "locking", 1)  # seq 2, after seq 1
            old.stdin.write("go\n")
            old.stdin.flush()
            assert old.wait(timeout=60) == 0  # it writes seq 2, after seq 1: a second seq 2
        finally:
            if old.poll() is None:
                old.kill()
                old.wait()

        forked = verify_chain(log)
        assert not forked.ok and "prev mismatch" in forked.error, forked
        lock_probe.append(log, fd, "locking", 2)  # the writer with the lock goes on from the end
        still = verify_chain(log)
        assert not still.ok and still.error == forked.error
        _say(f"a writer that took no lock forked the chain, and verify said: {forked.error[:40]}")


def _event(n: int) -> dict:
    """The members of a record of the size of a real one (about 550 bytes in the file)."""
    return {
        "ts": "2026-12-29T09:14:03.220Z", "session": "s", "event": "CALL_DECIDED",
        "server": "github", "tool": "create_pull_request", "effect": "allow",
        "reason": "resolved", "taint": ["tool.response.github"],
        "args_sha256": "sha256:" + f"{n:064x}", "manifest_sha256": "sha256:" + "ab" * 32,
        "ave": [],
    }


@pytest.fixture(scope="module", params=[("small", 1_000), ("100 MB", 182_000)],
                ids=["small", "100MB"])
def sized_log(request, tmp_path_factory):
    """A log of valid records: 1,000 of them (about 0.5 MB), or 182,000 (about 100 MB)."""
    label, count = request.param
    path = tmp_path_factory.mktemp("sized") / "audit.jsonl"
    writer = AuditWriter(path)
    for n in range(count):
        writer.append(_event(n))
    return label, count, path


class _CountingFile:
    """Counts the bytes a reader takes from the file, for the test that it reads only the end."""

    def __init__(self, fh):
        self._fh = fh
        self.bytes_read = 0

    def read(self, size=-1):
        data = self._fh.read(size)
        self.bytes_read += len(data)
        return data

    def __getattr__(self, name):
        return getattr(self._fh, name)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._fh.close()


def _percentiles(micros: list[int]) -> str:
    micros = sorted(micros)
    return (f"p50 {micros[len(micros) // 2]} us, p99 {micros[int(len(micros) * 0.99)]} us, "
            f"max {micros[-1]} us")


class TestTheTimeAnAppendAdds:
    def test_the_last_record_is_read_from_the_end_of_the_log(self, sized_log, monkeypatch):
        label, count, path = sized_log
        counters: list[_CountingFile] = []
        real_open = Path.open

        def counting_open(self, mode="r", *args, **kwargs):
            fh = real_open(self, mode, *args, **kwargs)
            if self == path and mode == "rb":
                counters.append(_CountingFile(fh))
                return counters[-1]
            return fh

        monkeypatch.setattr(Path, "open", counting_open)
        _hash, seq = lock_probe.last_record(path)
        monkeypatch.undo()

        assert seq == count
        assert len(counters) == 1
        taken = counters[0].bytes_read
        _say(f"reading the last record of the {label} log ({path.stat().st_size / 1e6:.1f} MB) "
             f"took {taken} bytes from the file")
        assert taken <= 64 * 1024

    def test_the_time_of_one_append_of_the_writer_and_of_the_model(self, sized_log, tmp_path):
        """The gate's writer, which takes the lock and reads the last record again, next to the
        model in tests/fixtures/lock_probe.py that the first measurements used."""
        label, count, path = sized_log
        appends = 2000
        gate, model = tmp_path / "gate.jsonl", tmp_path / "model.jsonl"
        shutil.copyfile(path, gate)
        shutil.copyfile(path, model)

        writer = AuditWriter.from_existing(gate)
        gate_times: list[int] = []
        for n in range(appends):
            began = time.perf_counter()
            writer.append(_event(n))
            gate_times.append(int((time.perf_counter() - began) * 1e6))

        fd = lock_probe.open_lock_file(tmp_path / "model.jsonl.lock")
        model_times: list[int] = []
        for n in range(appends):
            began = time.perf_counter()
            lock_probe.append(model, fd, "w", n, extra=_event(n))
            model_times.append(int((time.perf_counter() - began) * 1e6))

        _say(f"{label} log, {appends} appends each. The gate's writer: {_percentiles(gate_times)}. "
             f"The model with the lock: {_percentiles(model_times)}")
        for done in (gate, model):
            result = verify_chain(done)
            assert result.ok, result.error
            assert result.records == count + appends
        assert sorted(gate_times)[len(gate_times) // 2] < 20_000  # a whole-file read would not be
