"""A lock between processes, with the standard library only, for tests/test_audit_lock_platform.py.

Issue #395, option A of DESIGN.md 8.6: each append takes a lock, reads the last record again,
writes one record and lets go. This file is not the gate's writer. It holds the smallest form of
that idea, so the tests can show what the lock does on each platform.

    python lock_probe.py hold LOCK_PATH SECONDS
        takes the lock, prints `held`, keeps it for SECONDS (or until it is killed), lets go
    python lock_probe.py append LOG_PATH LOCK_PATH COUNT NAME
        appends COUNT chained records, each under the lock, each after reading the last record
    python lock_probe.py stale LOG_PATH NAME
        what a gate from before the change does: reads the last record once, prints `ready`,
        waits for a line on stdin, then appends one record after the record it read, with no
        lock and without reading the log again

The lock is on a side file, not on the log: on Windows `msvcrt.locking` is mandatory and a locked
byte of the log could not be read by another process, and the console, `audit tail` and the
verifier read the log.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

from bawbel_gate._const import AUDIT_CHAIN_GENESIS
from bawbel_gate.audit.writer import _compute_hash

if sys.platform == "win32":
    import msvcrt

    def try_lock(fd: int) -> bool:
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False

    def unlock(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def try_lock(fd: int) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False

    def unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


class LockTimeout(Exception):
    """The lock was not free in the time given."""


def open_lock_file(path: Path) -> int:
    return os.open(path, os.O_RDWR | os.O_CREAT, 0o600)


def acquire(fd: int, timeout: float) -> None:
    """Take the lock, trying again for `timeout` seconds. Never waits without a limit."""
    deadline = time.monotonic() + timeout
    while not try_lock(fd):
        if time.monotonic() >= deadline:
            raise LockTimeout
        time.sleep(0.001)


def last_record(path: Path) -> tuple[str, int]:
    """(hash, seq) of the last record, read from the end of the file in blocks."""
    try:
        fh = path.open("rb")
    except FileNotFoundError:
        return AUDIT_CHAIN_GENESIS, 0
    with fh:
        size = os.fstat(fh.fileno()).st_size
        if size == 0:
            return AUDIT_CHAIN_GENESIS, 0
        fh.seek(size - 1)
        if fh.read(1) != b"\n":
            raise ValueError("the log ends with an incomplete line")
        block, end, data = 4096, size - 1, b""
        while True:
            start = max(0, end - block)
            fh.seek(start)
            data = fh.read(end - start) + data
            cut = data.rfind(b"\n")
            if cut != -1 or start == 0:
                record = json.loads(data[cut + 1:])
                return record["hash"], record["seq"]
            end, block = start, block * 2


def append(
    log: Path, lock_fd: int, name: str, n: int, timeout: float = 30.0,
    extra: dict | None = None,
) -> None:
    """One record under the lock. `extra` adds members, to give a record the size of a real one."""
    acquire(lock_fd, timeout)
    try:
        prev, last = last_record(log)
        record = {"seq": last + 1, "writer": name, "n": n, **(extra or {})}
        body = {**record, "prev": prev}
        record["prev"] = prev
        record["hash"] = _compute_hash(body, prev)
        line = json.dumps(record, separators=(",", ":")) + "\n"
        with log.open("ab") as fh:
            fh.write(line.encode("utf-8"))
            fh.flush()
    finally:
        unlock(lock_fd)


def _main(argv: list[str]) -> None:
    if argv[0] == "hold":
        fd = open_lock_file(Path(argv[1]))
        acquire(fd, 30.0)
        print("held", flush=True)
        time.sleep(float(argv[2]))
        unlock(fd)
    elif argv[0] == "append":
        log, fd = Path(argv[1]), open_lock_file(Path(argv[2]))
        for n in range(int(argv[3])):
            append(log, fd, argv[4], n)
    elif argv[0] == "stale":
        log = Path(argv[1])
        prev, last = last_record(log)  # read once, kept in memory, as AuditWriter does
        print("ready", flush=True)
        sys.stdin.readline()
        record = {"seq": last + 1, "writer": argv[2], "n": 0, "prev": prev}
        record["hash"] = _compute_hash(dict(record), prev)
        with log.open("ab") as fh:
            fh.write((json.dumps(record, separators=(",", ":")) + "\n").encode("utf-8"))


if __name__ == "__main__":
    _main(sys.argv[1:])
