"""The lock between processes that write one audit log (DESIGN.md 8.6).

Each append takes an exclusive lock on the side file `<audit_log>.lock`, reads the last record of
the log again, writes one record and lets go. The lock is on a side file and not on the log
because `msvcrt.locking` is mandatory: a locked byte of the log could not be read by the console,
`audit tail` or the verifier. It is `fcntl.flock` on Linux and macOS and `msvcrt.locking` on
Windows, standard library only. The operating system lets go of it when its holder dies.

The wait is at most AUDIT_LOCK_WAIT_SECONDS, tried every millisecond. It is a constant and not a
setting. The lock is never held across a call to an upstream or an approval.

The lock file is not followed through a link (rule 2). On POSIX it is opened with O_NOFOLLOW.
Windows has no O_NOFOLLOW, so the path is looked at before it is opened, and the open file is
compared with the path after; the same look and comparison run on every system. The lock is taken
only after both, so a lock is never taken on a file that a link led to.
"""

from __future__ import annotations

import contextlib
import errno
import os
import stat
import sys
import time
from collections.abc import Iterator
from pathlib import Path

from bawbel_gate._const import (
    AUDIT_LOCK_MODE,
    AUDIT_LOCK_RETRY_SECONDS,
    AUDIT_LOCK_WAIT_SECONDS,
)
from bawbel_gate.audit.errors import (
    LOCK_CALL_FAILED,
    LOCK_FILE_CANNOT_BE_OPENED,
    LOCK_FILE_IS_A_LINK,
    LOCK_FILE_NOT_A_FILE,
    LOCK_FILE_REPLACED,
    LOCK_NOT_FREE,
    AuditUnavailable,
)

# What an open that does not follow a link reports for a link, by system: ELOOP on Linux and macOS,
# EMLINK on FreeBSD.
_LINK_ERRNOS = {errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)}
_REPARSE_POINT = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT: a link, a junction, a mount point

if sys.platform == "win32":
    import msvcrt

    # What a lock that another process holds reports.
    _TAKEN_ERRNOS = {errno.EACCES, errno.EDEADLK}

    def _try_lock(fd: int) -> bool:
        """One try for the lock. False when another process holds it."""
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # one byte, which need not exist in the file
        except OSError as exc:
            if exc.errno in _TAKEN_ERRNOS:
                return False
            raise
        return True

    def _let_go(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    _TAKEN_ERRNOS = {errno.EAGAIN, errno.EWOULDBLOCK}

    def _try_lock(fd: int) -> bool:
        """One try for the lock. False when another process holds it."""
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in _TAKEN_ERRNOS:
                return False
            raise
        return True

    def _let_go(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


def _refuse_unless_a_plain_file(info: os.stat_result) -> None:
    """Rule 2: a link, or a path that is not a regular file, is not a lock file."""
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & _REPARSE_POINT:
        raise AuditUnavailable(LOCK_FILE_IS_A_LINK)
    if not stat.S_ISREG(info.st_mode):
        raise AuditUnavailable(LOCK_FILE_NOT_A_FILE)


def _open_lock_file(path: Path) -> int:
    """Open (and make, with mode 0600, if it is missing) the lock file, without following a link.

    The path is looked at first. It is opened with O_NOFOLLOW where the system has one. The open
    file is then compared with the path, which shows a link put in place after the look, where
    there is no O_NOFOLLOW, and a file replaced after the open.
    """
    try:
        before: os.stat_result | None = os.lstat(path)
    except FileNotFoundError:
        before = None
    except OSError as exc:
        raise AuditUnavailable(LOCK_FILE_CANNOT_BE_OPENED, cause=type(exc).__name__) from None
    if before is not None:
        _refuse_unless_a_plain_file(before)

    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, AUDIT_LOCK_MODE)
    except OSError as exc:
        if exc.errno in _LINK_ERRNOS:
            raise AuditUnavailable(LOCK_FILE_IS_A_LINK) from None
        raise AuditUnavailable(LOCK_FILE_CANNOT_BE_OPENED, cause=type(exc).__name__) from None
    try:
        _refuse_unless_the_path_names_it(fd, path)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _refuse_unless_the_path_names_it(fd: int, path: Path) -> None:
    opened = os.fstat(fd)
    try:
        now = os.lstat(path)
    except OSError:
        raise AuditUnavailable(LOCK_FILE_REPLACED) from None
    _refuse_unless_a_plain_file(now)
    _refuse_unless_a_plain_file(opened)
    if not os.path.samestat(opened, now):
        raise AuditUnavailable(LOCK_FILE_REPLACED)


def _take(fd: int, wait_seconds: float) -> None:
    """Take the lock, trying every AUDIT_LOCK_RETRY_SECONDS for at most `wait_seconds`."""
    deadline = time.monotonic() + wait_seconds
    while True:
        try:
            if _try_lock(fd):
                return
        except OSError as exc:  # the system refused the lock for a reason that waiting will not end
            raise AuditUnavailable(LOCK_CALL_FAILED, cause=type(exc).__name__) from None
        if time.monotonic() >= deadline:
            raise AuditUnavailable(LOCK_NOT_FREE)
        time.sleep(AUDIT_LOCK_RETRY_SECONDS)


@contextlib.contextmanager
def audit_lock(path: Path, wait_seconds: float = AUDIT_LOCK_WAIT_SECONDS) -> Iterator[None]:
    """Hold the lock on the file `path` for the length of the block.

    Raises AuditUnavailable, before the block runs, if the lock file cannot be used (rule 2) or the
    lock is not free within `wait_seconds`. `wait_seconds` is a parameter so that a test need not
    wait two seconds; nothing in the gate passes it, and no setting reaches it.
    """
    fd = _open_lock_file(path)
    try:
        _take(fd, wait_seconds)
        try:
            yield
        finally:
            with contextlib.suppress(OSError):  # closing the file lets go of the lock as well
                _let_go(fd)
    finally:
        os.close(fd)
