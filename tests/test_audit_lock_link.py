"""Issue #395: the lock file is not followed through a symbolic link (DESIGN.md 8.6, rule 2).

If `<audit_log>.lock` is a link, or is not a regular file, no lock is taken and the same rule as for
a lock that cannot be taken applies: at the start of a session the gate starts none and exits with
status 1; during a session the call is denied with `audit_unavailable`. The point of the rule is
what a link would let someone do: with O_CREAT, an open that follows a link to a path that does not
exist creates that path, and one that follows a link to a file locks and writes a file the gate
was never given.

On POSIX the gate opens the file with O_NOFOLLOW. Windows has no O_NOFOLLOW, so the gate looks at
the path before it opens it and compares the open file with the path afterwards. The unit tests
below remove O_NOFOLLOW, so that every system runs that second way, and one of them puts the link
in place between the look and the open, which is what the comparison afterwards is for.

A test that needs a link skips itself, and says so, where the system does not let it make one
(Windows without the right to create symbolic links). Such a test is unverified on that system.

They were committed failing, before the change: `develop` took no lock file at all.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from tests.test_audit_lock_fail_closed import (
    _assert_denied_as_unavailable,
    _call_answer,
    _lock_path,
)
from tests.test_audit_lock_start import (
    _assert_no_session_started,
    _assert_upstream_ended,
    _reason_lines,
    _Start,
)
from tests.test_audit_two_gates import _assert_verifies, _Gate, _records


def _link(target: Path, link: Path) -> None:
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"this system does not let the test make a symbolic link ({exc})")


class TestALinkWhereTheLockFileHasToBe:
    def test_the_gate_starts_no_session_and_does_not_touch_what_the_link_points_to(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        decoy = tmp_path / "decoy.txt"
        decoy.write_bytes(b"")
        _link(decoy, _lock_path(audit))

        start = _Start(tmp_path, audit)

        _assert_no_session_started(start, audit)
        assert len(_reason_lines(start, "lock file", "link")) == 1, start.stderr
        assert _lock_path(audit).is_symlink()  # the gate did not replace it
        assert decoy.read_bytes() == b""  # nothing was written through it
        _assert_upstream_ended(start)

    def test_a_link_to_a_path_that_does_not_exist_does_not_make_that_path(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        absent = tmp_path / "made-by-the-gate.txt"
        _link(absent, _lock_path(audit))

        start = _Start(tmp_path, audit)

        _assert_no_session_started(start, audit)
        assert not absent.exists()  # an open that followed the link, with O_CREAT, would make it

    def test_a_link_that_replaces_the_lock_file_during_a_session_denies_the_call(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        decoy = tmp_path / "decoy.txt"
        decoy.write_bytes(b"")
        gate = _Gate(tmp_path, "one", audit)
        gate.start()
        assert gate.call(3) == "result"
        lock = _lock_path(audit)
        lock.unlink()
        _link(decoy, lock)

        answer = _call_answer(gate, 4)

        _assert_denied_as_unavailable(answer)
        assert [a["text"] for a in gate.forwarded()] == ["one-3"]
        assert decoy.read_bytes() == b""
        lock.unlink()  # the person who put the link there takes it away
        assert gate.call(5) == "result"
        gate.end()
        _assert_verifies(audit)
        assert [r["event"] for r in _records(audit)].count("CALL_DECIDED") == 2


class TestTheLockFileOnItsOwn:
    """`audit_lock` with O_NOFOLLOW removed, as it is on Windows."""

    @pytest.fixture
    def without_o_nofollow(self, monkeypatch):
        monkeypatch.delattr(os, "O_NOFOLLOW", raising=False)

    def test_a_link_is_refused_and_what_it_points_to_is_not_opened(
            self, tmp_path, without_o_nofollow):
        from bawbel_gate.audit.errors import LOCK_FILE_IS_A_LINK, AuditUnavailable
        from bawbel_gate.audit.lock import audit_lock

        decoy = tmp_path / "decoy.txt"
        decoy.write_bytes(b"")
        lock = tmp_path / "audit.jsonl.lock"
        _link(decoy, lock)

        with pytest.raises(AuditUnavailable) as raised, audit_lock(lock, wait_seconds=0.3):
            pass

        assert raised.value.reason == LOCK_FILE_IS_A_LINK
        assert lock.is_symlink() and decoy.read_bytes() == b""

    def test_a_link_to_a_path_that_does_not_exist_does_not_make_that_path(
            self, tmp_path, without_o_nofollow):
        from bawbel_gate.audit.errors import AuditUnavailable
        from bawbel_gate.audit.lock import audit_lock

        absent = tmp_path / "made-by-the-lock.txt"
        lock = tmp_path / "audit.jsonl.lock"
        _link(absent, lock)

        with pytest.raises(AuditUnavailable), audit_lock(lock, wait_seconds=0.3):
            pass

        assert not absent.exists()

    def test_a_link_put_in_place_between_the_look_and_the_open_is_refused(
            self, tmp_path, without_o_nofollow, monkeypatch):
        """The path is a plain file when it is looked at; the open then follows a link."""
        from bawbel_gate.audit.errors import LOCK_FILE_IS_A_LINK, AuditUnavailable
        from bawbel_gate.audit.lock import audit_lock

        decoy = tmp_path / "decoy.txt"
        decoy.write_bytes(b"")
        lock = tmp_path / "audit.jsonl.lock"
        lock.write_bytes(b"")
        real_open = os.open
        swapped: list[bool] = []

        def open_after_a_swap(path, flags, *args, **kwargs):
            if Path(path) == lock and not swapped:
                swapped.append(True)
                lock.unlink()
                _link(decoy, lock)
            return real_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(os, "open", open_after_a_swap)

        with pytest.raises(AuditUnavailable) as raised, audit_lock(lock, wait_seconds=0.3):
            pass

        assert swapped
        assert raised.value.reason == LOCK_FILE_IS_A_LINK
        assert decoy.read_bytes() == b""

    @pytest.mark.skipif(sys.platform == "win32",
                        reason="a file that is open cannot be replaced on Windows")
    def test_a_file_that_is_not_the_one_the_path_names_is_refused(
            self, tmp_path, without_o_nofollow, monkeypatch):
        """The path is replaced by another plain file just after the open. The open file is then
        not the one a second gate would open, so a lock on it would keep nothing out."""
        from bawbel_gate.audit.errors import LOCK_FILE_REPLACED, AuditUnavailable
        from bawbel_gate.audit.lock import audit_lock

        lock = tmp_path / "audit.jsonl.lock"
        lock.write_bytes(b"")
        real_open = os.open
        swapped: list[bool] = []

        def open_then_replace(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if Path(path) == lock and not swapped:
                swapped.append(True)
                lock.unlink()  # the open file keeps its number, so the new file has another
                lock.write_bytes(b"")
            return fd

        monkeypatch.setattr(os, "open", open_then_replace)

        with pytest.raises(AuditUnavailable) as raised, audit_lock(lock, wait_seconds=0.3):
            pass

        assert swapped
        assert raised.value.reason == LOCK_FILE_REPLACED


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="this system has no O_NOFOLLOW")
class TestTheOpenThatDoesNotFollow:
    def test_a_link_is_refused_by_the_open_itself(self, tmp_path, monkeypatch):
        """The look before the open finds a plain file; the open is the one that meets the link."""
        from bawbel_gate.audit.errors import LOCK_FILE_IS_A_LINK, AuditUnavailable
        from bawbel_gate.audit.lock import audit_lock

        decoy = tmp_path / "decoy.txt"
        decoy.write_bytes(b"")
        lock = tmp_path / "audit.jsonl.lock"
        lock.write_bytes(b"")
        real_open = os.open
        swapped: list[bool] = []

        def open_after_a_swap(path, flags, *args, **kwargs):
            if Path(path) == lock and not swapped:
                swapped.append(True)
                lock.unlink()
                _link(decoy, lock)
            return real_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(os, "open", open_after_a_swap)

        with pytest.raises(AuditUnavailable) as raised, audit_lock(lock, wait_seconds=0.3):
            pass

        assert raised.value.reason == LOCK_FILE_IS_A_LINK
        assert decoy.read_bytes() == b""
