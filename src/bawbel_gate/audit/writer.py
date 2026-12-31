"""Hash-chained audit log writer and chain verifier.

Record format and chain invariant per DESIGN.md 8.6 and invariants I6, I7.
Each record: hash = sha256(canonical_bytes(record_without_hash) || utf8(prev)), where
record_without_hash keeps prev. Not RFC 8785; see docs/adr/0001.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from bawbel_gate._const import (
    AUDIT_CHAIN_GENESIS,
    AUDIT_HASH_PREFIX,
    AUDIT_LOCK_SUFFIX,
    AUDIT_TAIL_BLOCK_BYTES,
    AUDIT_TAIL_MAX_BYTES,
)
from bawbel_gate.audit.canonical import canonical_bytes
from bawbel_gate.audit.errors import (
    LOG_CANNOT_BE_READ,
    LOG_ENDS_IN_AN_INCOMPLETE_LINE,
    LOG_LAST_LINE_NOT_A_RECORD,
    AuditUnavailable,
)
from bawbel_gate.audit.lock import audit_lock


@dataclass
class ChainState:
    prev: str = AUDIT_CHAIN_GENESIS
    seq: int = 0


class AuditWriteError(OSError):
    """The writer is stopped: an earlier write failed and could not be undone.

    DESIGN.md 8.6, point 4. The file may hold a partial line, so nothing more is appended until the
    gate is restarted. The message holds no path and no record content.
    """


class AuditWriter:
    """Append-only, hash-chained JSONL audit log.

    Several writers, in one process or in several, may append to one file (DESIGN.md 8.6, "Two
    gates on one audit file"). Each append takes the lock on `<audit_log>.lock`, reads the last
    record of the file again, from its end, writes one record after it and lets go. `head` and
    `seq` are those of the last record this writer wrote, and say nothing of what another wrote.

    An append that cannot take the lock, or finds a last line that no record can follow, raises
    AuditUnavailable and writes nothing. Thread-safe: a threading lock guards the append within
    one process.

    A write that fails leaves only complete records in the file (DESIGN.md 8.6, point 4): the
    bytes it added are removed, if the size of the file shows they are the only ones added. If
    they cannot be removed, or cannot be confirmed as this write's own, the writer refuses every
    later append, with AuditWriteError, until the process is restarted.
    """

    def __init__(self, path: Path) -> None:
        self._start(path)
        path.parent.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_existing(cls, path: Path) -> "AuditWriter":
        """Write to an existing audit log. The chain continues from the last record of the file,
        which is read at each append, so nothing is read here."""
        writer = cls.__new__(cls)
        writer._start(path)
        return writer

    def _start(self, path: Path) -> None:
        self._path = path
        # The lock file is beside the resolved path, so two names of one log share one lock.
        self._lock_file = Path(os.path.realpath(path) + AUDIT_LOCK_SUFFIX)
        self._lock = threading.Lock()
        self._chain = ChainState()
        self._stopped = False

    def append(self, event: dict[str, Any]) -> str:
        """Write one audit record, return its hash."""
        with self._lock:
            if self._stopped:
                raise AuditWriteError("the audit writer stopped after a write it could not undo")
            with audit_lock(self._lock_file):
                return self._append_locked(event)

    def _append_locked(self, event: dict[str, Any]) -> str:
        """The append, with the lock held: the last record is read now, and not remembered."""
        tail = _read_chain_tail(self._path)
        # The chain state moves only after the line is written. A write that fails leaves
        # the next record to take this seq, so the file never skips a number (DESIGN.md 8.6).
        seq = tail.seq + 1
        record: dict[str, Any] = {"seq": seq, **event}
        record_without_hash = {k: v for k, v in record.items() if k != "hash"}
        record_without_hash["prev"] = tail.prev
        digest = _compute_hash(record_without_hash, tail.prev)
        record["prev"] = tail.prev
        record["hash"] = digest
        line = json.dumps(record, sort_keys=False, separators=(",", ":"), ensure_ascii=False)
        # The bytes of the old text-mode write: os.linesep ends the line, as it did.
        data = (line + os.linesep).encode("utf-8")
        try:
            with self._path.open("ab") as fh:
                fh.write(data)
                fh.flush()
        except BaseException:
            # Some bytes may be in the file, or all of them, whatever the error was. The size is
            # the one read under the lock, so no byte of another gate's record is ever removed.
            self._remove_added_bytes(tail.size, data)
            raise
        self._chain = ChainState(prev=digest, seq=seq)
        return digest

    def _remove_added_bytes(self, size_before: int, data: bytes) -> None:
        """After a failed write, leave only the records that were complete before it.

        The bytes are removed only if the size of the file shows that this write is the only one
        that added any, and they are the prefix of the line this write tried to write. If that
        cannot be done or confirmed, the writer stops: it appends nothing more in this process.
        """
        try:
            added = _size(self._path) - size_before
            if added == 0:
                return  # nothing reached the file
            if not 0 < added <= len(data):
                raise AuditWriteError("the file is not the size this write left it")
            with self._path.open("r+b") as fh:
                fh.seek(size_before)
                if fh.read() != data[:added]:
                    raise AuditWriteError("the added bytes are not this write's")
                fh.truncate(size_before)
                fh.flush()
            if _size(self._path) != size_before:
                raise AuditWriteError("the added bytes were not removed")
        except Exception:
            self._stopped = True

    @property
    def head(self) -> str:
        with self._lock:
            return self._chain.prev

    @property
    def seq(self) -> int:
        with self._lock:
            return self._chain.seq


def _size(path: Path) -> int:
    """The size of the file in bytes, 0 if it does not exist yet."""
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


@dataclass
class _Tail:
    """What the end of the file says: the hash and seq of its last record, and its size."""
    prev: str
    seq: int
    size: int


def _read_chain_tail(path: Path) -> _Tail:
    """The last record of the log, read from the end of the file (DESIGN.md 8.6, rules 1 and 5).

    The last byte is read, then blocks from the end until the line that holds the last record is
    whole, so the time does not depend on the size of the log. A missing or empty file has no
    record: the next one is the first. If the last byte is not a newline, or the last line is not
    a record, or is longer than AUDIT_TAIL_MAX_BYTES, nothing can follow it: AuditUnavailable, with
    the byte at which that line starts. The file is not changed.
    """
    try:
        with path.open("rb", buffering=0) as fh:
            size = os.fstat(fh.fileno()).st_size
            if size == 0:
                return _Tail(AUDIT_CHAIN_GENESIS, 0, 0)
            fh.seek(size - 1)
            last_byte = _read_exactly(fh, 1)
            complete = last_byte == b"\n"
            start, line = _last_line(fh, size - 1 if complete else size)
    except FileNotFoundError:
        return _Tail(AUDIT_CHAIN_GENESIS, 0, 0)
    except OSError as exc:
        raise AuditUnavailable(LOG_CANNOT_BE_READ, cause=type(exc).__name__) from None
    if not complete:
        raise AuditUnavailable(LOG_ENDS_IN_AN_INCOMPLETE_LINE, offset=start)
    record = _parse_record(line)
    if record is None:
        raise AuditUnavailable(LOG_LAST_LINE_NOT_A_RECORD, offset=start)
    return _Tail(record[0], record[1], size)


def _read_exactly(fh: BinaryIO, count: int) -> bytes:
    data = b""
    while len(data) < count:
        more = fh.read(count - len(data))
        if not more:
            raise OSError("the file ended before the bytes that its size promised")
        data += more
    return data


def _last_line(fh: BinaryIO, end: int) -> tuple[int, bytes | None]:
    """The line that ends at byte `end` (not included): (the byte it starts at, its bytes).

    It starts after the newline before `end`, or at byte 0. The bytes are None for a line longer
    than AUDIT_TAIL_MAX_BYTES, which is not kept; the start is still found.
    """
    block, position = AUDIT_TAIL_BLOCK_BYTES, end
    kept: bytes | None = b""
    while True:
        begin = max(0, position - block)
        fh.seek(begin)
        chunk = _read_exactly(fh, position - begin)
        cut = chunk.rfind(b"\n")
        if cut != -1:
            start = begin + cut + 1
            if kept is not None:
                kept = chunk[cut + 1:] + kept
            return start, kept if end - start <= AUDIT_TAIL_MAX_BYTES else None
        if kept is not None:
            kept = chunk + kept
            if len(kept) > AUDIT_TAIL_MAX_BYTES:
                kept = None
        if begin == 0:
            return 0, kept
        position, block = begin, min(block * 2, AUDIT_TAIL_MAX_BYTES)


def _parse_record(line: bytes | None) -> tuple[str, int] | None:
    """(hash, seq) of the record on `line`, or None if the line is not a record."""
    if line is None:
        return None
    try:
        record = json.loads(line)
    except ValueError:  # not JSON, or not UTF-8
        return None
    if not isinstance(record, dict):
        return None
    digest, seq = record.get("hash"), record.get("seq")
    if not isinstance(digest, str) or not digest or type(seq) is not int:
        return None
    return digest, seq


def _compute_hash(record_without_hash: dict[str, Any], prev: str) -> str:
    """sha256(canonical(record_without_hash) || utf8(prev)) -> 'sha256:<hex>'."""
    payload = canonical_bytes(record_without_hash) + prev.encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    return f"{AUDIT_HASH_PREFIX}{digest}"


# ---------------------------------------------------------------------------
# Chain verifier
# ---------------------------------------------------------------------------

@dataclass
class VerifyResult:
    ok: bool
    records: int
    error: str | None = None
    error_seq: int | None = None


def verify_chain(path: Path) -> VerifyResult:
    """Replay a JSONL audit file and verify hash linkage.

    Returns VerifyResult with ok=True if the chain is intact, or ok=False
    with details about the first broken link. Truncated final records are
    detected as a JSON parse error on the last line.
    """
    prev = AUDIT_CHAIN_GENESIS
    count = 0
    lines = path.read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return VerifyResult(ok=False, records=count, error=f"line {i}: {exc}", error_seq=i)

        stored_hash = record.get("hash", "")
        stored_prev = record.get("prev", "")

        record_without_hash = {k: v for k, v in record.items() if k != "hash"}
        expected = _compute_hash(record_without_hash, prev)

        if stored_prev != prev:
            return VerifyResult(
                ok=False, records=count,
                error=(
                    f"seq {record.get('seq')}: prev mismatch"
                    f" (expected {prev!r}, got {stored_prev!r})"
                ),
                error_seq=record.get("seq"),
            )
        if stored_hash != expected:
            return VerifyResult(
                ok=False, records=count,
                error=f"seq {record.get('seq')}: hash mismatch",
                error_seq=record.get("seq"),
            )
        prev = stored_hash
        count += 1

    return VerifyResult(ok=True, records=count)
