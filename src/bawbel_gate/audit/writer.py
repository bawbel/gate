"""Hash-chained audit log writer and chain verifier.

Record format and chain invariant per DESIGN.md 8.6 and invariants I6, I7.
Each record: hash = sha256(canonical_bytes(record_without_hash) || utf8(prev)), where
record_without_hash keeps prev. Not RFC 8785; see docs/adr/0001.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bawbel_gate._const import AUDIT_CHAIN_GENESIS, AUDIT_HASH_PREFIX
from bawbel_gate.audit.canonical import canonical_bytes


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

    Thread-safe: a single lock guards both the chain state and the file write,
    so concurrent decisions produce a consistent, non-interleaved chain.

    A write that fails leaves only complete records in the file (DESIGN.md 8.6, point 4): the
    bytes it added are removed, if the size of the file shows they are the only ones added. If
    they cannot be removed, or cannot be confirmed as this write's own, the writer refuses every
    later append, with AuditWriteError, until the process is restarted.
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._chain = ChainState()
        self._stopped = False
        path.parent.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_existing(cls, path: Path) -> "AuditWriter":
        """Resume writing to an existing audit log, continuing the chain from its head."""
        writer = cls.__new__(cls)
        writer._path = path
        writer._lock = threading.Lock()
        writer._chain = _load_chain_head(path)
        writer._stopped = False
        return writer

    def append(self, event: dict[str, Any]) -> str:
        """Write one audit record, return its hash."""
        with self._lock:
            if self._stopped:
                raise AuditWriteError("the audit writer stopped after a write it could not undo")
            # The chain state moves only after the line is written. A write that fails leaves
            # the next record to take this seq, so the file never skips a number (DESIGN.md 8.6).
            seq = self._chain.seq + 1
            record: dict[str, Any] = {"seq": seq, **event}
            record_without_hash = {k: v for k, v in record.items() if k != "hash"}
            record_without_hash["prev"] = self._chain.prev
            digest = _compute_hash(record_without_hash, self._chain.prev)
            record["prev"] = self._chain.prev
            record["hash"] = digest
            line = json.dumps(record, sort_keys=False, separators=(",", ":"), ensure_ascii=False)
            # The bytes of the old text-mode write: os.linesep ends the line, as it did.
            data = (line + os.linesep).encode("utf-8")
            size_before = _size(self._path)
            try:
                with self._path.open("ab") as fh:
                    fh.write(data)
                    fh.flush()
            except BaseException:
                # Some bytes may be in the file, or all of them, whatever the error was.
                self._remove_added_bytes(size_before, data)
                raise
            self._chain.seq = seq
            self._chain.prev = digest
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


def _load_chain_head(path: Path) -> ChainState:
    """Read the existing JSONL log and return its final chain state."""
    if not path.exists():
        return ChainState()
    prev = AUDIT_CHAIN_GENESIS
    seq = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        with contextlib.suppress(json.JSONDecodeError):
            record = json.loads(line)
            h = record.get("hash", "")
            if h:
                prev = h
            seq = record.get("seq", seq)
    return ChainState(prev=prev, seq=seq)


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
