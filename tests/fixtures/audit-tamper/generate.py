"""Write the audit-tamper fixtures: one valid audit log and seven altered copies of it.

    python3 tests/fixtures/audit-tamper/generate.py [OUTPUT_DIR]

OUTPUT_DIR defaults to the directory of this file. Every value in the log is a constant
(timestamps, session ids, digests), so each run writes the same bytes. The valid log is
written with the gate's own AuditWriter; the altered copies are made from it, or, for the
rewritten log, written with the same writer from changed events. The data is synthetic: no
gate session produced it. README.md in this directory says what each file shows.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

from bawbel_gate.audit.writer import AuditWriter

OUT = Path(__file__).resolve().parent


def _digest(label: str) -> str:
    return "sha256:" + hashlib.sha256(label.encode("utf-8")).hexdigest()


MANIFEST = _digest("manifest: github")
NO_ARGS = _digest("args: {}")
ISSUE_ARGS = _digest("args: issue 7")
PR_ARGS = _digest("args: pull request")


def _call(ts: str, session: str, tool: str, effect: str, reason: str, taint: list[str],
          args: str) -> dict:
    return {
        "ts": ts, "session": session, "event": "CALL_DECIDED", "server": "github", "tool": tool,
        "effect": effect, "reason": reason, "taint": taint, "args_sha256": args,
        "manifest_sha256": MANIFEST, "ave": [],
    }


def events() -> list[dict]:
    """Nine records in two sessions. Record 3 is a denied call."""
    return [
        {"ts": "2026-12-01T09:00:00.000Z", "session": "s1", "event": "SESSION_START",
         "manifest_hashes": {"github": MANIFEST}},
        _call("2026-12-01T09:00:01.000Z", "s1", "get_issue", "allow", "resolved", [], ISSUE_ARGS),
        _call("2026-12-01T09:00:02.000Z", "s1", "create_pull_request", "deny", "no_grant", [],
              PR_ARGS),
        _call("2026-12-01T09:00:03.000Z", "s1", "get_file", "allow", "resolved",
              ["untrusted_content"], NO_ARGS),
        {"ts": "2026-12-01T09:00:04.000Z", "session": "s1", "event": "SESSION_END"},
        {"ts": "2026-12-02T09:00:00.000Z", "session": "s2", "event": "SESSION_START",
         "manifest_hashes": {"github": MANIFEST}},
        _call("2026-12-02T09:00:01.000Z", "s2", "get_issue", "allow", "resolved", [], ISSUE_ARGS),
        _call("2026-12-02T09:00:02.000Z", "s2", "create_pull_request", "deny", "no_grant", [],
              PR_ARGS),
        {"ts": "2026-12-02T09:00:03.000Z", "session": "s2", "event": "SESSION_END"},
    ]


def _write_chain(path: Path, records: list[dict]) -> None:
    """Write a chain with the real writer, with LF line endings on every platform."""
    path.unlink(missing_ok=True)
    writer = AuditWriter(path)
    for record in records:
        writer.append(record)
    path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n"))


def _lines(path: Path) -> list[bytes]:
    return path.read_bytes().splitlines(keepends=True)


def generate(out: Path) -> list[str]:
    """Write the eight files into `out`. Returns their names in the order of the README table."""
    out.mkdir(parents=True, exist_ok=True)
    valid = out / "valid.jsonl"
    _write_chain(valid, events())
    lines = _lines(valid)

    # 1. One field of record 3 edited in place: "deny" becomes "allow". The hash is left alone.
    edited = list(lines)
    edited[2] = edited[2].replace(b'"effect":"deny"', b'"effect":"allow"')
    (out / "edited-record.jsonl").write_bytes(b"".join(edited))

    # 2. Record 3, a denied call from the middle of the log, is removed.
    (out / "removed-middle-record.jsonl").write_bytes(b"".join(lines[:2] + lines[3:]))

    # 3. Records 2 and 3 change places.
    swapped = list(lines)
    swapped[1], swapped[2] = lines[2], lines[1]
    (out / "swapped-records.jsonl").write_bytes(b"".join(swapped))

    # 4. The last two records are removed. The log stops inside the second session.
    (out / "cut-off-end.jsonl").write_bytes(b"".join(lines[:-2]))

    # 5. The file is emptied.
    (out / "emptied.jsonl").write_bytes(b"")

    # 6. Record 3 says "allow". The log is written again by the writer, so records 1 and 2 are
    #    as they were and every hash from record 3 on is recomputed.
    changed = events()
    changed[2] = _call("2026-12-01T09:00:02.000Z", "s1", "create_pull_request", "allow",
                       "resolved", [], PR_ARGS)
    _write_chain(out / "rewritten.jsonl", changed)

    # 7. The log as it was when the first session ended: the first five records.
    (out / "rolled-back.jsonl").write_bytes(b"".join(lines[:5]))

    return [
        "valid.jsonl", "edited-record.jsonl", "removed-middle-record.jsonl",
        "swapped-records.jsonl", "cut-off-end.jsonl", "emptied.jsonl", "rewritten.jsonl",
        "rolled-back.jsonl",
    ]


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else OUT
    for name in generate(target):
        print(name)
