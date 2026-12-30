"""Issue #395: `AuditWriter` reads the last record from the end of the log, under the lock (8.6).

Before the lock, a writer read the chain head once, when it started, and kept it in memory, so a
second writer on the same file, in this process or in another, left two records after one record.
Now each append takes the lock, reads the last record of the file again, and writes after that one.
These tests use `AuditWriter` itself; tests/test_audit_lock_platform.py uses a model of it to show
what the lock does on each system, and the real processes are in tests/test_audit_two_gates.py.

They were committed failing, before the change: on `develop` a writer kept its head in memory, read
the whole file at the start, and wrote after any last line.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from bawbel_gate._const import AUDIT_CHAIN_GENESIS
from bawbel_gate.audit.writer import AuditWriter, verify_chain
from tests.fixtures import lock_probe
from tests.test_audit_lock_platform import _CountingFile

PROBE = Path(lock_probe.__file__)


def _event(n: int, **extra) -> dict:
    return {"ts": "2026-12-30T00:00:00.000Z", "session": "s", "event": "CALL_DECIDED", "n": n,
            **extra}


def _lock_of(log: Path) -> Path:
    return log.with_name(log.name + ".lock")


def _unavailable(log: Path):
    """What appending to `log` raises, as an AuditUnavailable."""
    from bawbel_gate.audit.errors import AuditUnavailable

    with pytest.raises(AuditUnavailable) as raised:
        AuditWriter.from_existing(log).append(_event(99))
    return raised.value


class TestWritersThatShareOneFile:
    def test_two_writers_in_one_process_keep_one_chain(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        first = AuditWriter(log)
        second = AuditWriter.from_existing(log)
        for n in range(20):
            first.append(_event(n))
            second.append(_event(n))

        result = verify_chain(log)

        assert result.ok, result.error
        assert result.records == 40

    def test_a_writer_continues_after_a_record_that_another_process_wrote(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        writer = AuditWriter(log)
        writer.append(_event(0))
        subprocess.run([sys.executable, str(PROBE), "append", str(log), str(_lock_of(log)), "3",
                        "other"], check=True, timeout=60)

        writer.append(_event(1))

        result = verify_chain(log)
        assert result.ok, result.error
        assert result.records == 5

    def test_the_head_and_seq_are_those_of_the_last_record_this_writer_wrote(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        writer = AuditWriter(log)
        head = writer.append(_event(0))
        assert (writer.head, writer.seq) == (head, 1)


class TestTheLastRecordIsReadFromTheEnd:
    def test_a_log_of_a_megabyte_is_read_with_one_block_and_the_last_byte(
            self, tmp_path, monkeypatch):
        log = tmp_path / "audit.jsonl"
        writer = AuditWriter(log)
        for n in range(6000):
            writer.append(_event(n, text="x" * 100))
        assert log.stat().st_size > 1_000_000
        counters: list[_CountingFile] = []
        real_open = Path.open

        def counting_open(self, mode="r", *args, **kwargs):
            fh = real_open(self, mode, *args, **kwargs)
            if self == log and mode == "rb":
                counters.append(_CountingFile(fh))
                return counters[-1]
            return fh

        monkeypatch.setattr(Path, "open", counting_open)
        AuditWriter.from_existing(log).append(_event(6000))
        monkeypatch.undo()

        assert len(counters) == 1
        taken = counters[0].bytes_read
        assert taken == 4097  # the last byte, and the block before it
        assert verify_chain(log).ok

    def test_a_record_longer_than_one_block_is_read(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        writer = AuditWriter(log)
        writer.append(_event(0, text="y" * 20_000))

        AuditWriter.from_existing(log).append(_event(1))

        assert verify_chain(log).ok

    def test_a_log_with_lines_that_end_in_carriage_return_and_line_feed(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        AuditWriter(log).append(_event(0))
        # The writer ends a line with os.linesep, so on Windows the lines already end in CRLF.
        log.write_bytes(log.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))

        AuditWriter.from_existing(log).append(_event(1))

        assert len(log.read_bytes().splitlines()) == 2

    def test_a_file_that_does_not_exist_starts_a_chain(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        AuditWriter.from_existing(log).append(_event(0))

        record = json.loads(log.read_text(encoding="utf-8"))
        assert (record["seq"], record["prev"]) == (1, AUDIT_CHAIN_GENESIS)

    def test_an_empty_file_starts_a_chain(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        log.write_bytes(b"")
        AuditWriter.from_existing(log).append(_event(0))

        record = json.loads(log.read_text(encoding="utf-8"))
        assert (record["seq"], record["prev"]) == (1, AUDIT_CHAIN_GENESIS)


class TestALogThatTheNextRecordCannotFollow:
    def test_an_incomplete_last_line_is_named_by_its_byte_and_left_as_it_is(self, tmp_path):
        from bawbel_gate.audit.errors import LOG_ENDS_IN_AN_INCOMPLETE_LINE

        log = tmp_path / "audit.jsonl"
        AuditWriter(log).append(_event(0))
        complete = log.read_bytes()
        log.write_bytes(complete + b'{"seq":2,"ts":"2026-12-30T00:00:00.000Z","session":"s","ev')
        before = log.read_bytes()

        error = _unavailable(log)

        assert error.reason == LOG_ENDS_IN_AN_INCOMPLETE_LINE
        assert error.offset == len(complete)
        assert log.read_bytes() == before

    def test_an_incomplete_line_that_is_the_whole_file_starts_at_byte_0(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        log.write_bytes(b'{"seq":1,"ts"')

        assert _unavailable(log).offset == 0

    def test_an_incomplete_line_longer_than_the_limit_still_names_its_byte(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        AuditWriter(log).append(_event(0))
        complete = log.read_bytes()
        log.write_bytes(complete + b"z" * 3_000_000)

        assert _unavailable(log).offset == len(complete)

    def test_a_complete_last_line_that_is_not_a_record_is_not_appended_to(self, tmp_path):
        from bawbel_gate.audit.errors import LOG_LAST_LINE_NOT_A_RECORD

        log = tmp_path / "audit.jsonl"
        AuditWriter(log).append(_event(0))
        complete = log.read_bytes()
        log.write_bytes(complete + b"this is not a record\n")
        before = log.read_bytes()

        error = _unavailable(log)

        assert error.reason == LOG_LAST_LINE_NOT_A_RECORD
        assert error.offset == len(complete)
        assert log.read_bytes() == before

    def test_a_json_line_without_a_hash_and_a_seq_is_not_a_record(self, tmp_path):
        from bawbel_gate.audit.errors import LOG_LAST_LINE_NOT_A_RECORD

        log = tmp_path / "audit.jsonl"
        log.write_bytes(b'{"event":"x"}\n')

        assert _unavailable(log).reason == LOG_LAST_LINE_NOT_A_RECORD

    def test_a_last_line_longer_than_the_limit_is_not_read(self, tmp_path):
        from bawbel_gate.audit.errors import LOG_LAST_LINE_NOT_A_RECORD

        log = tmp_path / "audit.jsonl"
        log.write_bytes(b"a" * 3_000_000 + b"\n")

        error = _unavailable(log)

        assert error.reason == LOG_LAST_LINE_NOT_A_RECORD
        assert error.offset == 0

    def test_the_lock_is_let_go_after_a_log_that_cannot_be_followed(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        log.write_bytes(b'{"seq":1')
        _unavailable(log)

        holder = subprocess.Popen(
            [sys.executable, str(PROBE), "hold", str(_lock_of(log)), "0.1"],
            stdout=subprocess.PIPE, text=True)
        try:
            assert holder.stdout.readline().strip() == "held"  # taken at once: nothing kept it
        finally:
            holder.kill()
            holder.wait()


@pytest.mark.skipif(sys.platform == "win32", reason="the link to a folder is a POSIX case")
class TestTheLockFollowsTheResolvedLogPath:
    def test_two_names_of_one_log_share_one_lock_file(self, tmp_path):
        real = tmp_path / "real"
        real.mkdir()
        os.symlink(real, tmp_path / "alias")
        AuditWriter(tmp_path / "alias" / "audit.jsonl").append(_event(0))
        AuditWriter(real / "audit.jsonl").append(_event(1))

        assert sorted(p.name for p in real.iterdir()) == ["audit.jsonl", "audit.jsonl.lock"]
        assert verify_chain(real / "audit.jsonl").ok


class TestTheHubReaderAndALogThatTwoGatesShare:
    """The README and the CHANGELOG say that a log two gates share cannot be sent to the Hub yet."""

    def test_the_hub_refuses_the_whole_log_with_seq_gap_and_stores_nothing(self, tmp_path):
        from bawbel_gate.hub.ingest import ChainMismatch, process_batch
        from bawbel_gate.hub.store import FleetStore

        log = tmp_path / "audit.jsonl"
        first, second = AuditWriter(log), AuditWriter.from_existing(log)
        for gate, session in ((first, "s1"), (second, "s2")):
            gate.append({"ts": "2026-12-30T00:00:00.000Z", "session": session,
                         "event": "SESSION_START", "manifest_hashes": {}})
        for gate, session in ((first, "s1"), (second, "s2")):
            gate.append(_event(0, session=session))
        records = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
        assert verify_chain(log).ok  # one chain, two sessions in it
        assert [(r["session"], r["seq"]) for r in records] == [
            ("s1", 1), ("s2", 2), ("s1", 3), ("s2", 4)]

        store = FleetStore(":memory:")
        with pytest.raises(ChainMismatch) as refused:
            process_batch("gate-a", records, store)

        assert refused.value.reason == "seq_gap"
        assert store.record_count("gate-a", "s1") == store.record_count("gate-a", "s2") == 0
