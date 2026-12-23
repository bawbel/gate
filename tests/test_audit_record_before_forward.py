"""Issue #229: the CALL_DECIDED record is written before the call is forwarded.

See DESIGN.md 8.6, "Order of the record and the forward" (merged in #230). For a call the gate
will forward, the record is on disk before the upstream receives the call. If the write fails
the call is not forwarded and the host gets a denial with the reason `audit_unavailable`. A
call the gate denies stays denied when its own record cannot be written. These tests were
committed failing, before the implementation. The classes named as controls pass before and
after: they pin what must not change.
"""

from __future__ import annotations

import contextlib
import io
import itertools
import json
import os
import pathlib
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from unittest import mock

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from bawbel_gate._const import JSONRPC_DENY_CODE, JSONRPC_METHOD_NOT_FOUND
from bawbel_gate.audit.writer import AuditWriter, verify_chain
from bawbel_gate.hub.ingest import process_batch
from bawbel_gate.hub.store import FleetStore
from bawbel_gate.mux.config import ApprovalConfig, GateConfig, ServerConfig
from bawbel_gate.mux.proxy import _hash_args, run_learn
from bawbel_gate.ops.posture import compute_posture
from tests.proxy_harness import empty_console_state, run_enforce_session

FIXTURES = Path(__file__).parent / "fixtures"
SERVER = FIXTURES / "audit_order_server.py"
MANIFEST = FIXTURES / "proxy_test.cap.yaml"  # get_file allow, send_email approve, * deny
UNAVAILABLE = "audit_unavailable"
EXC_TEXT = "EXC_TEXT_DISK_FULL_0123"  # the text of the error the broken writer raises
ARG_TEXT = "ARG_TEXT_SECRET_4567"  # a value in a call's arguments


@dataclass
class Outcome:
    responses: dict[int, dict]
    records: list[dict]
    received: list[dict]
    stderr: str
    sessions: list = field(default_factory=list)
    log_bytes: bytes = b""
    appends: int = 0  # how many times the audit log was opened to append to it

    @property
    def decided(self) -> list[dict]:
        return [r for r in self.records if r["event"] == "CALL_DECIDED"]

    @property
    def audit_lines(self) -> list[str]:
        return [line for line in self.stderr.splitlines() if "audit" in line.lower()]


@dataclass
class Fault:
    """What goes wrong with one append to the audit log, as the operating system would do it."""

    keep: int | None = None  # write this many bytes of the line, then raise
    close: bool = False  # write the whole line, then raise when the file is closed
    other: bytes = b""  # bytes that another writer appends at that moment
    readonly: bool = False  # the file becomes read-only at that moment
    fired: bool = False
    left: bytes = b""  # what the file held once the fault had happened


class _FaultyFile:
    """Stands in for the file object of one append to the audit log."""

    def __init__(self, path: Path, fault: Fault) -> None:
        self._path, self._fault = path, fault
        self._real = open(path, "ab")  # the builtin, which is not patched

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def write(self, data):
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if self._fault.keep is not None:
            self._real.write(raw[: self._fault.keep])
            self._real.flush()
            self._happen()
            raise OSError(EXC_TEXT)
        return self._real.write(raw)

    def close(self):
        self._real.close()
        if self._fault.close and not self._fault.fired:
            self._happen()
            raise OSError(EXC_TEXT)

    def _happen(self):
        fault = self._fault
        if fault.other:
            with open(self._path, "ab") as other:
                other.write(fault.other)
        if fault.readonly:
            os.chmod(self._path, 0o444)
        fault.left = self._path.read_bytes()
        fault.fired = True

    def __getattr__(self, name):
        return getattr(self._real, name)


@contextlib.contextmanager
def _faulty_appends(log: Path, faults: dict[int, Fault]):
    """The n-th append-mode open of `log` (SESSION_START is the first, number 0) gets a fault."""
    real_open = pathlib.Path.open
    opened: list[int] = []

    def fake_open(self, mode="r", *args, **kwargs):
        if self == log and "a" in mode:
            number = len(opened)
            opened.append(number)
            fault = faults.get(number)
            if fault is not None:
                return _FaultyFile(self, fault)
        return real_open(self, mode, *args, **kwargs)

    with mock.patch.object(pathlib.Path, "open", fake_open):
        yield opened


@contextlib.contextmanager
def _failing_writes(fail, error=OSError):
    """Make the n-th attempt to write a CALL_DECIDED record raise `error`, for each n in `fail`."""
    original = AuditWriter.append
    attempts = itertools.count()

    def append(self, event):
        if event.get("event") == "CALL_DECIDED" and next(attempts) in fail:
            raise error(EXC_TEXT)
        return original(self, event)

    with mock.patch.object(AuditWriter, "append", append):
        yield


def _cfg(root: Path) -> GateConfig:
    server = ServerConfig(
        name="files", command=sys.executable,
        args=[str(SERVER), str(root / "audit.jsonl"), str(root / "received.jsonl")],
        manifest=MANIFEST,
    )
    return GateConfig(
        audit_log=root / "audit.jsonl", servers=[server],
        approval=ApprovalConfig(channel="terminal", timeout_seconds=5),
    )


def _messages(calls: list[tuple[str, dict]]) -> list[dict]:
    first = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    return [first, *(
        {"jsonrpc": "2.0", "id": n, "method": "tools/call",
         "params": {"name": name, "arguments": args}}
        for n, (name, args) in enumerate(calls, start=2)
    )]


def _session(
    root: Path, calls: list[tuple[str, dict]], *, fail=(), mode: str = "enforce", answers="y",
    error=OSError, faults: dict[int, Fault] | None = None,
) -> Outcome:
    root.mkdir(parents=True, exist_ok=True)
    cfg = _cfg(root)
    answer_iter = itertools.repeat(answers) if isinstance(answers, str) else iter(answers)
    state = empty_console_state(cfg)
    # A real file, because spawn_server hands sys.stderr to the child, which needs a descriptor.
    stderr_path = root / "stderr.txt"
    with _failing_writes(set(fail), error), \
            _faulty_appends(cfg.audit_log, faults or {}) as appends, \
            stderr_path.open("w", encoding="utf-8") as stderr, contextlib.redirect_stderr(stderr):
        if mode == "enforce":
            out = run_enforce_session(
                cfg, _messages(calls), console_state=state,
                approval_input_fn=lambda: next(answer_iter),
            )
        else:
            host_out = io.StringIO()
            run_learn(
                cfg, console_state=state, host_out=host_out, obs_path=root / "learn.jsonl",
                host_in=io.StringIO("".join(json.dumps(m) + "\n" for m in _messages(calls))),
            )
            out = [json.loads(line) for line in host_out.getvalue().splitlines()]
    return Outcome(
        responses={r["id"]: r for r in out},
        records=_read(root / "audit.jsonl", lenient=True),
        received=_read(root / "received.jsonl"),
        stderr=stderr_path.read_text(encoding="utf-8"),
        sessions=list(state.sessions.values()),
        log_bytes=(root / "audit.jsonl").read_bytes(),
        appends=len(appends),
    )


def _read(path: Path, *, lenient: bool = False) -> list[dict]:
    """The JSON lines of a file. `lenient` skips a line that is not JSON, as a damaged log has."""
    if not path.exists():
        return []
    found = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            found.append(json.loads(line))
        except ValueError:
            if not lenient:
                raise
    return found


def _reason(response: dict) -> str:
    assert response["error"]["code"] == JSONRPC_DENY_CODE
    return response["error"]["data"]["reason"]


GET = ("files__get_file", {"path": "a.txt", "marker": ARG_TEXT})
EMAIL = ("files__send_email", {"to": "x@example.com"})
DELETE = ("files__delete_all", {"path": "/"})


class TestTheRecordIsOnDiskBeforeTheUpstreamReceivesTheCall:
    def test_an_allowed_call_has_its_record_on_disk_when_the_upstream_gets_it(self, tmp_path):
        run = _session(tmp_path, [GET])
        (arrival,) = run.received
        assert [d["args_sha256"] for d in arrival["on_disk"]] == [_hash_args(GET[1])]
        assert [d["effect"] for d in arrival["on_disk"]] == ["allow"]

    def test_an_approved_call_has_its_record_on_disk_when_the_upstream_gets_it(self, tmp_path):
        run = _session(tmp_path, [EMAIL], answers="y")
        (arrival,) = run.received
        assert [d["args_sha256"] for d in arrival["on_disk"]] == [_hash_args(EMAIL[1])]
        assert [d["effect"] for d in arrival["on_disk"]] == ["approve"]

    def test_each_call_finds_its_own_record_and_the_ones_before_it(self, tmp_path):
        calls = [("files__get_file", {"n": n}) for n in range(3)]
        run = _session(tmp_path, calls)
        for n, arrival in enumerate(run.received, start=1):
            assert [d["args_sha256"] for d in arrival["on_disk"]] == [
                _hash_args({"n": k}) for k in range(n)
            ]

    def test_learning_mode_writes_the_record_before_the_forward_too(self, tmp_path):
        run = _session(tmp_path, [GET], mode="learn")
        (arrival,) = run.received
        assert [d["args_sha256"] for d in arrival["on_disk"]] == [_hash_args(GET[1])]

    def test_the_record_is_written_once(self, tmp_path):
        run = _session(tmp_path, [GET, EMAIL])
        assert len(run.decided) == 2
        assert verify_chain(tmp_path / "audit.jsonl").ok


class TestNoRecordNoForward:
    def _assert_denied_without_a_record(self, run: Outcome) -> None:
        response = run.responses[2]
        assert "result" not in response
        assert response["error"]["data"] == {"reason": UNAVAILABLE, "ave": []}
        assert _reason(response) == UNAVAILABLE
        assert run.received == [], "the upstream must receive nothing"
        assert run.decided == [], "the denial is not itself recorded"
        assert all(r.get("reason") != UNAVAILABLE for r in run.records)
        assert len(run.audit_lines) == 1, run.stderr

    def test_a_call_to_allow_is_denied_when_its_record_cannot_be_written(self, tmp_path):
        self._assert_denied_without_a_record(_session(tmp_path, [GET], fail={0}))

    def test_an_approved_call_is_denied_when_its_record_cannot_be_written(self, tmp_path):
        self._assert_denied_without_a_record(_session(tmp_path, [EMAIL], fail={0}, answers="y"))

    def test_learning_mode_denies_the_call_too(self, tmp_path):
        self._assert_denied_without_a_record(_session(tmp_path, [GET], fail={0}, mode="learn"))

    def test_the_line_on_stderr_holds_no_argument_and_no_error_text(self, tmp_path):
        run = _session(tmp_path, [GET], fail={0})
        assert ARG_TEXT not in run.stderr and EXC_TEXT not in run.stderr
        assert len(run.audit_lines) == 1

    def test_a_call_that_was_not_forwarded_adds_no_taint(self, tmp_path):
        run = _session(tmp_path, [GET], fail={0})
        (session,) = run.sessions
        assert not session.tainted_by
        assert not session.untrusted_seen and not session.private_touched

    def test_the_next_call_is_forwarded_when_its_record_can_be_written(self, tmp_path):
        second = ("files__get_file", {"n": 2})
        run = _session(tmp_path, [GET, second], fail={0})
        assert _reason(run.responses[2]) == UNAVAILABLE
        assert "result" in run.responses[3]
        assert [a["arguments"] for a in run.received] == [second[1]]
        assert [d["args_sha256"] for d in run.decided] == [_hash_args(second[1])]

    def test_a_failed_write_leaves_no_gap_in_seq(self, tmp_path):
        run = _session(tmp_path, [GET, ("files__get_file", {"n": 2})], fail={0})
        seqs = [r["seq"] for r in run.records]
        assert seqs == list(range(1, len(seqs) + 1))
        assert verify_chain(tmp_path / "audit.jsonl").ok


class TestAnyFailureToMakeTheRecordIsNoRecord:
    """Fail closed: whatever stops the record from being written, the call is not forwarded."""

    ERRORS = [PermissionError, ValueError, RuntimeError]

    @pytest.mark.parametrize("error", ERRORS)
    def test_a_call_to_allow_is_denied_with_audit_unavailable(self, tmp_path, error):
        run = _session(tmp_path, [GET], fail={0}, error=error)
        assert _reason(run.responses[2]) == UNAVAILABLE
        assert run.received == [] and run.decided == []
        assert len(run.audit_lines) == 1 and EXC_TEXT not in run.stderr

    @pytest.mark.parametrize("error", ERRORS)
    def test_a_denied_call_stays_denied_with_its_own_reason(self, tmp_path, error):
        run = _session(tmp_path, [DELETE], fail={0}, error=error)
        assert _reason(run.responses[2]) != UNAVAILABLE
        assert run.received == [] and run.decided == []
        assert len(run.audit_lines) == 1 and EXC_TEXT not in run.stderr


class TestLearningModeDoesNotRecordACallItCannotForward:
    """Learning mode forwards everything to a server it has. A call to a server it does not have
    used to raise KeyError and end the gate. With the record first, it would also have left an
    `allow` record for a call that was never forwarded."""

    def test_a_call_to_a_server_that_is_not_configured_gets_an_error_and_no_record(self, tmp_path):
        run = _session(tmp_path, [("nosuch__get_file", {"n": 1})], mode="learn")
        assert run.responses[2]["error"]["code"] == JSONRPC_METHOD_NOT_FOUND
        assert run.decided == [] and run.received == []

    def test_the_session_goes_on_to_the_next_call(self, tmp_path):
        calls = [("nosuch__get_file", {"n": 1}), ("files__get_file", {"n": 2})]
        run = _session(tmp_path, calls, mode="learn")
        assert "result" in run.responses[3]
        assert [d["args_sha256"] for d in run.decided] == [_hash_args({"n": 2})]


class TestAWriteThatFailsDoesNotUseASeq:
    def test_the_next_record_takes_the_seq_the_failed_one_would_have_had(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        writer = AuditWriter(log)
        first = writer.append({"event": "SESSION_START", "session": "s"})
        good_path = writer._path
        writer._path = tmp_path / "missing-directory" / "audit.jsonl"
        with pytest.raises(OSError):
            writer.append({"event": "CALL_DECIDED", "session": "s"})
        writer._path = good_path
        assert writer.seq == 1 and writer.head == first
        writer.append({"event": "SESSION_END", "session": "s"})
        assert [r["seq"] for r in _read(log)] == [1, 2]
        assert verify_chain(log).ok


DENIED_CASES = {
    "a deny grant": (DELETE, "y"),
    "a refused approval": (EMAIL, "n"),
    "a server that is not configured": (("nosuch__get_file", {}), "y"),
    "a name that is not namespaced": (("get_file", {}), "y"),
}


class TestADeniedCallWhoseRecordCannotBeWrittenStaysDenied:
    @pytest.mark.parametrize("case", sorted(DENIED_CASES))
    def test_the_host_gets_the_denial_it_would_have_got(self, tmp_path, case):
        call, answer = DENIED_CASES[case]
        working = _session(tmp_path / "working", [call], answers=answer)
        broken = _session(tmp_path / "broken", [call], fail={0}, answers=answer)
        assert broken.responses[2] == working.responses[2]
        assert _reason(broken.responses[2]) != UNAVAILABLE

    @pytest.mark.parametrize("case", sorted(DENIED_CASES))
    def test_nothing_is_forwarded_one_line_is_written_and_nothing_is_recorded(
        self, tmp_path, case,
    ):
        call, answer = DENIED_CASES[case]
        run = _session(tmp_path, [call], fail={0}, answers=answer)
        assert run.received == []
        assert run.decided == []
        assert len(run.audit_lines) == 1, run.stderr

    def test_a_tool_name_with_a_line_break_adds_no_line_to_stderr(self, tmp_path):
        run = _session(tmp_path, [("x\naudit forged line", {})], fail={0})
        assert len(run.audit_lines) == 1, run.stderr
        assert "forged" not in run.stderr


class TestControlADeniedCallWritesOneRecordAndIsNotForwarded:
    """A control: this holds before the change and after it."""

    @pytest.mark.parametrize("case", sorted(DENIED_CASES))
    def test_one_record_and_no_forward(self, tmp_path, case):
        call, answer = DENIED_CASES[case]
        run = _session(tmp_path, [call], answers=answer)
        assert run.received == []
        assert [d["effect"] for d in run.decided] == ["deny"]


class TestControlTheHubAndPostureTalliesAreUnchanged:
    """A control: the Hub's counters and the posture tally read CALL_DECIDED, whose members
    and meaning for a denial do not change. The numbers below are the ones the code before
    this change gives for the same session."""

    CALLS = [GET, ("files__get_file", {"n": 2}), EMAIL, DELETE, EMAIL]

    def _run(self, tmp_path):
        # The second call is an approval too (the third leg of the trifecta). The last is refused.
        return _session(tmp_path, self.CALLS, answers=["y", "y", "n"])

    def test_the_posture_tally(self, tmp_path):
        self._run(tmp_path)
        stats = compute_posture(tmp_path / "audit.jsonl")
        assert (stats.allow_count, stats.approve_count, stats.deny_count) == (1, 2, 2)

    def test_the_hub_counters(self, tmp_path):
        run = self._run(tmp_path)
        store = FleetStore(":memory:")
        assert process_batch("gate-a", run.records, store).ok
        state = store.get_session_state("gate-a", run.records[0]["session"])
        assert (state["allow_count"], state["approve_count"], state["deny_count"]) == (1, 2, 2)


TOOLS = st.sampled_from(["get_file", "send_email", "delete_all"])


class TestPropertyForAnySequenceOfCallsAndWriteFailures:
    """For any mix of calls and any set of failed writes, a call reaches the upstream only with
    its record already on disk, a failed write forwards nothing, a denial keeps its own reason,
    and the file holds seq 1 to n with an intact chain."""

    @settings(
        max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    @given(calls=st.lists(st.tuples(TOOLS, st.booleans()), min_size=1, max_size=6))
    def test_the_invariants(self, calls):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            named = [(f"files__{tool}", {"n": n}) for n, (tool, _) in enumerate(calls)]
            fail = {n for n, (_, failing) in enumerate(calls) if failing}
            run = _session(root, named, fail=fail)  # every approval is granted

            for arrival in run.received:  # the record came first
                assert _hash_args(arrival["arguments"]) in [
                    d["args_sha256"] for d in arrival["on_disk"]
                ]
            forwarded = {a["arguments"]["n"] for a in run.received}
            for n, (tool, failing) in enumerate(calls):
                response = run.responses[n + 2]
                would_forward = tool != "delete_all"  # an allow, or an approval that was granted
                if would_forward and failing:
                    assert _reason(response) == UNAVAILABLE and n not in forwarded
                elif would_forward:
                    assert "result" in response and n in forwarded
                else:  # a denial keeps its own reason, written or not
                    assert _reason(response) != UNAVAILABLE and n not in forwarded
            assert len(run.decided) == len(calls) - len(fail)
            assert len(run.audit_lines) == len(fail)
            assert [r["seq"] for r in run.records] == list(range(1, len(run.records) + 1))
            assert verify_chain(root / "audit.jsonl").ok
