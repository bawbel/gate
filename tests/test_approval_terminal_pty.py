"""Issue #408: the approval prompt on a terminal, on a pseudo-terminal (DESIGN.md 7.5).

When standard input is a terminal, nothing changes for the person at it: the prompt is written to
standard error, `y` grants, `n` denies with `approval_denied`, and no answer within
`approval.timeout_seconds` denies with `approval_timeout`. The answer is read from the same buffer
as the messages of the host, so the lines sent after the answer are answered.

Each test starts the real `serve` command with a pseudo-terminal as standard input, sends the
messages as lines typed on it, waits for the prompt on standard error, and answers it. The
standard library has a pseudo-terminal on POSIX only, so these tests are skipped on Windows. A
Windows console is not covered by any test.

These tests were committed with the change, not failing before it: on a terminal the old and the
new code behave the same. They pin what must not change.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from pathlib import Path

import pytest

from bawbel_gate._const import JSONRPC_DENY_CODE
from tests.pin_helpers import CLI
from tests.test_approval_without_terminal import FIRST, REST, _gate_yaml, _lines

termios = pytest.importorskip("termios", reason="a pseudo-terminal needs POSIX")
pty = pytest.importorskip("pty", reason="a pseudo-terminal needs POSIX")

PROMPT = b"Grant? [y/N]:"
WAIT = 30.0  # the longest a test waits for anything


class _OnATerminal:
    """The real `serve` with a pseudo-terminal as standard input."""

    def __init__(self, tmp_path: Path) -> None:
        master, slave = pty.openpty()
        attributes = termios.tcgetattr(slave)
        attributes[3] &= ~termios.ECHO  # what the gate reads is not written back to the test
        termios.tcsetattr(slave, termios.TCSANOW, attributes)
        self.master = master
        self.out = bytearray()
        self.err = bytearray()
        self.proc = subprocess.Popen(
            [*CLI, "serve", "-c", str(_gate_yaml(tmp_path))], stdin=slave,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=tmp_path,
        )
        os.close(slave)
        for stream, sink in ((self.proc.stdout, self.out), (self.proc.stderr, self.err)):
            threading.Thread(target=self._drain, args=(stream, sink), daemon=True).start()

    @staticmethod
    def _drain(stream, sink: bytearray) -> None:
        for chunk in iter(lambda: stream.read1(4096), b""):
            sink.extend(chunk)

    def type(self, text: str) -> None:
        os.write(self.master, text.encode("utf-8"))

    def wait_until(self, condition, what: str) -> None:
        deadline = time.monotonic() + WAIT
        while not condition():
            if time.monotonic() > deadline:
                raise AssertionError(f"waited {WAIT:.0f} s for {what}; stderr {bytes(self.err)!r}")
            time.sleep(0.05)

    def wait_for_the_prompt(self) -> None:
        self.wait_until(lambda: PROMPT in self.err, "the approval prompt")

    def answers(self) -> dict:
        lines = bytes(self.out).decode("utf-8").splitlines()
        return {m["id"]: m for m in (json.loads(line) for line in lines if line.startswith("{"))}

    def wait_for_answers(self, *ids: int) -> dict:
        self.wait_until(lambda: set(ids) <= set(self.answers()), f"answers to {ids}")
        return self.answers()

    def end(self) -> None:
        """End of input twice: a reader that is still waiting for an answer takes the first.

        When the gate has ended after the first, writing again to the terminal fails on macOS
        (Input/output error, the other end is closed) and is not an error of the test."""
        try:
            for _ in range(2):
                try:
                    os.write(self.master, b"\x04")
                except OSError:
                    break
                time.sleep(0.3)
            self.proc.wait(timeout=WAIT)
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait()
            os.close(self.master)


@pytest.fixture
def terminal(tmp_path):
    session = _OnATerminal(tmp_path)
    yield session
    session.end()


def _record(tmp_path: Path) -> dict:
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    (record,) = [r for r in map(json.loads, lines)
                 if r["event"] == "CALL_DECIDED" and r["tool"] == "send_email"]
    return record


def test_y_on_a_terminal_grants_the_call_and_the_lines_after_it_are_answered(terminal, tmp_path):
    terminal.type(_lines(*FIRST))
    terminal.wait_for_the_prompt()
    terminal.type("y\n")
    terminal.type(_lines(*REST))
    answers = terminal.wait_for_answers(1, 2, 3, 4, 5, 6)
    assert "result" in answers[3], answers[3]
    assert _record(tmp_path)["effect"] == "approve"


def test_n_on_a_terminal_denies_the_call_and_the_lines_after_it_are_answered(terminal, tmp_path):
    terminal.type(_lines(*FIRST))
    terminal.wait_for_the_prompt()
    terminal.type("n\n")
    terminal.type(_lines(*REST))
    answers = terminal.wait_for_answers(1, 2, 3, 4, 5, 6)
    assert answers[3]["error"]["code"] == JSONRPC_DENY_CODE
    assert answers[3]["error"]["data"]["reason"] == "approval_denied"
    record = _record(tmp_path)
    assert (record["effect"], record["reason"]) == ("deny", "approval_denied")
    assert b"denied by operator" in terminal.err


def test_no_answer_on_a_terminal_denies_with_the_timeout_reason(terminal, tmp_path):
    terminal.type(_lines(*FIRST))
    terminal.wait_for_the_prompt()
    began = time.monotonic()
    answers = terminal.wait_for_answers(3)
    assert time.monotonic() - began >= 4, "denied before the timeout of 5 s"
    assert answers[3]["error"]["data"]["reason"] == "approval_timeout"
    record = _record(tmp_path)
    assert (record["effect"], record["reason"]) == ("deny", "approval_timeout")
    assert b"approval timeout" in terminal.err


def test_the_prompt_is_written_to_standard_error_and_not_to_standard_output(terminal):
    terminal.type(_lines(*FIRST))
    terminal.wait_for_the_prompt()
    terminal.type("n\n")
    terminal.wait_for_answers(1, 2, 3)
    assert b"APPROVAL REQUIRED" in terminal.err
    assert b"APPROVAL REQUIRED" not in terminal.out
