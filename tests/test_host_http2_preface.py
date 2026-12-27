"""Issue #378: a host that speaks HTTP/2 on the gate's standard input gets one line that says so.

DESIGN.md 3.3, "A host that speaks HTTP/2". The client connection preface of HTTP/2 (RFC 9113,
3.4) is the 24 octets `PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n`, followed by a SETTINGS frame.
If the first line that is not blank is `PRI * HTTP/2.0`, `serve` writes one line to stderr,
nothing to stdout, and exits with status 1. A line that arrives after another line is not the
preface.

Every test starts a real `serve` and feeds its standard input bytes, because the point is what the
standard input of a process does with bytes that are not text. PYTHONIOENCODING picks how that
standard input decodes: `strict` is what a UTF-8 locale gives, `surrogateescape` is what the C
locale gives. The pieces are sent after the gate has written SESSION_START, so they reach a gate
that is already reading, and are not joined in the pipe before it starts.

These tests were committed failing, before the change. On `develop` the gate waits after the
preface and prints a `parse_error` warning for each line, or, with a strict standard input, ends
with a UnicodeDecodeError traceback. The tests of the classes TestALineThatIsNotTheFirstLine... and
TestHostControlsThatDoNotChange pass before and after: they pin what the rule must not catch.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.pin_helpers import CLI

FIXTURES = Path(__file__).parent / "fixtures"
PROBE = FIXTURES / "handshake_probe_server.py"
MANIFEST = FIXTURES / "handshake_probe.cap.yaml"

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
# A SETTINGS frame: its bytes include 0xFF, which is not UTF-8. A client sends it with the preface.
SETTINGS = bytes([0, 0, 12, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100, 0, 4, 0, 0, 0xFF, 0xFF])
INITIALIZE = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n'
TOOLS_LIST = b'{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n'
LINE = (
    "bawbel-gate: this client needs MCP over HTTP/2, which this version of the gate does not "
    "support"
)
ENDS_ITSELF = 8  # seconds the gate has to end after the bytes, when it is meant to end
DECODING = ["strict", "surrogateescape"]


@dataclass
class Result:
    returncode: int | None  # None: still running when the wait ended
    stdout: bytes
    stderr: str
    events: list[str]

    def lines_about_http2(self) -> list[str]:
        return [line for line in self.stderr.splitlines() if "HTTP/2" in line]


def _write_config(tmp_path: Path) -> Path:
    server = {
        "name": "probe", "command": sys.executable,
        "args": [str(PROBE), "strict", str(tmp_path / "probe.log")], "manifest": str(MANIFEST),
    }
    config = tmp_path / "gate.yaml"
    config.write_text(json.dumps({
        "schema": "bawbel/gate-config/v1", "audit_log": str(tmp_path / "audit.jsonl"),
        "servers": [server],
    }), encoding="utf-8")
    return config


def _events(tmp_path: Path) -> list[str]:
    log = tmp_path / "audit.jsonl"
    if not log.exists():
        return []
    return [json.loads(line)["event"] for line in log.read_text(encoding="utf-8").splitlines()]


def _feed(
    tmp_path: Path, chunks: list[tuple[bytes, float]], *, decoding: str = "strict",
    extra: tuple[str, ...] = (), close_stdin: bool = False,
) -> Result:
    """Start `serve`, wait for its SESSION_START, send each chunk and pause after it."""
    config = _write_config(tmp_path)
    env = {**os.environ, "PYTHONIOENCODING": f"utf-8:{decoding}", "HOME": str(tmp_path)}
    with open(tmp_path / "stdout.bin", "wb") as out, open(tmp_path / "stderr.txt", "wb") as err:
        proc = subprocess.Popen(
            [*CLI, "serve", "--config", str(config), *extra], stdin=subprocess.PIPE,
            stdout=out, stderr=err, cwd=tmp_path, env=env,
        )
        try:
            deadline = time.monotonic() + 30
            while "SESSION_START" not in _events(tmp_path):
                assert proc.poll() is None, "the gate ended before it was ready"
                assert time.monotonic() < deadline, "the gate was not ready after 30 seconds"
                time.sleep(0.05)
            for piece, pause in chunks:
                # A gate that has already refused the preface has closed its standard input.
                with contextlib.suppress(OSError):
                    proc.stdin.write(piece)
                    proc.stdin.flush()
                time.sleep(pause)
            if close_stdin:
                with contextlib.suppress(OSError):
                    proc.stdin.close()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=ENDS_ITSELF)
        finally:
            returncode = proc.poll()
            if returncode is None:
                proc.kill()
                proc.wait()
    return Result(
        returncode, (tmp_path / "stdout.bin").read_bytes(),
        (tmp_path / "stderr.txt").read_text(encoding="utf-8", errors="replace"),
        _events(tmp_path),
    )


def _assert_refused(result: Result) -> None:
    assert result.returncode == 1, f"the gate did not end with status 1: {result.returncode}"
    assert result.stdout == b""
    assert result.lines_about_http2() == [LINE], result.stderr
    assert "parse_error" not in result.stderr
    assert "Traceback" not in result.stderr
    assert result.events == ["SESSION_START", "SESSION_END"]


@pytest.mark.parametrize("decoding", DECODING)
class TestAHostThatSpeaksHttp2GetsOneLineAndStatusOne:
    def test_the_preface_alone(self, tmp_path, decoding):
        _assert_refused(_feed(tmp_path, [(PREFACE, 0)], decoding=decoding))

    def test_the_preface_and_a_settings_frame_in_one_write(self, tmp_path, decoding):
        _assert_refused(_feed(tmp_path, [(PREFACE + SETTINGS, 0)], decoding=decoding))

    def test_the_preface_in_pieces_with_the_settings_frame_in_the_last(self, tmp_path, decoding):
        pieces = [(b"PRI * HT", 0.4), (b"TP/2.0\r\n\r\nSM", 0.4), (b"\r\n\r\n" + SETTINGS, 0)]

        _assert_refused(_feed(tmp_path, pieces, decoding=decoding))

    def test_the_first_line_in_pieces_and_nothing_else(self, tmp_path, decoding):
        pieces = [(b"PRI ", 0.3), (b"* HTTP", 0.3), (b"/2.0\r", 0.3), (b"\n", 0)]

        _assert_refused(_feed(tmp_path, pieces, decoding=decoding))

    def test_blank_lines_before_the_preface(self, tmp_path, decoding):
        pieces = [(b"\r\n\n", 0.2), (PREFACE + SETTINGS, 0)]

        _assert_refused(_feed(tmp_path, pieces, decoding=decoding))

    def test_learning_mode_refuses_it_the_same_way(self, tmp_path, decoding):
        _assert_refused(
            _feed(tmp_path, [(PREFACE + SETTINGS, 0)], decoding=decoding, extra=("--learn",))
        )

    @pytest.mark.parametrize("extra, banner", [
        ((), "bawbel-gate: enforcement mode active"),
        (("--learn",),
         "bawbel-gate: learning mode active: enforcing NOTHING, recording everything"),
    ])
    def test_the_refusal_is_the_last_of_three_stderr_lines(
        self, tmp_path, decoding, extra, banner,
    ):
        """The refusal is written after the servers are stopped and the session has ended, so the
        line that names the mode and the `session end` line come before it (DESIGN.md 3.3)."""
        result = _feed(tmp_path, [(PREFACE + SETTINGS, 0)], decoding=decoding, extra=extra)

        lines = result.stderr.splitlines()
        assert len(lines) == 3, result.stderr
        assert lines[0] == banner
        assert lines[1].startswith("bawbel-gate: session end -- chain head sha256:")
        assert lines[2] == LINE


@pytest.mark.parametrize("decoding", DECODING)
class TestALineThatIsNotTheFirstLineIsNotThePreface:
    def test_the_preface_after_a_normal_first_message_is_a_line_that_is_not_json(
        self, tmp_path, decoding,
    ):
        result = _feed(
            tmp_path, [(INITIALIZE, 0.3), (PREFACE, 0.3), (TOOLS_LIST, 0.3)],
            decoding=decoding, close_stdin=True,
        )

        assert result.returncode == 0, result.stderr
        assert result.lines_about_http2() == []
        assert result.stderr.count("parse_error") == 2, "the two lines of the preface, not blank"
        answered = [json.loads(line)["id"] for line in result.stdout.decode().splitlines()]
        assert answered == [1, 2], "the gate went on reading after the line that is not JSON"
        assert result.events[-1] == "SESSION_END"

    def test_a_first_line_that_only_starts_like_the_preface(self, tmp_path, decoding):
        result = _feed(
            tmp_path, [(b"PRI * HTTP/2.0 and more\r\n", 0.2), (INITIALIZE, 0.2)],
            decoding=decoding, close_stdin=True,
        )

        assert result.returncode == 0, result.stderr
        assert result.lines_about_http2() == []
        assert [json.loads(line)["id"] for line in result.stdout.decode().splitlines()] == [1]


@pytest.mark.parametrize("decoding", DECODING)
class TestHostControlsThatDoNotChange:
    def test_a_normal_session_is_answered(self, tmp_path, decoding):
        result = _feed(
            tmp_path, [(INITIALIZE, 0.2), (TOOLS_LIST, 0.2)], decoding=decoding, close_stdin=True,
        )

        assert result.returncode == 0, result.stderr
        assert [json.loads(line)["id"] for line in result.stdout.decode().splitlines()] == [1, 2]
        assert result.lines_about_http2() == []

    def test_blank_lines_before_the_first_message_are_skipped(self, tmp_path, decoding):
        result = _feed(tmp_path, [(b"\n\r\n", 0.1), (INITIALIZE, 0.2)], decoding=decoding,
                       close_stdin=True)

        assert result.returncode == 0, result.stderr
        assert [json.loads(line)["id"] for line in result.stdout.decode().splitlines()] == [1]


class TestTheHostReaderAsALibraryCall:
    def test_run_enforce_raises_for_a_host_that_speaks_http2(self, tmp_path):
        from bawbel_gate.mux import transport
        from bawbel_gate.mux.config import GateConfig, ServerConfig
        from bawbel_gate.mux.proxy import run_enforce

        cfg = GateConfig(
            audit_log=tmp_path / "audit.jsonl",
            servers=[ServerConfig(
                name="probe", command=sys.executable,
                args=[str(PROBE), "strict", str(tmp_path / "probe.log")], manifest=MANIFEST,
            )],
        )
        host_in = io.StringIO(PREFACE.decode("latin-1"))

        with pytest.raises(transport.HostSpeaksHttp2):
            run_enforce(cfg, host_in=host_in, host_out=io.StringIO())
