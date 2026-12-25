"""Stdlib-only stdio upstream that fails in one chosen way, for tests/test_mux_upstream_failure.py.

    python flaky_upstream_server.py MODE [START_LOG]

START_LOG, when given, receives one line each time the process starts, so a test can count starts.

Every mode that does not name a failure behaves like a working server with one tool, `echo`.
The failures are the ways a real upstream goes wrong (DESIGN.md 3.3, "An upstream that fails"):

  exit_at_start            exits at once, before it reads anything
  exit_on_initialize       reads `initialize` and exits without answering
  exit_on_tools_list       answers the handshake, reads `tools/list` and exits without answering
  noise_then_exit          answers `initialize` with a line that is not JSON and exits
  binary_then_exit         answers `initialize` with bytes that are not text and exits
  close_stdout_on_initialize  reads `initialize`, closes its output and stays up for HOLD_SECONDS
                           (the gate reads end of file while the process is still running)
  tools_list_not_a_list    answers `tools/list` with a result that has no list of tools
  exit_on_call             works until the first `tools/call`, which it reads and exits on
  close_stdout_on_call     works until the first `tools/call`, then closes its output and stays up
                           for HOLD_SECONDS
  close_stdin_before_call  works until `tools/list` is answered, then closes its standard input
                           (the gate's next write is a broken pipe) and stays up for HOLD_SECONDS
  noise_on_call_then_exit  answers the first `tools/call` with a line that is not JSON, and exits
  binary_on_call_then_exit answers the first `tools/call` with bytes that are not text, and exits
  deep_on_initialize       answers `initialize` with a result nested 200,000 levels deep
  deep_on_tools_list       answers `tools/list` with a result nested 200,000 levels deep
  deep_on_call             answers the first `tools/call` with a result nested 200,000 levels deep
  number_on_call           answers the first `tools/call` with an integer of 5,000 digits
  surrogate_on_tools_list  answers `tools/list` with a description that is a lone surrogate
                           (`"\\ud800"`, which is valid JSON and not text)
  surrogate_on_call        answers every `tools/call` with a result text that is a lone surrogate
  works                    no failure

Nothing the server writes names a secret. NOISE is a marker the tests look for in the gate's
output: the gate must not repeat what an upstream wrote (DESIGN.md 3.3).
"""

from __future__ import annotations

import json
import os
import sys
import time

NOISE = "UPSTREAM-NOISE-MUST-NOT-REACH-THE-HOST"
EXIT_STATUS = 3
# Bytes that do not decode as UTF-8, nor as cp1252, which is the encoding of a pipe on Windows. The
# gate reads an upstream with the locale's encoding, and 0xFF, 0xFE and 0xFD alone are valid cp1252.
NOT_TEXT = b"\x81\xff\xfe\xfd"
DEEP = "[" * 200_000 + "]" * 200_000  # Python's json cannot parse this: RecursionError
DIGITS = "9" * 5_000  # more digits than int() converts from a string: ValueError
HOLD_SECONDS = 2.0  # longer than the gate waits to see whether a process has exited
TOOLS = [{"name": "echo", "description": "Return the text.", "inputSchema": {"type": "object"}}]


def main() -> None:
    mode = sys.argv[1]
    if len(sys.argv) > 2:
        with open(sys.argv[2], "a", encoding="utf-8") as log:
            log.write("started\n")
    if mode == "exit_at_start":
        sys.exit(EXIT_STATUS)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        message = json.loads(line)
        method, request_id = message.get("method"), message.get("id")

        if method == "initialize":
            if mode == "exit_on_initialize":
                sys.exit(EXIT_STATUS)
            if mode == "close_stdout_on_initialize":
                _close_output_and_wait()
            if mode == "deep_on_initialize":
                _write_text(_line(request_id, '"result":%s' % DEEP))
                continue
            if mode == "noise_then_exit":
                _write_text(NOISE + "\n")
                sys.exit(EXIT_STATUS)
            if mode == "binary_then_exit":
                _write_bytes(NOT_TEXT + b" " + NOISE.encode() + b"\n")
                sys.exit(EXIT_STATUS)
            _send({
                "jsonrpc": "2.0", "id": request_id,
                "result": {
                    "protocolVersion": message["params"]["protocolVersion"],
                    "serverInfo": {"name": "flaky", "version": "0.0.1"},
                    "capabilities": {"tools": {}},
                },
            })
        elif method == "tools/list":
            if mode == "exit_on_tools_list":
                sys.exit(EXIT_STATUS)
            if mode == "deep_on_tools_list":
                _write_text(_line(request_id, '"result":{"tools":%s}' % DEEP))
            elif mode == "surrogate_on_tools_list":
                tool = dict(TOOLS[0], description="\ud800")
                _send({"jsonrpc": "2.0", "id": request_id, "result": {"tools": [tool]}})
            elif mode == "tools_list_not_a_list":
                _send({"jsonrpc": "2.0", "id": request_id, "result": {"tools": NOISE}})
            elif mode == "close_stdin_before_call":
                os.close(sys.stdin.fileno())
                _send({"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}})
                _wait_then_exit()
            else:
                _send({"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            if mode == "exit_on_call":
                sys.exit(EXIT_STATUS)
            if mode == "close_stdout_on_call":
                _close_output_and_wait()
            if mode == "deep_on_call":
                _write_text(_line(request_id, '"result":{"content":%s}' % DEEP))
                continue
            if mode == "number_on_call":
                _write_text(_line(request_id, '"result":{"content":[],"n":%s}' % DIGITS))
                continue
            if mode == "surrogate_on_call":
                _send({"jsonrpc": "2.0", "id": request_id,
                       "result": {"content": [{"type": "text", "text": "\ud800"}]}})
                continue
            if mode == "noise_on_call_then_exit":
                _write_text(NOISE + "\n")
                sys.exit(EXIT_STATUS)
            if mode == "binary_on_call_then_exit":
                _write_bytes(NOT_TEXT + b" " + NOISE.encode() + b"\n")
                sys.exit(EXIT_STATUS)
            text = message.get("params", {}).get("arguments", {}).get("text", "")
            _send({"jsonrpc": "2.0", "id": request_id,
                   "result": {"content": [{"type": "text", "text": text}]}})


def _close_output_and_wait() -> None:
    os.close(sys.stdout.fileno())
    _wait_then_exit()


def _wait_then_exit() -> None:
    """Stay up for HOLD_SECONDS, then end without flushing a closed stream (it prints to stderr)."""
    time.sleep(HOLD_SECONDS)
    os._exit(0)


def _line(request_id: int, member: str) -> str:
    """A response written by hand: json.dumps cannot write what these modes need."""
    return '{"jsonrpc":"2.0","id":%d,%s}\n' % (request_id, member)


def _send(message: dict) -> None:
    _write_text(json.dumps(message, separators=(",", ":")) + "\n")


def _write_text(text: str) -> None:
    sys.stdout.write(text)
    sys.stdout.flush()


def _write_bytes(data: bytes) -> None:
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
