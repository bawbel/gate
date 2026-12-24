"""Stdio MCP transport: read/write newline-delimited JSON-RPC over stdin/stdout.

Each message is a single JSON object terminated by a newline (\\n).
The gate uses this both to talk to the host (downstream) and to upstream
MCP servers it spawns as subprocesses.
"""

from __future__ import annotations

import json
import subprocess  # nosec B404 # noqa: S404
import sys
from typing import IO, Any, Iterator

from bawbel_gate._const import REASON_PARSE_ERROR
from bawbel_gate._types import JsonRpcMessage


# Why a line of valid text could not be read as JSON (DESIGN.md 3.3, "An upstream that fails").
TOO_DEEP = "too_deep"
TOO_MANY_DIGITS = "too_many_digits"


class UnreadableMessage(Exception):
    """A line that json cannot read for a reason other than its syntax. Holds the reason only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def read_messages(stream: IO[str]) -> Iterator[JsonRpcMessage]:
    """Yield decoded JSON-RPC messages from a line-delimited stream.

    Lines that are not valid JSON are skipped with a stderr warning. A line that is valid text
    and cannot be read because it is nested too deeply, or holds a number with too many digits,
    raises UnreadableMessage. EOF terminates the iterator.
    """
    for raw in stream:
        raw = raw.strip()
        if not raw:
            continue
        try:
            message = json.loads(raw)
        except json.JSONDecodeError as exc:
            warn(f"{REASON_PARSE_ERROR}: {exc}")
            continue
        except RecursionError:
            raise UnreadableMessage(TOO_DEEP) from None
        except ValueError:
            # The only other ValueError json.loads raises is the limit on the digits of an integer.
            raise UnreadableMessage(TOO_MANY_DIGITS) from None
        yield message


def write_message(stream: IO[str], message: JsonRpcMessage) -> None:
    """Write a single JSON-RPC message to stream, terminated by newline.

    A message that the stream cannot encode, for example a string with a lone surrogate (the
    escape \\ud800 is valid JSON and has no UTF-8 form), is written with every non-ASCII
    character as an escape. Any other message is written as it is (DESIGN.md 3.3).
    """
    text = json.dumps(message, separators=(",", ":"), ensure_ascii=False)
    if not text.isascii() and not _encodes(text, stream):
        text = json.dumps(message, separators=(",", ":"))
    stream.write(text + "\n")
    stream.flush()


def _encodes(text: str, stream: IO[str]) -> bool:
    try:
        text.encode(getattr(stream, "encoding", None) or "utf-8")
    except UnicodeEncodeError:
        return False
    return True


def deny_response(
    request_id: Any, code: int, message: str, data: dict[str, Any] | None = None
) -> JsonRpcMessage:
    """Build a JSON-RPC error response."""
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def spawn_server(command: str, args: list[str], env: dict[str, str]) -> subprocess.Popen:
    """Spawn an upstream MCP server subprocess with stdio transport.

    `env` is the whole environment the child gets (DESIGN.md 3.4, mux/environment.py). It is
    required: there is no way to start an upstream that inherits the gate's environment.
    """
    return subprocess.Popen(  # nosec B603 # noqa: S603 -- command + args come from operator-controlled gate.yaml, not user input
        [command, *args],
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )


def warn(msg: str) -> None:
    """Write an operator warning to stderr. Never to stdout, the JSON-RPC channel."""
    print(f"bawbel-gate: warning: {msg}", file=sys.stderr, flush=True)
