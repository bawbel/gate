"""Stdio MCP transport: read/write newline-delimited JSON-RPC over stdin/stdout.

Each message is a single JSON object terminated by a newline (\\n).
The gate uses this both to talk to the host (downstream) and to upstream
MCP servers it spawns as subprocesses.
"""

from __future__ import annotations

import json
import subprocess  # nosec B404 # noqa: S404
import sys
from typing import IO, Any, Iterable, Iterator

from bawbel_gate._const import REASON_PARSE_ERROR
from bawbel_gate._types import JsonRpcMessage


# The first line of the HTTP/2 client connection preface (RFC 9113, 3.4).
HTTP2_PREFACE_LINE = "PRI * HTTP/2.0"

# Why a line of valid text could not be read as JSON (DESIGN.md 3.3, "An upstream that fails").
TOO_DEEP = "too_deep"
TOO_MANY_DIGITS = "too_many_digits"

_SKIP: Any = object()


class HostSpeaksHttp2(Exception):
    """The host opened with the HTTP/2 connection preface (DESIGN.md 3.3)."""


class UnreadableMessage(Exception):
    """A line that json cannot read for a reason other than its syntax. Holds the reason only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _parse(line: str) -> Any:
    """One stripped, non-empty line as a message. A line that is not JSON is warned about and
    comes back as _SKIP. A line that is valid text and cannot be read raises UnreadableMessage."""
    try:
        return json.loads(line)
    except json.JSONDecodeError as exc:
        warn(f"{REASON_PARSE_ERROR}: {exc}")
        return _SKIP
    except RecursionError:
        raise UnreadableMessage(TOO_DEEP) from None
    except ValueError:
        # The only other ValueError json.loads raises is the limit on the digits of an integer.
        raise UnreadableMessage(TOO_MANY_DIGITS) from None


def read_messages(stream: Iterable[str]) -> Iterator[JsonRpcMessage]:
    """Yield decoded JSON-RPC messages from a line-delimited stream.

    Lines that are not valid JSON are skipped with a stderr warning. A line that is valid text
    and cannot be read because it is nested too deeply, or holds a number with too many digits,
    raises UnreadableMessage. EOF terminates the iterator.
    """
    for raw in stream:
        line = raw.strip()
        if not line:
            continue
        message = _parse(line)
        if message is not _SKIP:
            yield message


# What the gate says when it drops a line from the host (DESIGN.md 3.3, "A host that sends what the
# gate cannot use"). None of them repeats a byte of the line.
HOST_LINE_DROPPED = {
    TOO_DEEP: "dropped a line from the host: it is nested too deeply to read",
    TOO_MANY_DIGITS: "dropped a line from the host: it holds a number with too many digits to read",
    "not_text": "dropped a line from the host: it is not text (not valid UTF-8)",
}
HOST_NOT_AN_OBJECT = "dropped a message from the host: it is not a JSON object"
HOST_CALL_WITHOUT_ID = "dropped a message from the host: a tools/call has no id"
_BLANK = b" \t\r\n"  # JSON's own whitespace


def _host_lines(stream: IO[str]) -> Iterator[bytes]:
    """The lines of the host as bytes, split at a newline and nowhere else.

    A stream with a binary layer is read from it, so the locale's codec and the platform's
    translation of line ends do not apply. A stream without one (a StringIO in a test) is encoded.
    """
    binary = getattr(stream, "buffer", None)
    if binary is not None:
        yield from iter(binary.readline, b"")
        return
    for text in stream:
        yield text.encode("utf-8", "surrogatepass")


def read_host_messages(stream: IO[str]) -> Iterator[JsonRpcMessage]:
    """The messages of the host. Raises HostSpeaksHttp2 if its first line is the HTTP/2 preface.

    Each line is decoded as UTF-8 whatever the locale. A line that cannot be read, and a message
    that is not a JSON object, is dropped with one warning that says why (DESIGN.md 3.3). A line is
    blank when it holds only space, tab and carriage return.
    """
    first = True
    for raw in _host_lines(stream):
        line = raw.strip(_BLANK)
        if not line:
            continue
        if first and line == HTTP2_PREFACE_LINE.encode("ascii"):
            raise HostSpeaksHttp2
        first = False
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError:
            warn(HOST_LINE_DROPPED["not_text"])
            continue
        try:
            message = _parse(text)
        except UnreadableMessage as exc:
            warn(HOST_LINE_DROPPED[exc.reason])
            continue
        if message is _SKIP:
            continue
        if not isinstance(message, dict):
            warn(HOST_NOT_AN_OBJECT)
            continue
        yield message


def use_utf8(stream: IO[str]) -> None:
    """Make a text stream write UTF-8. MCP requires it; the codec of the process may not be."""
    reconfigure = getattr(stream, "reconfigure", None)
    if reconfigure is not None:
        reconfigure(encoding="utf-8")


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
        encoding="utf-8",  # MCP requires UTF-8; the codec of this process may not be
        bufsize=1,
    )


def warn(msg: str) -> None:
    """Write an operator warning to stderr. Never to stdout, the JSON-RPC channel.

    A process that has no file descriptor 2 has `sys.stderr` set to None, and `print` given
    `file=None` writes to stdout. The warning is dropped then: there is nowhere to write it.
    """
    if sys.stderr is None:
        return
    print(f"bawbel-gate: warning: {msg}", file=sys.stderr, flush=True)
