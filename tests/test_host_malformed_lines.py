"""A line from the host that the gate cannot use does not end the gate (#389).

The host is the one party the gate cannot refuse to talk to. A line that is not an object, a
`tools/call` whose params are not what MCP says, a line nested too deeply or not text: each used to
end `serve` with a traceback, and with it every server. Nothing was forwarded, so the gate failed
closed, but a host that sent one odd line lost every tool.

DESIGN.md 3.3, "A host that sends what the gate cannot use":

  * A line that cannot be read (not UTF-8, nested too deeply, a number with too many digits) is
    dropped with one stderr line that says why. There is no message, so there is no id to answer.
  * A message that is JSON and not an object is dropped with one stderr line.
  * A `tools/call` whose params, name or arguments are not what MCP says, or that holds a string
    that is not text (a lone surrogate), or whose arguments are too deeply nested for the gate to
    inspect, is answered with -32602, reason `invalid_params`. It is recorded as a denial and
    nothing is forwarded.
  * The host's lines are read as bytes, split at a newline and nowhere else, and decoded as UTF-8
    whatever the locale. The gate writes UTF-8 to the host and to every server.

Every test starts a real `serve`, sends `initialize`, `tools/list`, the odd input and then one
ordinary call (id 4), and checks that the ordinary call is answered and was the only call the
server received. The manifest has a condition and an argument guard, because both read the
arguments. These tests were committed failing, before the change. Some pass before and after, and
pin what must not change: the whole class TestWhatIsAnsweredTodayIsStillAnswered, the lone carriage
return (on Linux and macOS: the text layer of Windows ended a line at it), and a first line of
U+00A0, U+001C, U+0085 or NUL, which the first-line reader of #378 already reads as bytes.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.pin_helpers import CLI

FIXTURES = Path(__file__).parent / "fixtures"
PROBE = FIXTURES / "handshake_probe_server.py"
UTF8_ECHO = FIXTURES / "utf8_echo_server.py"
MANIFEST = FIXTURES / "handshake_probe_guarded.cap.yaml"

DEEP = 200_000
ALIVE = "alive"
ALIVE_FORWARDED = {"name": "echo", "arguments": {"text": ALIVE}}
ALIVE_DECIDED = ("allow", "resolved", "probe", "echo")
DECODINGS = ["strict", "surrogateescape"]

WARNING = "bawbel-gate: warning: "
DROPPED_DEEP = WARNING + "dropped a line from the host: it is nested too deeply to read"
DROPPED_DIGITS = (
    WARNING + "dropped a line from the host: it holds a number with too many digits to read"
)
DROPPED_NOT_TEXT = WARNING + "dropped a line from the host: it is not text (not valid UTF-8)"
DROPPED_NOT_OBJECT = WARNING + "dropped a message from the host: it is not a JSON object"
DROPPED_NO_ID = WARNING + "dropped a message from the host: a tools/call has no id"
PARSE_ERROR = WARNING + "parse_error: "
INVALID_PARAMS = -32602


def _line(**fields) -> bytes:
    return json.dumps({"jsonrpc": "2.0", **fields}).encode("utf-8")


def _call(request_id, arguments: str = '{"text":"x"}', name: str = '"probe__echo"') -> bytes:
    """A tools/call whose `name` and `arguments` are given as JSON text, so they can be wrong."""
    return (
        '{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":%s,"arguments":%s}}'
        % (json.dumps(request_id), name, arguments)
    ).encode("utf-8")


def _raw(text: str) -> bytes:
    return text.encode("utf-8")


@dataclass
class Result:
    returncode: int
    stdout: bytes
    stderr: str
    forwarded: list[dict]   # the params of every tools/call the server received
    decided: list[tuple]    # (effect, reason, server, tool) of every CALL_DECIDED record

    def messages(self) -> list[dict]:
        # Split at "\n" only: a line of output can hold U+2028, which str.splitlines() splits at.
        lines = [line for line in self.stdout.decode("utf-8").split("\n") if line]
        return [json.loads(line) for line in lines]

    def answer(self, request_id) -> dict | None:
        return next(
            (m for m in self.messages() if m.get("id") == request_id and "method" not in m), None,
        )

    def warnings(self) -> list[str]:
        return [line for line in self.stderr.splitlines() if line.startswith(WARNING)]


def _write_config(tmp_path: Path, server_args: list[str]) -> Path:
    config = tmp_path / "gate.yaml"
    config.write_text(json.dumps({
        "schema": "bawbel/gate-config/v1", "audit_log": str(tmp_path / "audit.jsonl"),
        "servers": [{"name": "probe", "command": sys.executable, "args": server_args,
                     "manifest": str(MANIFEST)}],
    }), encoding="utf-8")
    return config


def _serve(
    tmp_path: Path, lines: list[bytes], *, before: list[bytes] | None = None, learn: bool = False,
    decoding: str = "strict", env: dict[str, str] | None = None, server: str = "probe",
    ordinary: bytes | None = None,
) -> Result:
    """Run `serve`: `before`, initialize, tools/list, `lines`, then an ordinary call with id 4."""
    log = tmp_path / "server.log"
    args = [str(PROBE), "strict", str(log)] if server == "probe" else [str(UTF8_ECHO), str(log)]
    config = _write_config(tmp_path, args)
    messages = [
        *(before or []),
        _line(id=1, method="initialize", params={}),
        _line(id=2, method="tools/list", params={}),
        *lines,
        ordinary or _call(4, '{"text":"%s"}' % ALIVE),
    ]
    stdin = b"".join(message + b"\n" for message in messages)
    environment = {**os.environ, "PYTHONIOENCODING": f"utf-8:{decoding}", "HOME": str(tmp_path),
                   **(env or {})}
    done = subprocess.run(
        [*CLI, "serve", "--config", str(config), *(["--learn"] if learn else [])],
        input=stdin, capture_output=True, cwd=tmp_path, env=environment, timeout=120,
    )
    forwarded = []
    if log.exists():
        for entry in log.read_text(encoding="ascii").splitlines():
            record = json.loads(entry)
            if "recv" in record:  # the probe server logs every message it receives
                if record["recv"].get("method") == "tools/call":
                    forwarded.append(record["recv"]["params"])
            elif "text" in record:  # the UTF-8 server logs the text of every call
                forwarded.append({"name": "echo", "arguments": {"text": record["text"]}})
    decided = []
    audit = tmp_path / "audit.jsonl"
    if audit.exists():
        for entry in audit.read_text(encoding="utf-8").splitlines():
            record = json.loads(entry)
            if record["event"] == "CALL_DECIDED":
                decided.append(
                    (record["effect"], record["reason"], record["server"], record["tool"])
                )
    stderr = done.stderr.decode("utf-8", "replace")
    return Result(done.returncode, done.stdout, stderr, forwarded, decided)


def _survived(result: Result, *, forwarded_only_alive: bool = True) -> None:
    """The gate ended normally and answered the ordinary call, which the server received."""
    assert result.returncode == 0, result.stderr[-600:]
    assert "Traceback" not in result.stderr, result.stderr[-600:]
    answer = result.answer(4)
    assert answer is not None, result.stdout[-400:]
    assert answer["result"]["content"][0]["text"] == ALIVE, answer
    if forwarded_only_alive:
        assert result.forwarded == [ALIVE_FORWARDED], result.forwarded


MODES = [pytest.param(False, id="enforcement"), pytest.param(True, id="learning")]


# --------------------------------------------------------------------------------------------
# A line that cannot be read is dropped, with a line that says why
# --------------------------------------------------------------------------------------------

DEEP_ARRAY = b"[" * DEEP + b"]" * DEEP
UNREADABLE_DEEP = {
    "the whole line": DEEP_ARRAY,
    "params": b'{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"x":' + DEEP_ARRAY + b"}}",
    "method": b'{"jsonrpc":"2.0","id":3,"method":' + DEEP_ARRAY + b"}",
    "the arguments of a call": _call(3, '{"text":"x","a":' + DEEP_ARRAY.decode() + "}"),
}
UNREADABLE_DIGITS = {
    "id": b'{"jsonrpc":"2.0","id":' + b"9" * 5000 + b',"method":"tools/list"}',
    "the arguments of a call": _call(3, '{"text":"x","a":' + "9" * 5000 + "}"),
}


@pytest.mark.parametrize("learn", MODES)
class TestALineThatCannotBeReadIsDroppedWithALineThatSaysWhy:
    @pytest.mark.parametrize("line", UNREADABLE_DEEP.values(), ids=UNREADABLE_DEEP.keys())
    def test_json_nested_too_deeply(self, tmp_path, learn, line):
        result = _serve(tmp_path, [line], learn=learn)

        _survived(result)
        assert result.warnings() == [DROPPED_DEEP]
        assert result.answer(3) is None, "no message was read, so there is no id to answer"
        assert result.decided == [ALIVE_DECIDED]

    @pytest.mark.parametrize("line", UNREADABLE_DIGITS.values(), ids=UNREADABLE_DIGITS.keys())
    def test_a_number_with_too_many_digits(self, tmp_path, learn, line):
        result = _serve(tmp_path, [line], learn=learn)

        _survived(result)
        assert result.warnings() == [DROPPED_DIGITS]
        assert result.decided == [ALIVE_DECIDED]

    @pytest.mark.parametrize("decoding", DECODINGS)
    @pytest.mark.parametrize("line", [
        pytest.param(b'\xff\xfe{"jsonrpc":"2.0","id":3,"method":"tools/list"}',
                     id="before the JSON"),
        pytest.param(_raw('{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":'
                          '"probe__echo","arguments":{"text":"') + b'\xff"}}}', id="in a string"),
        pytest.param(b'{"jsonrpc":"2.0","id":3,"method":"tools/list"}\xc3', id="a cut sequence"),
    ])
    def test_bytes_that_are_not_utf8(self, tmp_path, learn, decoding, line):
        result = _serve(tmp_path, [line], learn=learn, decoding=decoding)

        _survived(result)
        assert result.warnings() == [DROPPED_NOT_TEXT]
        assert result.answer(3) is None
        assert result.decided == [ALIVE_DECIDED]

    @pytest.mark.parametrize("decoding", DECODINGS)
    def test_bytes_that_are_not_utf8_as_the_first_line(self, tmp_path, learn, decoding):
        result = _serve(tmp_path, [], before=[b"\xff\xfe\x80"], learn=learn, decoding=decoding)

        _survived(result)
        assert result.warnings() == [DROPPED_NOT_TEXT]


# --------------------------------------------------------------------------------------------
# JSON that is not an object is dropped, with a line
# --------------------------------------------------------------------------------------------

NOT_AN_OBJECT = {
    "an array": b"[1]", "an empty array": b"[]", "a string": b'"x"', "a number": b"5",
    "null": b"null", "true": b"true",
    "a batch": b'[{"jsonrpc":"2.0","id":3,"method":"tools/list"}]',
}


@pytest.mark.parametrize("learn", MODES)
class TestJsonThatIsNotAnObjectIsDroppedWithALine:
    @pytest.mark.parametrize("line", NOT_AN_OBJECT.values(), ids=NOT_AN_OBJECT.keys())
    def test_it_is_dropped_and_the_next_call_is_answered(self, tmp_path, learn, line):
        result = _serve(tmp_path, [line], learn=learn)

        _survived(result)
        assert result.warnings() == [DROPPED_NOT_OBJECT]
        assert result.answer(3) is None, "a batch is not answered either: MCP has no batches"
        assert result.decided == [ALIVE_DECIDED]


# --------------------------------------------------------------------------------------------
# A tools/call that is not what MCP says is refused with -32602 and recorded
# --------------------------------------------------------------------------------------------

PARAMS = '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":%s}'
SURROGATE = "\\ud800"  # six characters of JSON: valid JSON, and not text
NO_ID_CALL = '{"jsonrpc":"2.0","method":"tools/call","params":%s}'
INVALID_CALLS = {
    # (line, server, tool the record names)
    "params is a list": (_raw(PARAMS % "[1]"), "", ""),
    "params is a string": (_raw(PARAMS % '"x"'), "", ""),
    "params is a number": (_raw(PARAMS % "5"), "", ""),
    "params is null": (_raw(PARAMS % "null"), "", ""),
    "params is true": (_raw(PARAMS % "true"), "", ""),
    "name is null": (_raw(PARAMS % '{"name":null}'), "", ""),
    "name is a number": (_raw(PARAMS % '{"name":5}'), "", ""),
    "name is a list": (_raw(PARAMS % '{"name":[]}'), "", ""),
    "name is an object": (_raw(PARAMS % '{"name":{}}'), "", ""),
    "name is true": (_raw(PARAMS % '{"name":true}'), "", ""),
    "name holds a lone surrogate": (_call(3, name='"probe__' + SURROGATE + '"'), "", ""),
    "arguments is null": (_call(3, "null"), "probe", "echo"),
    "arguments is a list": (_call(3, "[1]"), "probe", "echo"),
    "arguments is a string": (_call(3, '"x"'), "probe", "echo"),
    "arguments is a number": (_call(3, "5"), "probe", "echo"),
    "arguments is true": (_call(3, "true"), "probe", "echo"),
    "an argument value holds a lone surrogate": (
        _call(3, '{"text":"' + SURROGATE + '"}'), "probe", "echo"),
    "an argument name holds a lone surrogate": (
        _call(3, '{"text":"x","' + SURROGATE + '":1}'), "probe", "echo"),
    "a nested value holds a lone surrogate": (
        _call(3, '{"text":"x","a":[{"b":"' + SURROGATE + '"}]}'), "probe", "echo"),
}


@pytest.mark.parametrize("learn", MODES)
class TestAToolsCallThatIsNotWhatMcpSaysIsRefused:
    @pytest.mark.parametrize("case", INVALID_CALLS.keys())
    def test_it_is_answered_with_32602_recorded_and_not_forwarded(self, tmp_path, learn, case):
        line, server, tool = INVALID_CALLS[case]

        result = _serve(tmp_path, [line], learn=learn)

        _survived(result)
        error = result.answer(3)["error"]
        assert error["code"] == INVALID_PARAMS, error
        assert error["data"]["reason"] == "invalid_params"
        assert result.decided == [("deny", "invalid_params", server, tool), ALIVE_DECIDED]
        assert result.warnings() == [], "the host got an answer, so there is nothing to warn about"


class TestArgumentsTooDeeplyNestedForTheGateToInspect:
    """5,000 levels. Python 3.12 reads them and the argument guard, which walks the arguments with
    recursion, cannot: -32602 in enforcement. An older Python stops reading first: the line is
    dropped. Either way nothing is forwarded. Learning mode does not walk the arguments."""

    LINE = _call(3, '{"text":"x","a":' + "[" * 5000 + "]" * 5000 + "}")

    def test_enforcement_refuses_or_drops_it_and_forwards_nothing(self, tmp_path):
        result = _serve(tmp_path, [self.LINE])

        _survived(result)
        answer = result.answer(3)
        if answer is None:
            assert result.warnings() == [DROPPED_DEEP]
            assert result.decided == [ALIVE_DECIDED]
        else:
            assert answer["error"]["code"] == INVALID_PARAMS
            assert answer["error"]["data"]["reason"] == "invalid_params"
            assert result.decided == [("deny", "invalid_params", "probe", "echo"), ALIVE_DECIDED]

    def test_learning_mode_goes_on(self, tmp_path):
        result = _serve(tmp_path, [self.LINE], learn=True)

        _survived(result, forwarded_only_alive=False)


# A tools/call has to be answered, and a message with no id cannot be: it is dropped, with a
# warning, and recorded as a denial, because the gate recognised it as a call.
NO_ID = {
    # (line, server, tool the record names)
    "a call the manifest would allow": (_raw(NO_ID_CALL % '{"name":"probe__echo","arguments":{}}'),
                                        "probe", "echo"),
    "a call whose id is null": (
        _raw('{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"probe__echo"}}'),
        "probe", "echo"),
    "a call to a server the gate does not have": (
        _raw(NO_ID_CALL % '{"name":"ghost__echo","arguments":{}}'), "ghost", "echo"),
    "a call whose params are a list": (_raw(NO_ID_CALL % "[1]"), "", ""),
    "a call whose name is a number": (_raw(NO_ID_CALL % '{"name":5}'), "", ""),
    "a call whose arguments are null": (
        _raw(NO_ID_CALL % '{"name":"probe__echo","arguments":null}'), "probe", "echo"),
    "a call whose name holds a lone surrogate": (
        _raw(NO_ID_CALL % ('{"name":"probe__' + SURROGATE + '"}')), "", ""),
}


@pytest.mark.parametrize("learn", MODES)
class TestAToolsCallWithNoIdIsDroppedWarnedAboutAndRecorded:
    @pytest.mark.parametrize("case", NO_ID.keys())
    def test_it_is_not_answered_not_forwarded_and_recorded_as_a_denial(
        self, tmp_path, learn, case,
    ):
        line, server, tool = NO_ID[case]

        result = _serve(tmp_path, [line], learn=learn)

        _survived(result)
        assert result.warnings() == [DROPPED_NO_ID]
        assert result.decided == [("deny", "invalid_params", server, tool), ALIVE_DECIDED]
        answered = {message.get("id") for message in result.messages()}
        assert answered == {1, 2, 4}, "nothing is answered for a message that has no id"


# --------------------------------------------------------------------------------------------
# What is answered today is answered the same way
# --------------------------------------------------------------------------------------------

# (line, what the host gets for id 3 in enforcement, and in learning mode, which answers a call that
# names no server of the gate with -32601 and forwards a call that has no conditions to meet)
UNCHANGED = {
    "a method that does not exist": (_line(id=3, method="nosuch/method"), -32601, -32601),
    "a method that is a list": (_raw('{"jsonrpc":"2.0","id":3,"method":["x"]}'), -32601, -32601),
    "no method": (_raw('{"jsonrpc":"2.0","id":3}'), -32601, -32601),
    "an answer from the host": (_raw('{"jsonrpc":"2.0","id":3,"result":{}}'), -32601, -32601),
    "tools/list with params that are a list": (
        _raw('{"jsonrpc":"2.0","id":3,"method":"tools/list","params":[1]}'), "result", "result"),
    "initialize with params that are a string": (
        _raw('{"jsonrpc":"2.0","id":3,"method":"initialize","params":"x"}'), "result", "result"),
    "a tools/call without params": (
        _raw('{"jsonrpc":"2.0","id":3,"method":"tools/call"}'), -32031, -32601),
    "a tools/call whose params are empty": (_raw(PARAMS % "{}"), -32031, -32601),
    "a name that is not namespaced": (_call(3, name='"echo"'), -32031, -32601),
    "a name that is empty": (_call(3, name='""'), -32031, -32601),
    "arguments that are empty": (_call(3, "{}"), -32031, "result"),
}


def _kind(answer: dict | None):
    if answer is None:
        return None
    return "result" if "result" in answer else answer["error"]["code"]


@pytest.mark.parametrize("learn", MODES)
class TestWhatIsAnsweredTodayIsStillAnswered:
    @pytest.mark.parametrize("case", UNCHANGED.keys())
    def test_the_answer_is_as_before(self, tmp_path, learn, case):
        line, enforcing, learning = UNCHANGED[case]

        result = _serve(tmp_path, [line], learn=learn)

        assert result.returncode == 0, result.stderr[-600:]
        assert _kind(result.answer(3)) == (learning if learn else enforcing), result.answer(3)
        assert result.answer(4)["result"]["content"][0]["text"] == ALIVE
        assert "invalid_params" not in result.stdout.decode("utf-8")

    def test_a_notification_gets_no_answer_and_no_warning(self, tmp_path, learn):
        result = _serve(tmp_path, [_line(method="notifications/initialized")], learn=learn)

        _survived(result)
        assert result.warnings() == []

    def test_arguments_nested_900_levels_are_inspected_and_forwarded(self, tmp_path, learn):
        deep = '{"text":"x","a":' + "[" * 900 + "]" * 900 + "}"

        result = _serve(tmp_path, [_call(3, deep)], learn=learn)

        assert result.returncode == 0, result.stderr[-600:]
        assert "result" in result.answer(3)
        assert len(result.forwarded) == 2

    def test_a_line_that_ends_in_a_carriage_return_is_read(self, tmp_path, learn):
        result = _serve(tmp_path, [_line(id=3, method="tools/list") + b"\r"], learn=learn)

        _survived(result)
        assert "tools" in result.answer(3)["result"]

    def test_lines_of_space_tab_and_carriage_return_are_blank(self, tmp_path, learn):
        result = _serve(tmp_path, [b"   \t ", b"\r", b""], learn=learn)

        _survived(result)
        assert result.warnings() == []

# --------------------------------------------------------------------------------------------
# Lines end at a newline and nowhere else, and "blank" means space, tab and carriage return
# --------------------------------------------------------------------------------------------

NOT_BLANK = {
    "no-break space": "\u00a0".encode("utf-8"), "vertical tab and form feed": b"\x0b\x0c",
    "file separator": b"\x1c", "NUL": b"\x00", "next line (U+0085)": "\u0085".encode("utf-8"),
}


@pytest.mark.parametrize("learn", MODES)
class TestALineEndsAtANewlineAndNowhereElse:
    def test_a_lone_carriage_return_does_not_end_a_line(self, tmp_path, learn):
        """On Windows the text layer ended a line at a lone CR; on Linux and macOS it did not. The
        gate reads bytes now, so the same input is read the same way everywhere: one line, and
        JSON that has two objects in it is not JSON."""
        two = _line(id=3, method="tools/list") + b"\r" + _line(id=5, method="tools/list")

        result = _serve(tmp_path, [two], learn=learn)

        _survived(result)
        assert result.answer(3) is None and result.answer(5) is None
        assert [w for w in result.warnings() if w.startswith(PARSE_ERROR)] == result.warnings()
        assert len(result.warnings()) == 1

    @pytest.mark.parametrize("first", [True, False], ids=["first line", "later line"])
    @pytest.mark.parametrize("line", NOT_BLANK.values(), ids=NOT_BLANK.keys())
    def test_a_line_of_other_whitespace_is_a_line_that_is_not_json(
        self, tmp_path, learn, line, first,
    ):
        """It was skipped without a word as a later line and, since the first line is read as
        bytes, was a parse_error as the first one. Now it is a parse_error in both places."""
        result = _serve(
            tmp_path, [] if first else [line], before=[line] if first else None, learn=learn,
        )

        _survived(result)
        assert len(result.warnings()) == 1, result.warnings()
        assert result.warnings()[0].startswith(PARSE_ERROR), result.warnings()


# --------------------------------------------------------------------------------------------
# UTF-8 on every pipe, whatever the locale
# --------------------------------------------------------------------------------------------

CAFE = "caf\u00e9"
CAFE_CALL = _call(4, json.dumps({"text": CAFE}, ensure_ascii=False))


class TestTheGateSpeaksUtf8WhateverTheLocale:
    @pytest.mark.parametrize("learn", MODES)
    def test_text_that_is_not_ascii_goes_through_the_gate_as_utf8(self, tmp_path, learn):
        """A letter with an accent and a character that has no Latin-1 or Windows code page form.
        The server is the UTF-8 one: the probe server of the other tests reads its pipes in the
        code page of the process, which is not UTF-8 on Windows."""
        text = "caf\u00e9 \u4e2d"
        line = _call(3, json.dumps({"text": text}, ensure_ascii=False))

        result = _serve(tmp_path, [line], learn=learn, server="utf8")

        assert result.returncode == 0, result.stderr[-600:]
        assert result.answer(3)["result"]["content"][0]["text"] == text
        assert result.forwarded[0] == {"name": "echo", "arguments": {"text": text}}

    def test_utf8_bytes_from_the_host_are_read_as_utf8_when_the_standard_input_is_latin_1(
        self, tmp_path,
    ):
        result = _serve(tmp_path, [], ordinary=CAFE_CALL, server="utf8",
                        env={"PYTHONIOENCODING": "latin-1"})

        assert result.returncode == 0, result.stderr[-600:]
        assert result.forwarded == [{"name": "echo", "arguments": {"text": CAFE}}]

    def test_the_gate_writes_utf8_to_the_host_when_the_standard_output_is_latin_1(self, tmp_path):
        # The request is ASCII (the escape of the character): only the output is in question.
        escaped = _call(4, '{"text":"caf\\u00e9"}')

        result = _serve(tmp_path, [], ordinary=escaped, server="utf8",
                        env={"PYTHONIOENCODING": "latin-1"})

        assert result.returncode == 0, result.stderr[-600:]
        assert CAFE.encode("utf-8") in result.stdout, result.stdout[-300:]
        assert result.answer(4)["result"]["content"][0]["text"] == CAFE

    def test_the_pipes_to_a_server_are_utf8_when_the_process_codepage_is_not(self, tmp_path):
        """No UTF-8 mode, no locale coercion, the C locale (ASCII on Linux and macOS): the codec the
        gate used for a server's pipes before it said UTF-8. The server writes UTF-8."""
        env = {"PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0", "LC_ALL": "C", "LANG": "C",
               "PYTHONIOENCODING": "utf-8"}

        result = _serve(tmp_path, [], ordinary=CAFE_CALL, server="utf8", env=env)

        assert result.returncode == 0, result.stderr[-600:]
        assert result.warnings() == [], result.warnings()
        assert result.answer(4)["result"]["content"][0]["text"] == CAFE
        assert result.forwarded == [{"name": "echo", "arguments": {"text": CAFE}}]
