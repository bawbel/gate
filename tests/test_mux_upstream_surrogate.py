"""Issue #375, review of #379: a lone surrogate in an upstream answer does not end the gate.

`"\\ud800"` is valid JSON and is not text: it has no UTF-8 form. A server can write it in a
`tools/list` or a `tools/call` answer. The gate read it as a string with a lone surrogate in it,
and writing that string to its standard output, which is strict, raised UnicodeEncodeError and
ended `serve` for every server. In a `tools/list` that the gate has to hash for a pin, the hash
raised it earlier, at start.

DESIGN.md 3.3, "An upstream that fails": the gate relays the string as the escape it was, so the
host gets valid JSON and the server is not suspended. A pinned `tools/list` that cannot be hashed
is a failure of that server: `wrote output that is not text`. Every test starts a real `serve`
with a standard output that encodes strictly, because that is where the error happened.

These tests were committed failing, before the change.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

from tests.pin_helpers import CLI

FIXTURES = Path(__file__).parent / "fixtures"
FLAKY = FIXTURES / "flaky_upstream_server.py"
PROBE = FIXTURES / "handshake_probe_server.py"
MANIFEST = FIXTURES / "handshake_probe.cap.yaml"  # echo allowed, `environment: allow: []`
ESCAPE = "\\ud800"  # the six characters the server wrote and the host must receive


@dataclass
class Result:
    returncode: int
    stdout: str
    stderr: str

    def message(self, request_id: int) -> dict:
        for line in self.stdout.splitlines():
            message = json.loads(line)
            if message.get("id") == request_id:
                return message
        raise AssertionError(f"no answer to {request_id} in {self.stdout[:300]!r}")

    def line_for(self, request_id: int) -> str:
        return next(line for line in self.stdout.splitlines()
                    if json.loads(line).get("id") == request_id)

    def named(self) -> list[str]:
        return [line for line in self.stderr.splitlines() if "upstream bad:" in line]


def _serve(tmp_path: Path, mode: str, *, pinned: bool) -> Result:
    manifest = tmp_path / "bad.cap.yaml"
    raw = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    if pinned:
        raw["subject"]["tool_schema_integrity"] = "sha256:" + "0" * 64
        raw["integrity_watch"] = [{"kind": "tool_schema", "on_drift": "suspend"}]
    manifest.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    servers = [
        {"name": "bad", "command": sys.executable, "args": [str(FLAKY), mode],
         "manifest": str(manifest)},
        {"name": "good", "command": sys.executable,
         "args": [str(PROBE), "strict", str(tmp_path / "good.log")], "manifest": str(MANIFEST)},
    ]
    config = tmp_path / "gate.yaml"
    config.write_text(json.dumps({
        "schema": "bawbel/gate-config/v1", "audit_log": str(tmp_path / "audit.jsonl"),
        "servers": servers,
    }), encoding="utf-8")
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        *({"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
           "params": {"name": f"{server}__echo", "arguments": {"text": "x"}}}
          for request_id, server in ((3, "bad"), (4, "good"), (5, "bad")))
    ]
    env = {**os.environ, "PYTHONIOENCODING": "utf-8:strict", "HOME": str(tmp_path)}
    done = subprocess.run(
        [*CLI, "serve", "--config", str(config)], cwd=tmp_path, env=env, timeout=60,
        input="".join(json.dumps(m) + "\n" for m in messages).encode("utf-8"),
        capture_output=True,
    )
    return Result(done.returncode, done.stdout.decode("utf-8"), done.stderr.decode("utf-8"))


class TestALoneSurrogateInAnUpstreamAnswerIsRelayedAsTheEscapeItWas:
    def test_in_a_tools_list_the_host_gets_the_escape_and_every_call_is_answered(self, tmp_path):
        result = _serve(tmp_path, "surrogate_on_tools_list", pinned=False)

        assert result.returncode == 0, result.stderr
        assert "Traceback" not in result.stderr
        names = [tool["name"] for tool in result.message(2)["result"]["tools"]]
        assert names == ["bad__echo", "good__echo"]
        assert ESCAPE in result.line_for(2), "the host gets the escape, which is valid JSON"
        assert [result.message(i).get("result") is not None for i in (3, 4, 5)] == [True] * 3

    def test_in_a_call_result_the_host_gets_the_escape_and_the_server_is_not_suspended(
        self, tmp_path,
    ):
        result = _serve(tmp_path, "surrogate_on_call", pinned=False)

        assert result.returncode == 0, result.stderr
        assert "Traceback" not in result.stderr
        assert ESCAPE in result.line_for(3)
        assert result.message(3)["result"]["content"][0]["text"] == "\ud800"
        assert "result" in result.message(5), "the server answers the next call as well"
        assert "result" in result.message(4)
        assert result.named() == [], "nothing failed: no line about the server"


class TestAPinnedToolsListThatCannotBeHashedIsAFailureOfThatServer:
    def test_the_server_is_suspended_with_a_line_that_says_not_text_and_the_other_works(
        self, tmp_path,
    ):
        result = _serve(tmp_path, "surrogate_on_tools_list", pinned=True)

        assert result.returncode == 0, result.stderr
        assert "Traceback" not in result.stderr
        assert result.named() == [
            "bawbel-gate: warning: upstream bad: wrote output that is not text before it "
            "answered tools/list, server suspended"
        ]
        assert [t["name"] for t in result.message(2)["result"]["tools"]] == ["good__echo"]
        assert result.message(3)["error"]["data"]["reason"] == "upstream_unavailable"
        assert "result" in result.message(4)
