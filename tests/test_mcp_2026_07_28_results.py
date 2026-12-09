"""Results to a request that declares MCP 2026-07-28 carry the fields that revision requires (#304).

A request declares the revision with `params._meta["io.modelcontextprotocol/protocolVersion"]`.
The specification (https://modelcontextprotocol.io/specification/2026-07-28) requires on every
result `resultType`, on a complete `tools/list` result `ttlMs` (>= 0) and `cacheScope`
(`"public"` or `"private"`), and on a `tools/call` result `resultType` and `content`. Quotes and
sections are in #304. The client tests use the official SDK, pinned to the version in the `dev`
extra, in the three modes it offers.
"""

from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path

import anyio
import pytest
from mcp import Client, StdioServerParameters
from mcp.shared.exceptions import MCPError

from bawbel_gate.mux.config import ApprovalConfig, GateConfig, ServerConfig
from bawbel_gate.mux.proxy import run_learn
from tests.proxy_harness import run_enforce_session

FIXTURES = Path(__file__).parent / "fixtures"
SDK_SERVER = FIXTURES / "sdk_echo_server.py"
MANIFEST = FIXTURES / "handshake_probe.cap.yaml"  # grants `echo: allow`, denies the rest
DECLARED = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
}
OLDER = {"io.modelcontextprotocol/protocolVersion": "2025-11-25"}


def _cfg(tmp_path: Path) -> GateConfig:
    server = ServerConfig(
        name="sdk", command=sys.executable, args=[str(SDK_SERVER)], manifest=MANIFEST,
    )
    return GateConfig(
        audit_log=tmp_path / "audit.jsonl", servers=[server],
        approval=ApprovalConfig(channel="terminal", timeout_seconds=5),
    )


def _gate_yaml(tmp_path: Path) -> Path:
    path = tmp_path / "gate.yaml"
    path.write_text(
        "schema: bawbel/gate-config/v1\n"
        f"audit_log: {tmp_path / 'audit.jsonl'}\n"
        "servers:\n"
        f"  - name: sdk\n    command: {sys.executable}\n    args: ['{SDK_SERVER}']\n"
        f"    manifest: {MANIFEST}\n",
        encoding="utf-8",
    )
    return path


def _gate_params(tmp_path: Path, *extra: str) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-c", "from bawbel_gate.cli import main; main()",
              "serve", "-c", str(_gate_yaml(tmp_path)), *extra],
        cwd=str(tmp_path), env=dict(os.environ),
    )


async def _drive(params: StdioServerParameters, mode: str, tool: str, blocked: str | None) -> dict:
    out: dict = {}
    with anyio.fail_after(90):
        async with Client(params, mode=mode) as client:
            out["tools"] = [t.name for t in (await client.list_tools()).tools]
            out["echo"] = (await client.call_tool(tool, {"text": "hi"})).content[0].text
            if blocked is not None:
                try:
                    await client.call_tool(blocked, {})
                    out["blocked"] = "returned"
                except MCPError as exc:
                    out["blocked"] = str(exc)
    return out


def _run(params: StdioServerParameters, mode: str, tool: str, blocked: str | None = None) -> dict:
    return anyio.run(_drive, params, mode, tool, blocked)


@pytest.mark.parametrize("mode", ["2026-07-28", "auto", "legacy"])
def test_the_official_client_uses_the_gate_in_each_mode(tmp_path, mode):
    out = _run(_gate_params(tmp_path), mode, "sdk__echo", blocked="sdk__nothing")
    assert out["tools"] == ["sdk__echo"]
    assert out["echo"] == "hi"
    assert "denied" in out["blocked"]


@pytest.mark.parametrize("mode", ["2026-07-28", "auto", "legacy"])
def test_the_official_client_uses_the_gate_in_learning_mode_in_each_mode(tmp_path, mode):
    out = _run(_gate_params(tmp_path, "--learn"), mode, "sdk__echo")
    assert out["tools"] == ["sdk__echo"]
    assert out["echo"] == "hi"


@pytest.mark.parametrize("mode", ["2026-07-28", "auto", "legacy"])
def test_the_control_the_client_in_each_mode_works_against_an_official_server(mode):
    params = StdioServerParameters(
        command=sys.executable, args=[str(SDK_SERVER)], env=dict(os.environ),
    )
    out = _run(params, mode, "echo")
    assert out["tools"] == ["echo"]
    assert out["echo"] == "hi"


def _requests(meta: dict | None) -> list[dict]:
    def params(extra: dict) -> dict:
        return {**extra, **({"_meta": meta} if meta is not None else {})}
    return [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": params({})},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": params({"name": "sdk__echo", "arguments": {"text": "hi"}})},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": params({"name": "sdk__nothing", "arguments": {}})},
    ]


def _enforce(tmp_path: Path, meta: dict | None) -> dict[int, dict]:
    sent = run_enforce_session(_cfg(tmp_path), _requests(meta))
    return {m["id"]: m for m in sent}


def _learn(tmp_path: Path, meta: dict | None) -> dict[int, dict]:
    host_in = io.StringIO("".join(json.dumps(m) + "\n" for m in _requests(meta)))
    host_out = io.StringIO()
    run_learn(_cfg(tmp_path), host_in=host_in, host_out=host_out,
              obs_path=tmp_path / "learn.observations.jsonl")
    return {m["id"]: m for m in (json.loads(x) for x in host_out.getvalue().splitlines())}


RUNNERS = pytest.mark.parametrize("runner", [_enforce, _learn], ids=["enforce", "learn"])


@RUNNERS
def test_a_tools_list_result_declaring_the_revision_has_the_required_fields(tmp_path, runner):
    result = runner(tmp_path, DECLARED)[1]["result"]
    assert result["resultType"] == "complete"
    assert isinstance(result["ttlMs"], int) and result["ttlMs"] >= 0
    assert result["cacheScope"] in ("public", "private")
    assert [t["name"] for t in result["tools"]] == ["sdk__echo"]


@RUNNERS
def test_a_tools_call_result_declaring_the_revision_has_the_required_fields(tmp_path, runner):
    result = runner(tmp_path, DECLARED)[2]["result"]
    assert result["resultType"] == "complete"
    assert result["content"], "the upstream's content passes through"


@RUNNERS
@pytest.mark.parametrize("meta", [None, OLDER], ids=["no-meta", "older-revision"])
def test_results_to_requests_that_do_not_declare_the_revision_are_unchanged(
    tmp_path, runner, meta
):
    by_id = runner(tmp_path, meta)
    assert set(by_id[1]["result"]) == {"tools"}
    assert "resultType" not in by_id[2]["result"]
    assert not {"ttlMs", "cacheScope"} & set(by_id[2]["result"])


def test_a_refusal_to_a_request_declaring_the_revision_is_the_same_error_as_before(tmp_path):
    refusal = _enforce(tmp_path, DECLARED)[3]
    assert refusal["error"]["code"] == -32031
    assert "result" not in refusal
