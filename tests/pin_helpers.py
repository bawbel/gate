"""Shared helpers for the tests that exercise the tool-schema pin through the real CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import yaml

FIXTURES = Path(__file__).parent / "fixtures"
FAKE_SERVER = FIXTURES / "fake_mcp_server.py"
BASE_MANIFEST = FIXTURES / "proxy_test.cap.yaml"
CLI = [sys.executable, "-c", "from bawbel_gate.cli import main; main()"]

INITIALIZE = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}
TOOLS_LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}


def manifest_with_pin(tmp_path: Path, pin: str | None, *, top_level: bool = False) -> Path:
    """Write the fixture manifest with a pin under subject, or at the top level when asked."""
    raw = yaml.safe_load(BASE_MANIFEST.read_text(encoding="utf-8"))
    if pin is not None:
        (raw if top_level else raw["subject"])["tool_schema_integrity"] = pin
    raw["integrity_watch"] = [{"kind": "tool_schema", "on_drift": "suspend"}]
    out = tmp_path / "files.cap.yaml"
    out.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    return out


def live_tools() -> list[dict]:
    """What the fixture server advertises in tools/list."""
    proc = subprocess.run(
        [sys.executable, str(FAKE_SERVER)], capture_output=True, text=True, timeout=10,
        input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n",
    )
    return json.loads(proc.stdout.splitlines()[0])["result"]["tools"]


def write_tools_file(tmp_path: Path, tools: list[dict]) -> Path:
    path = tmp_path / "tools.json"
    path.write_text(json.dumps(tools), encoding="utf-8")
    return path


def write_gate_yaml(tmp_path: Path, manifest: Path, upstream_args: list[str] | None = None) -> Path:
    """A gate config with one upstream server named files."""
    path = tmp_path / "gate.yaml"
    path.write_text(yaml.safe_dump({
        "schema": "bawbel/gate-config/v1",
        "audit_log": str(tmp_path / "audit.jsonl"),
        "servers": [{
            "name": "files", "command": sys.executable,
            "args": upstream_args if upstream_args is not None else [str(FAKE_SERVER)],
            "manifest": str(manifest),
        }],
    }), encoding="utf-8")
    return path


def run_cli(*args: str, cwd: Path | None = None, stdin: str = "") -> subprocess.CompletedProcess:
    """Run the real command line, keeping stdout and stderr apart."""
    return subprocess.run(
        [*CLI, *args], input=stdin, capture_output=True, text=True, timeout=30, cwd=cwd,
    )


def session_input() -> str:
    """The messages of a short host session: initialize, initialized, tools/list."""
    return "".join(json.dumps(m) + "\n" for m in (INITIALIZE, INITIALIZED, TOOLS_LIST))
