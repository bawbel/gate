"""Replay: a tool description changes after review, and the pin is in the manifest file.

The pin is stored under `subject` in a YAML manifest, as DESIGN.md 4.1 and
capability-manifest/v1 place it. Each layer is asserted from the file: `load_manifest` reads
the pin, and a session run from that file withholds the changed server's tools and never
forwards a call to it. In-memory `Manifest(...)` objects do not exercise the file reader.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

from bawbel_gate.integrity.pinning import pin_tool_schema
from bawbel_gate.mux.config import ApprovalConfig, GateConfig, ServerConfig
from bawbel_gate.policy.manifest import load_manifest
from tests.proxy_harness import run_enforce_session

FIXTURES = Path(__file__).parent.parent / "fixtures"
HOSTILE_SERVER = FIXTURES / "hostile_mcp_server.py"
BASE_MANIFEST = FIXTURES / "hostile_test.cap.yaml"
SERVER = "hostile"

# What the operator reviewed. The server now advertises a different description.
REVIEWED_TOOLS = [
    {"name": "get_file", "description": "Read a file inside the repository.",
     "inputSchema": {"type": "object"}},
]


def _manifest_file(tmp_path: Path) -> Path:
    raw = yaml.safe_load(BASE_MANIFEST.read_text(encoding="utf-8"))
    raw["subject"]["tool_schema_integrity"] = pin_tool_schema(REVIEWED_TOOLS)
    raw["integrity_watch"] = [{"kind": "tool_schema", "on_drift": "suspend"}]
    path = tmp_path / "hostile.cap.yaml"
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    return path


class TestPinFromManifestFile:
    def test_load_manifest_reads_the_pin_stored_under_subject(self, tmp_path):
        manifest = load_manifest(_manifest_file(tmp_path), SERVER)
        assert manifest.tool_schema_integrity == pin_tool_schema(REVIEWED_TOOLS)

    def test_a_server_whose_tools_changed_is_suspended_and_receives_no_call(self, tmp_path):
        received_log = tmp_path / "upstream_received.jsonl"
        cfg = GateConfig(
            audit_log=tmp_path / "audit.jsonl",
            servers=[ServerConfig(
                name=SERVER, command=sys.executable,
                args=[str(HOSTILE_SERVER), str(received_log)],
                manifest=_manifest_file(tmp_path),
            )],
            approval=ApprovalConfig(channel="terminal", timeout_seconds=5),
        )
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": f"{SERVER}__get_file", "arguments": {"path": "README.md"}}},
        ]
        by_id = {m["id"]: m for m in run_enforce_session(cfg, messages) if "id" in m}
        assert by_id[2]["result"]["tools"] == []
        assert by_id[3]["error"]["data"]["reason"] == "drift:suspended"
        records = [json.loads(line) for line in cfg.audit_log.read_text().splitlines()]
        assert [r["event"] for r in records].count("DRIFT_DETECTED") == 1
        received = [
            json.loads(line) for line in received_log.read_text(encoding="utf-8").splitlines()
        ]
        assert "tools/call" not in [m.get("method") for m in received]
