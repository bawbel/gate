"""Which audit records carry the manifest digest, and under which field name.

The gate writes five record types. Two of them name a manifest: SESSION_START has
`manifest_hashes` (server to digest) and CALL_DECIDED has `manifest_sha256` (the digest, or null
when no manifest took part in the decision). The other three have none. This fixes that, and that
the digests are the loaded manifest's. It changes no audit format. No network is used.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from bawbel_gate import cli
from bawbel_gate._const import (
    EVENT_CALL_DECIDED,
    EVENT_DRIFT_DETECTED,
    EVENT_SESSION_CLEAR,
    EVENT_SESSION_END,
    EVENT_SESSION_START,
)
from bawbel_gate.audit.writer import AuditWriter, verify_chain
from bawbel_gate.mux.config import ApprovalConfig, GateConfig, ServerConfig
from bawbel_gate.mux.proxy import _check_drift
from bawbel_gate.mux.session import SessionState
from bawbel_gate.policy.manifest import load_manifest
from tests.proxy_harness import run_enforce_session

FIXTURES = Path(__file__).parent / "fixtures"
FAKE_SERVER = FIXTURES / "fake_mcp_server.py"
MANIFEST = FIXTURES / "proxy_test.cap.yaml"

# The record types that name a manifest, and the one field each uses.
MANIFEST_FIELDS = {
    EVENT_SESSION_START: ["manifest_hashes"],
    EVENT_CALL_DECIDED: ["manifest_sha256"],
    EVENT_DRIFT_DETECTED: [],
    EVENT_SESSION_END: [],
    EVENT_SESSION_CLEAR: [],
}


def _call(request_id: int, name: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": name, "arguments": {}}}


@pytest.fixture(scope="module")
def log(tmp_path_factory) -> Path:
    """One log holding all five record types, written by the gate and its own commands."""
    path = tmp_path_factory.mktemp("audit") / "gate.audit.jsonl"
    server = ServerConfig(name="files", command=sys.executable, args=[str(FAKE_SERVER)],
                          manifest=MANIFEST)
    cfg = GateConfig(audit_log=path, servers=[server],
                     approval=ApprovalConfig(channel="terminal", timeout_seconds=5))
    run_enforce_session(cfg, [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        _call(2, "files__get_file"),      # allowed by the manifest
        _call(3, "files__delete_all"),    # refused by the "*" deny grant
        _call(4, "get_file"),             # no server prefix: no manifest takes part
        _call(5, "ghost__get_file"),      # a prefix that names no configured server
    ])
    # SESSION_CLEAR is written by the clear command.
    clear_run = CliRunner().invoke(cli.main, ["clear", "--session", "s-1", "--confirm",
                                              "--audit-log", str(path)])
    assert clear_run.exit_code == 0, clear_run.output
    # DRIFT_DETECTED is written when the live tool list differs from a stored value.
    manifest = SimpleNamespace(tool_schema_integrity="sha256:" + "0" * 64)
    live = [{"name": "get_file", "description": "Read a file."}]
    _check_drift(manifest, "files", live, SessionState(), AuditWriter.from_existing(path))
    return path


def _records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _manifest_fields(record: dict) -> list[str]:
    return sorted(key for key in record if "manifest" in key)


def test_the_log_holds_all_five_record_types_and_its_chain_verifies(log):
    assert {r["event"] for r in _records(log)} == set(MANIFEST_FIELDS)
    assert verify_chain(log).ok


def test_each_record_type_has_exactly_the_manifest_fields_listed_for_it(log):
    for record in _records(log):
        assert _manifest_fields(record) == MANIFEST_FIELDS[record["event"]], record["event"]


def test_session_start_maps_each_server_to_the_digest_of_its_loaded_manifest(log):
    digest = load_manifest(MANIFEST, "files").manifest_sha256
    start = next(r for r in _records(log) if r["event"] == EVENT_SESSION_START)
    assert start["manifest_hashes"] == {"files": digest}


def test_a_decision_made_by_a_manifest_records_that_manifests_digest(log):
    digest = load_manifest(MANIFEST, "files").manifest_sha256
    decided = {(r["server"], r["tool"]): r
               for r in _records(log) if r["event"] == EVENT_CALL_DECIDED}
    assert decided[("files", "get_file")]["manifest_sha256"] == digest
    assert decided[("files", "delete_all")]["manifest_sha256"] == digest
    assert decided[("files", "delete_all")]["effect"] == "deny"


def test_a_decision_no_manifest_took_part_in_records_the_field_as_null(log):
    nameless = [r for r in _records(log)
                if r["event"] == EVENT_CALL_DECIDED and r["server"] in ("", "ghost")]
    assert len(nameless) == 2, "a call with no server prefix and a call to an unknown server"
    for record in nameless:
        assert "manifest_sha256" in record and record["manifest_sha256"] is None
