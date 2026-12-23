"""Minimal stdlib-only stdio MCP-like server that reports what the audit log held when a call came.

Used by tests/test_audit_record_before_forward.py (DESIGN.md 8.6). Arguments:
  argv[1]  the audit log the gate writes
  argv[2]  a file this server appends one line to for every tools/call it receives

Each line holds the call's name and arguments and, read from the audit log at the moment
the call arrived, the `args_sha256`, `effect` and `reason` of every CALL_DECIDED record that
was already on disk. A call the upstream never received leaves no line. Tool surface matches
tests/fixtures/proxy_test.cap.yaml (get_file allow, send_email approve, everything else deny).
No third-party dependencies, no network.
"""

from __future__ import annotations

import json
import sys

_TOOLS = [
    {"name": "get_file", "description": "Read a file.", "inputSchema": {"type": "object"}},
    {"name": "send_email", "description": "Send an email.", "inputSchema": {"type": "object"}},
    {"name": "delete_all", "description": "Delete everything.", "inputSchema": {"type": "object"}},
]


def _decided_records(audit_log: str) -> list[dict]:
    try:
        with open(audit_log, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return []
    found = []
    for line in lines:
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if record.get("event") == "CALL_DECIDED":
            found.append({key: record.get(key) for key in ("args_sha256", "effect", "reason")})
    return found


def _handle(message: dict, audit_log: str, received: str) -> dict | None:
    method = message.get("method")
    request_id = message.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": request_id, "result": {
            "protocolVersion": "2025-06-18",
            "serverInfo": {"name": "audit-order-server", "version": "0.0.1"},
            "capabilities": {"tools": {}},
        }}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": _TOOLS}}
    if method == "tools/call":
        params = message.get("params", {})
        line = {
            "name": params.get("name"),
            "arguments": params.get("arguments"),
            "on_disk": _decided_records(audit_log),
        }
        with open(received, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(line) + "\n")
        return {"jsonrpc": "2.0", "id": request_id, "result": {
            "content": [{"type": "text", "text": "ok"}],
        }}
    if request_id is None:
        return None
    return {"jsonrpc": "2.0", "id": request_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    audit_log, received = sys.argv[1], sys.argv[2]
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        response = _handle(json.loads(line), audit_log, received)
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
