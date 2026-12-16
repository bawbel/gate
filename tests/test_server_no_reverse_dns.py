"""The console and hub servers do not look up the name of the address they bind (#331).

http.server.HTTPServer.server_bind calls socket.getfqdn(host), a reverse DNS lookup that took
35 s on the macOS CI runner. Here socket.getfqdn raises, so a server that still calls it fails.
"""

from __future__ import annotations

import json
import socket
import urllib.request
from pathlib import Path

import pytest

from bawbel_gate.console.state import ConsoleState
from bawbel_gate.hub.enroll import EnrollmentRegistry
from bawbel_gate.hub.store import FleetStore


@pytest.fixture(autouse=True)
def reverse_lookup_raises(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("socket.getfqdn was called: a reverse DNS lookup of the bind address")

    monkeypatch.setattr(socket, "getfqdn", refuse)


def _get(url: str, token: str) -> dict:
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(request, timeout=5) as response:
        assert response.status == 200
        return json.loads(response.read())


def _console_state(tmp_path: Path) -> ConsoleState:
    log = tmp_path / "audit.jsonl"
    log.write_text("", encoding="utf-8")
    return ConsoleState(
        sessions={},
        manifests={},
        audit_log=log,
        started_at="2026-07-06T00:00:00Z",
        config_sha256="sha256:" + "0" * 64,
    )


def test_the_console_server_starts_and_answers_one_request(tmp_path):
    from bawbel_gate.console.server import ConsoleServer

    server = ConsoleServer(state=_console_state(tmp_path), host="127.0.0.1", port=0)
    server.start_background()
    try:
        assert "gate" in _get(f"http://127.0.0.1:{server.port}/v1/state", server.token)
    finally:
        server.stop()


def test_the_hub_server_starts_and_answers_one_request():
    from bawbel_gate.hub.server import HubServer

    server = HubServer(
        store=FleetStore(":memory:"),
        enroll=EnrollmentRegistry(":memory:"),
        host="127.0.0.1",
        port=0,
    )
    server.start_background()
    try:
        state = _get(f"http://127.0.0.1:{server.port}/v1/fleet/state", server.admin_token)
        assert "gates" in state
    finally:
        server.stop()


def test_the_shared_server_class_records_the_bound_host_and_port():
    import http.server

    from bawbel_gate._http import BoundHTTPServer

    assert issubclass(BoundHTTPServer, http.server.ThreadingHTTPServer)
    httpd = BoundHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    try:
        assert httpd.server_name == "127.0.0.1"
        assert httpd.server_port == httpd.server_address[1] != 0
    finally:
        httpd.server_close()


def test_the_console_and_the_hub_use_the_shared_server_class(tmp_path):
    from bawbel_gate._http import BoundHTTPServer
    from bawbel_gate.console.server import ConsoleServer
    from bawbel_gate.hub.server import HubServer

    console = ConsoleServer(state=_console_state(tmp_path), host="127.0.0.1", port=0)
    hub = HubServer(
        store=FleetStore(":memory:"),
        enroll=EnrollmentRegistry(":memory:"),
        host="127.0.0.1",
        port=0,
    )
    try:
        assert isinstance(console._httpd, BoundHTTPServer)
        assert isinstance(hub._httpd, BoundHTTPServer)
    finally:
        console._httpd.server_close()
        hub._httpd.server_close()
