"""The tool-schema pin and the output streams of serve, through the real CLI.

1. A pin stored under `subject` (DESIGN.md 4.1, capability-manifest/v1) is read by the loader, and
   a server whose tools/list does not match it is suspended at session start.
2. `verify --accept` writes the pin under `subject`, and `serve` starts on the file it wrote.
3. `serve` writes the mode banner, the stop message and, with `--console`, the console URL line
   to stderr. Its stdout carries JSON-RPC, with `--console` as without it.
"""

from __future__ import annotations

import json
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from urllib.parse import parse_qs, urlsplit

import pytest
from click.testing import CliRunner

from bawbel_gate.cli import main
from bawbel_gate.integrity.pinning import pin_tool_schema
from bawbel_gate.mux.config import GateConfig, ServerConfig
from bawbel_gate.policy.manifest import ManifestError, load_manifest
from tests.pin_helpers import (
    CLI,
    FAKE_SERVER,
    INITIALIZE,
    TOOLS_LIST,
    live_tools,
    manifest_with_pin,
    run_cli,
    session_input,
    write_gate_yaml,
    write_tools_file,
)
from tests.proxy_harness import run_enforce_session


def _tools_visible(cfg: GateConfig) -> set[str]:
    sent = run_enforce_session(cfg, [INITIALIZE, TOOLS_LIST])
    by_id = {m["id"]: m for m in sent}
    return {t["name"] for t in by_id[2]["result"]["tools"]}


def _cfg(tmp_path, manifest) -> GateConfig:
    return GateConfig(
        audit_log=tmp_path / "audit.jsonl",
        servers=[ServerConfig(name="files", command=sys.executable,
                              args=[str(FAKE_SERVER)], manifest=manifest)],
    )


class TestPinUnderSubject:
    def test_the_loader_reads_a_pin_stored_under_subject(self, tmp_path):
        pin = pin_tool_schema(live_tools())
        manifest = manifest_with_pin(tmp_path, pin)
        assert load_manifest(manifest, "files").tool_schema_integrity == pin

    def test_the_schema_rejects_a_pin_at_the_top_level(self, tmp_path):
        manifest = manifest_with_pin(tmp_path, "sha256:" + "a" * 64, top_level=True)
        with pytest.raises(ManifestError):
            load_manifest(manifest, "files")

    def test_verify_accept_writes_a_manifest_the_loader_accepts(self, tmp_path):
        tools = live_tools()
        manifest = manifest_with_pin(tmp_path, None)
        result = CliRunner().invoke(
            main, ["verify", str(write_tools_file(tmp_path, tools)), str(manifest), "--accept"])
        assert result.exit_code == 0, result.output
        assert load_manifest(manifest, "files").tool_schema_integrity == pin_tool_schema(tools)


class TestDriftIsEnforcedEndToEnd:
    def test_a_matching_pin_keeps_the_server_visible(self, tmp_path):
        manifest = manifest_with_pin(tmp_path, pin_tool_schema(live_tools()))
        assert _tools_visible(_cfg(tmp_path, manifest)) != set()

    def test_a_server_whose_tools_differ_from_the_pin_is_suspended(self, tmp_path):
        reviewed = [{"name": "get_file", "description": "Read a file."}]
        manifest = manifest_with_pin(tmp_path, pin_tool_schema(reviewed))
        assert _tools_visible(_cfg(tmp_path, manifest)) == set(), (
            "a server whose tools/list does not match its pin is suspended and its tools "
            "are withheld"
        )


class TestServeOutputStreams:
    @pytest.mark.parametrize("extra", [[], ["--learn"]], ids=["enforce", "learn"])
    def test_a_started_and_stopped_session_puts_the_banner_on_stderr_and_json_rpc_on_stdout(
        self, tmp_path, extra
    ):
        manifest = manifest_with_pin(tmp_path, pin_tool_schema(live_tools()))
        gate_yaml = write_gate_yaml(tmp_path, manifest)
        proc = run_cli("serve", "--config", str(gate_yaml), *extra,
                       cwd=tmp_path, stdin=session_input())
        assert proc.returncode == 0, proc.stderr
        replies = [json.loads(line) for line in proc.stdout.splitlines()]  # a non-JSON line raises
        assert {r["id"] for r in replies} == {1, 2}
        assert "mode active" in proc.stderr
        assert "mode active" not in proc.stdout

    @pytest.mark.parametrize("extra", [[], ["--learn"]], ids=["enforce", "learn"])
    def test_with_the_console_every_stdout_line_is_json_rpc(self, tmp_path, extra):
        manifest = manifest_with_pin(tmp_path, pin_tool_schema(live_tools()))
        gate_yaml = write_gate_yaml(tmp_path, manifest)
        proc = run_cli("serve", "--config", str(gate_yaml), *extra, "--console", "127.0.0.1:0",
                       cwd=tmp_path, stdin=session_input())
        assert proc.returncode == 0, proc.stderr
        replies = [json.loads(line) for line in proc.stdout.splitlines()]  # a non-JSON line raises
        assert replies and all(r.get("jsonrpc") == "2.0" for r in replies), proc.stdout
        assert {r["id"] for r in replies} == {1, 2}
        assert "console:" not in proc.stdout and "?t=" not in proc.stdout

    @pytest.mark.parametrize("extra", [[], ["--learn"]], ids=["enforce", "learn"])
    def test_with_the_console_stderr_holds_the_console_url_line_once(self, tmp_path, extra):
        manifest = manifest_with_pin(tmp_path, pin_tool_schema(live_tools()))
        gate_yaml = write_gate_yaml(tmp_path, manifest)
        proc = run_cli("serve", "--config", str(gate_yaml), *extra, "--console", "127.0.0.1:0",
                       cwd=tmp_path, stdin=session_input())
        assert proc.returncode == 0, proc.stderr
        lines = [line for line in proc.stderr.splitlines() if line.startswith("console: ")]
        assert len(lines) == 1, proc.stderr
        url = urlsplit(lines[0][len("console: "):])
        assert url.scheme == "http" and url.hostname == "127.0.0.1" and url.port, lines[0]
        assert parse_qs(url.query)["t"][0], lines[0]
        assert "mode active" in proc.stderr

    def test_the_url_on_stderr_opens_the_console_while_the_gate_serves(self, tmp_path):
        manifest = manifest_with_pin(tmp_path, pin_tool_schema(live_tools()))
        gate_yaml = write_gate_yaml(tmp_path, manifest)
        proc = subprocess.Popen(
            [*CLI, "serve", "--config", str(gate_yaml), "--console", "127.0.0.1:0"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            cwd=tmp_path,
        )
        watchdog = threading.Timer(30, proc.kill)
        watchdog.start()
        try:
            proc.stdin.write(session_input())
            proc.stdin.flush()
            line = ""
            while not line.startswith("console: "):
                line = proc.stderr.readline()
                assert line, "stderr ended before the console URL line"
            url = urlsplit(line[len("console: "):].strip())
            token = parse_qs(url.query)["t"][0]
            request = urllib.request.Request(
                f"http://{url.netloc}/v1/state", headers={"Authorization": f"Bearer {token}"},
            )
            with urllib.request.urlopen(request, timeout=10) as response:
                assert response.status == 200
                json.loads(response.read())
            out, _ = proc.communicate(timeout=30)  # closes stdin: the host session ends
        finally:
            watchdog.cancel()
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        assert proc.returncode == 0
        assert all(json.loads(line)["jsonrpc"] == "2.0" for line in out.splitlines()), out

    @pytest.mark.parametrize("extra", [[], ["--learn"]], ids=["enforce", "learn"])
    def test_a_stop_before_the_session_loop_writes_the_stop_message_to_stderr(
        self, tmp_path, extra
    ):
        """The stop message is written when the interrupt arrives outside the message loop."""
        driver = (
            "import bawbel_gate.mux.proxy as proxy\n"
            "def interrupted(*args, **kwargs):\n"
            "    raise KeyboardInterrupt\n"
            "proxy.run_enforce = interrupted\n"
            "proxy.run_learn = interrupted\n"
            "from bawbel_gate.cli import main\n"
            "main()\n"
        )
        manifest = manifest_with_pin(tmp_path, None)
        gate_yaml = write_gate_yaml(tmp_path, manifest)
        proc = subprocess.run(
            [sys.executable, "-c", driver, "serve", "--config", str(gate_yaml), *extra],
            capture_output=True, text=True, timeout=30, cwd=tmp_path,
        )
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout == ""
        assert "stopped" in proc.stderr

    @pytest.mark.skipif(sys.platform == "win32", reason="a console interrupt is not a signal there")
    @pytest.mark.parametrize("extra", [[], ["--learn"]], ids=["enforce", "learn"])
    def test_ctrl_c_while_the_upstream_servers_start_leaves_stdout_empty(self, tmp_path, extra):
        manifest = manifest_with_pin(tmp_path, None)
        started = tmp_path / "upstream.started"
        # An upstream that never answers. It leaves a marker when the gate has started it, so the
        # interrupt arrives while the gate waits for it and not earlier.
        touch = f"import pathlib, sys; pathlib.Path({str(started)!r}).touch(); sys.stdin.read()"
        silent = ["-c", touch]
        gate_yaml = write_gate_yaml(tmp_path, manifest, upstream_args=silent)
        proc = subprocess.Popen(
            [*CLI, "serve", "--config", str(gate_yaml), *extra], cwd=tmp_path,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        watchdog = threading.Timer(25, proc.kill)
        watchdog.start()
        try:
            banner = proc.stderr.readline()
            while not started.exists() and proc.poll() is None:
                time.sleep(0.05)
            proc.send_signal(signal.SIGINT)
            out, err = proc.communicate(timeout=20)
        finally:
            watchdog.cancel()
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        assert "mode active" in banner
        assert out == "", out
        assert "stopped" in err
