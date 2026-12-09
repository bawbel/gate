"""A capability manifest cannot select an approval channel that is not implemented (#306)."""

import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from bawbel_gate.cli import main
from bawbel_gate.mux.config import ApprovalConfig, ConfigError
from bawbel_gate.policy.manifest import ManifestError, load_manifest

FIXTURES = Path(__file__).parent / "fixtures"


def _manifest(tmp_path, channel, *, member=True):
    raw = yaml.safe_load((FIXTURES / "proxy_test.cap.yaml").read_text(encoding="utf-8"))
    if member:
        raw["approval"] = {"channel": channel}
    path = tmp_path / "m.cap.yaml"
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    return path


def _serve(tmp_path, manifest, *extra):
    server = {
        "name": "files", "command": sys.executable, "manifest": str(manifest),
        "args": [str(FIXTURES / "fake_mcp_server.py")],
    }
    gate = {
        "schema": "bawbel/gate-config/v1", "audit_log": str(tmp_path / "a.jsonl"),
        "servers": [server],
    }
    (tmp_path / "gate.yaml").write_text(yaml.safe_dump(gate), encoding="utf-8")
    run = [sys.executable, "-c", "from bawbel_gate.cli import main; main()",
           "serve", "-c", "gate.yaml", *extra]
    return subprocess.run(run, input="", capture_output=True, text=True, timeout=30, cwd=tmp_path)


@pytest.mark.parametrize("channel", ["webhook", "slack"])
class TestManifestApprovalChannel:
    def test_load_manifest_refuses_it(self, tmp_path, channel):
        message = f"approval.channel '{channel}' is not implemented"
        with pytest.raises(ManifestError, match=message):
            load_manifest(_manifest(tmp_path, channel), "files")

    @pytest.mark.parametrize("extra", [(), ("--learn",)], ids=["enforce", "learn"])
    def test_serve_exits_1_with_one_stderr_line_naming_the_member(self, tmp_path, channel, extra):
        proc = _serve(tmp_path, _manifest(tmp_path, channel), *extra)
        named = [ln for ln in proc.stderr.splitlines() if "approval.channel" in ln]
        assert proc.returncode == 1
        assert len(named) == 1 and f"approval.channel '{channel}' is not implemented" in named[0]
        assert "Traceback" not in proc.stderr

    def test_lint_reports_it_and_keeps_the_exit_code(self, tmp_path, channel):
        _manifest(tmp_path, channel)
        result = CliRunner().invoke(main, ["lint", str(tmp_path)])
        assert f"W-UNENFORCED approval.channel ({channel})" in result.output
        assert result.exit_code == 0


@pytest.mark.parametrize("member", [True, False], ids=["terminal", "no-member"])
def test_a_manifest_with_the_terminal_channel_or_no_approval_member_loads(tmp_path, member):
    manifest = load_manifest(_manifest(tmp_path, "terminal", member=member), "files")
    assert manifest.server == "files"


@pytest.mark.parametrize("extra", [(), ("--learn",)], ids=["enforce", "learn"])
def test_a_manifest_that_does_not_load_is_one_stderr_line_and_exit_1_not_a_traceback(
    tmp_path, extra
):
    raw = yaml.safe_load((FIXTURES / "proxy_test.cap.yaml").read_text(encoding="utf-8"))
    raw["grants"]["tools"].append({"name": "get_file", "effect": "deny"})  # a duplicate grant name
    bad = tmp_path / "bad.cap.yaml"
    bad.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    proc = _serve(tmp_path, bad, *extra)
    assert proc.returncode == 1
    assert "duplicate exact grant names" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_the_unknown_channel_message_does_not_offer_the_reserved_names():
    with pytest.raises(ConfigError) as refused:
        ApprovalConfig(channel="console")
    assert "webhook" not in str(refused.value) and "slack" not in str(refused.value)
