"""A capability manifest cannot select an approval channel that is not implemented."""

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


def _manifest(tmp_path, channel):
    raw = yaml.safe_load((FIXTURES / "proxy_test.cap.yaml").read_text(encoding="utf-8"))
    raw["approval"] = {"channel": channel}
    path = tmp_path / "m.cap.yaml"
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    return path


@pytest.mark.parametrize("channel", ["webhook", "slack"])
class TestManifestApprovalChannel:
    def test_load_manifest_refuses_it(self, tmp_path, channel):
        with pytest.raises(ManifestError, match=f"approval.channel '{channel}' is not implemented"):
            load_manifest(_manifest(tmp_path, channel), "files")

    def test_serve_exits_1_with_one_stderr_line_naming_the_member(self, tmp_path, channel):
        server = {"name": "files", "command": sys.executable, "manifest": str(_manifest(tmp_path, channel)),
                  "args": [str(FIXTURES / "fake_mcp_server.py")]}
        gate = {"schema": "bawbel/gate-config/v1", "audit_log": str(tmp_path / "a.jsonl"), "servers": [server]}
        (tmp_path / "gate.yaml").write_text(yaml.safe_dump(gate), encoding="utf-8")
        run = [sys.executable, "-c", "from bawbel_gate.cli import main; main()", "serve", "-c", "gate.yaml"]
        proc = subprocess.run(run, input="", capture_output=True, text=True, timeout=30, cwd=tmp_path)
        lines = [line for line in proc.stderr.splitlines() if line]
        assert proc.returncode == 1 and len(lines) == 1
        assert f"approval.channel '{channel}' is not implemented" in lines[0]

    def test_lint_reports_it(self, tmp_path, channel):
        _manifest(tmp_path, channel)
        assert f"W-UNENFORCED approval.channel ({channel})" in CliRunner().invoke(
            main, ["lint", str(tmp_path)]).output


def test_the_unknown_channel_message_does_not_offer_the_reserved_names():
    with pytest.raises(ConfigError) as refused:
        ApprovalConfig(channel="console")
    assert "webhook" not in str(refused.value) and "slack" not in str(refused.value)
