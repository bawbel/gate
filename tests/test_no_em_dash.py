"""Nothing the gate prints, logs or writes contains an em dash or an en dash.

Text the gate prints is copied into documents and issues, and this repository's text rules do not
allow the character. The source is scanned, the help text of every command is read, and the two
messages that were found are produced and read. No network is used.
"""

from __future__ import annotations

import io
import os
import shutil
import sys
from pathlib import Path

import click
from click.testing import CliRunner

from bawbel_gate import cli
from bawbel_gate.policy import approval

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src" / "bawbel_gate"
FIXTURES = REPO_ROOT / "tests" / "fixtures"
DASHES = (chr(0x2014), chr(0x2013))
TEXT_SUFFIXES = {".py", ".html", ".js", ".json", ".yaml", ".md"}


def _has_dash(text: str) -> bool:
    return any(dash in text for dash in DASHES)


def test_no_dash_character_anywhere_in_the_source():
    found = []
    for path in sorted(SRC.rglob("*")):
        if not path.is_file() or path.suffix not in TEXT_SUFFIXES:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if _has_dash(line):
                found.append(f"{path.relative_to(REPO_ROOT)}:{number}: {line.strip()[:80]}")
    assert not found, "dash characters in src/:\n" + "\n".join(found)


def _commands(command: click.Command, prefix: tuple[str, ...] = ()):
    yield prefix
    if isinstance(command, click.Group):
        for name, sub in sorted(command.commands.items()):
            yield from _commands(sub, prefix + (name,))


def test_the_help_text_of_every_command_has_no_dash_character():
    runner = CliRunner()
    checked = 0
    for path in _commands(cli.main):
        result = runner.invoke(cli.main, [*path, "--help"])
        assert result.exit_code == 0, (path, result.output)
        assert not _has_dash(result.output), f"{' '.join(path) or 'bawbel-gate'} --help"
        checked += 1
    assert checked >= 10, "the walk should reach every command and subcommand"


def test_the_learning_mode_banner_has_no_dash_character(tmp_path):
    for name in ("fake_mcp_server.py", "proxy_test.cap.yaml"):
        shutil.copy(FIXTURES / name, tmp_path / name)
    (tmp_path / "gate.yaml").write_text(
        "schema: bawbel/gate-config/v1\n"
        "audit_log: gate.audit.jsonl\n"
        "servers:\n"
        "  - name: files\n"
        f"    command: {sys.executable}\n"
        "    args: [fake_mcp_server.py]\n"
        "    manifest: proxy_test.cap.yaml\n",
        encoding="utf-8",
    )
    cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        result = CliRunner().invoke(cli.main, ["serve", "-c", "gate.yaml", "--learn"], input="")
    finally:
        os.chdir(cwd)
    assert "learning mode active" in result.output, result.output
    assert not _has_dash(result.output)


class _Terminal(io.TextIOWrapper):
    """Standard input that is a terminal, over a pipe that the test never writes to."""

    def isatty(self) -> bool:
        return True


def test_the_approval_timeout_message_has_no_dash_character(monkeypatch):
    read_end, write_end = os.pipe()
    monkeypatch.setattr(sys, "stdin", _Terminal(os.fdopen(read_end, "rb")))
    shown: list[str] = []
    try:
        outcome = approval.request_approval(
            "send_report", {}, {"tool.response.x"}, "trifecta_third_leg", [],
            timeout_s=0.2, output_fn=shown.append,
        )
    finally:
        os.close(write_end)
    assert outcome == "approval_timeout"
    assert any("approval timeout" in text for text in shown), shown
    assert not any(_has_dash(text) for text in shown), shown


def test_the_approval_unavailable_message_has_no_dash_character(monkeypatch):
    read_end, write_end = os.pipe()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(os.fdopen(read_end, "rb")))
    shown: list[str] = []
    try:
        outcome = approval.request_approval(
            "send_report", {}, {"tool.response.x"}, "trifecta_third_leg", [],
            timeout_s=0.2, output_fn=shown.append,
        )
    finally:
        os.close(write_end)
    assert outcome == "approval_unavailable"
    assert any("approval unavailable" in text for text in shown), shown
    assert not any(_has_dash(text) for text in shown), shown
