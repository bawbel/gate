"""The install commands lead with pipx, because pip refuses an externally managed Python (#337)."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
README = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
TRY_IT = (REPO_ROOT / "docs" / "TRY-IT.md").read_text(encoding="utf-8")

PIPX = "pipx install bawbel-gate"
PIPX_RC = "pipx install bawbel-gate==0.2.0rc1"
UV = "uv tool install bawbel-gate"
PIP = "pip install bawbel-gate"
PIP_RC = "pip install --pre bawbel-gate"


def _first_bash_block(text: str) -> str:
    match = re.search(r"^```bash\n(.*?)^```$", text, re.S | re.M)
    assert match, "no bash block"
    return match.group(1)


def _install_section() -> str:
    match = re.search(r"^### Install\n(.*?)(?=^### )", README, re.S | re.M)
    assert match, "README.md has no Install section"
    return match.group(1)


def _line_of(block: str, command: str) -> tuple[int, str]:
    for number, line in enumerate(block.splitlines()):
        if line.split("#")[0].strip() == command:
            return number, line
    raise AssertionError(f"{command!r} is not a line of the block:\n{block}")


def _leads_with_pipx(block: str) -> None:
    pipx, uv, pip = (_line_of(block, c) for c in (PIPX, UV, PIP))
    assert pipx[0] < uv[0] < pip[0], "the order is pipx, uv tool, pip"
    assert "alternative" in uv[1]
    assert "virtualenv" in pip[1]


def test_the_first_code_block_of_the_readme_leads_with_pipx():
    block = _first_bash_block(README)
    _leads_with_pipx(block)
    assert block.splitlines()[0].strip() == PIPX


def test_the_first_code_block_keeps_the_release_candidate_lines():
    block = _first_bash_block(README)
    assert "release candidate" in _line_of(block, PIPX_RC)[1]
    assert "release candidate" in _line_of(block, PIP_RC)[1]


def test_the_install_section_leads_with_pipx():
    block = _first_bash_block(_install_section())
    _leads_with_pipx(block)
    assert block.splitlines()[0].strip() == PIPX


def test_the_install_section_keeps_the_release_candidate_commands():
    section = " ".join(_install_section().split())
    assert re.search(r"release candidate: `" + re.escape(PIPX_RC) + "`", section)
    assert f"`{PIP_RC}`" in section


def test_the_install_section_says_the_client_needs_bawbel_gate_on_path():
    section = " ".join(_install_section().split())
    assert "MCP client" in section and "`PATH`" in section
    assert "pipx ensurepath" in section


def test_the_trouble_with_pip_is_named_where_the_reader_meets_it():
    section = _install_section()
    assert "externally-managed-environment" in section and "PEP 668" in section


def test_the_try_it_setup_names_pipx_and_uv_for_a_reader_without_a_virtualenv():
    setup = re.search(r"^## Set up\n(.*?)(?=^## )", TRY_IT, re.S | re.M).group(1)
    assert PIPX in setup and UV in setup
    assert "python3 -m venv .venv" in setup and "pip install bawbel-gate bawbel-scanner" in setup
