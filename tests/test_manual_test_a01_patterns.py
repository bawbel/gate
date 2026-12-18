"""Step A-01 of scripts/manual_test.sh accepts a pre-release build and honours PYTHON (#335).

The patterns are read out of the step and run with `grep -E -q -e`, the way the script's own
check() runs them. The PYTHON tests run the step's first command and the script's run_block.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="manual_test.sh runs on Linux and macOS"
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (REPO_ROOT / "scripts" / "manual_test.sh").read_text(encoding="utf-8")
GUIDE = (REPO_ROOT / "docs" / "MANUAL-TEST.md").read_text(encoding="utf-8")


def _step_a01() -> str:
    match = re.search(r"^step A-01 .*?(?=^step )", SCRIPT, re.S | re.M)
    assert match, "no step A-01 in scripts/manual_test.sh"
    return match.group(0)


def _run_block_lines() -> list[str]:
    block = re.search(r"^run <<'RUN_END'\n(.*?)^RUN_END$", _step_a01(), re.S | re.M)
    assert block
    return block.group(1).splitlines()


def _has_patterns() -> list[str]:
    block = re.search(r"^expect <<'EXP_END'\n(.*?)^EXP_END$", _step_a01(), re.S | re.M)
    assert block
    return [line[len("has "):] for line in block.group(1).splitlines() if line.startswith("has ")]


def _pattern(marker: str) -> str:
    found = [p for p in _has_patterns() if marker in p]
    assert len(found) == 1, (marker, found)
    return found[0]


def _grep(pattern: str, text: str) -> bool:
    done = subprocess.run(["grep", "-E", "-q", "-e", pattern], input=text, text=True, timeout=30)
    return done.returncode == 0


WHEEL = "bawbel_gate-{}-py3-none-any.whl"
VERSIONS = ["0.2.0rc1", "0.2.0", "0.1.1", "0.2.0a1", "0.2.0.post1", "0.2.0.dev3"]


@pytest.mark.parametrize("version", VERSIONS)
def test_the_wheel_pattern_accepts_the_file_name_of_a_pep_440_version(version):
    assert _grep(_pattern("py3-none-any"), WHEEL.format(version) + "\n")


@pytest.mark.parametrize("name", [
    "bawbel_gate--py3-none-any.whl",
    "bawbel_gate-py3-none-any.whl",
    "bawbel_gate-rc1-py3-none-any.whl",
    "bawbel_gate-0.2.0rc1-py3-none-any.tar.gz",
])
def test_the_wheel_pattern_rejects_what_is_not_a_wheel_of_this_package(name):
    assert not _grep(_pattern("py3-none-any"), name + "\n")


@pytest.mark.parametrize("version", VERSIONS)
def test_the_version_pattern_accepts_a_pep_440_version(version):
    assert _grep(_pattern("^bawbel-gate, version"), f"bawbel-gate, version {version}\n")


@pytest.mark.parametrize("line", [
    "bawbel-gate, version 0.2", "bawbel-gate, version 0.2.0-anything", "bawbel-gate, version",
    "bawbel-gate, version 0.2.0 and more", "bawbel-gate, version rc1",
])
def test_the_version_pattern_rejects_what_is_not_a_version(line):
    assert not _grep(_pattern("^bawbel-gate, version"), line + "\n")


def _venv_line() -> str:
    lines = [ln for ln in _run_block_lines() if " -m venv " in ln]
    assert len(lines) == 1, lines
    return lines[0]


def _fake_python(tmp_path: Path, name: str) -> tuple[Path, Path]:
    log = tmp_path / f"{name}.log"
    fake = tmp_path / name
    fake.write_text(f'#!/bin/sh\necho "$@" >> "{log}"\nexit 0\n', encoding="utf-8")
    fake.chmod(0o755)
    return fake, log


def test_python_picks_the_interpreter_that_creates_the_virtualenv(tmp_path):
    fake, log = _fake_python(tmp_path, "my-python")
    env = {"PATH": "/usr/bin:/bin", "PYTHON": str(fake), "VENV": str(tmp_path / "venv")}
    subprocess.run(["bash", "-c", _venv_line()], env=env, check=True, timeout=30)
    assert log.read_text(encoding="utf-8").strip() == f"-m venv {tmp_path / 'venv'}"


def test_without_python_the_virtualenv_is_made_by_python3(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake, log = _fake_python(bindir, "python3")
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "VENV": str(tmp_path / "venv")}
    subprocess.run(["bash", "-c", _venv_line()], env=env, check=True, timeout=30)
    assert log.read_text(encoding="utf-8").strip() == f"-m venv {tmp_path / 'venv'}"


def _run_block_sees(tmp_path: Path, python: str | None) -> str:
    """The value of $PYTHON inside a step, run by the script's own run_block."""
    function = re.search(r"^run_block\(\) \{\n.*?^\}$", SCRIPT, re.S | re.M)
    assert function
    env = {"PATH": "/usr/bin:/bin", "BASE": str(tmp_path), "WORKD": str(tmp_path / "w"),
           "HOMEDIR": str(tmp_path / "h"), "OUTD": str(tmp_path / "o"), "VENV": str(tmp_path / "v"),
           "REPO": str(REPO_ROOT), "TIMEOUT": ""}
    if python is not None:
        env["PYTHON"] = python
    out = tmp_path / "out.txt"
    program = f'{function.group(0)}\nrun_block \'echo "PYTHON=[$PYTHON]"\' "{out}"\n'
    subprocess.run(["bash", "-c", program], env=env, check=True, timeout=60)
    return out.read_text(encoding="utf-8").strip()


def test_run_block_hands_python_to_the_step(tmp_path):
    python = "/opt/python/bin/python3.12"
    assert _run_block_sees(tmp_path, python) == f"PYTHON=[{python}]"


def test_run_block_hands_python3_to_the_step_when_python_is_not_set(tmp_path):
    assert _run_block_sees(tmp_path, None) == "PYTHON=[python3]"


def test_the_guide_shows_the_venv_command_of_the_step():
    assert _venv_line() in GUIDE
