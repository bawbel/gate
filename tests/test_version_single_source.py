"""The package version is stated once, in src/bawbel_gate/__init__.py (#328)."""

from __future__ import annotations

import importlib.metadata
import re
import zipfile
from pathlib import Path

import bawbel_gate

REPO_ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")


def test_pyproject_states_no_version_of_its_own():
    assert not re.search(r"^version\s*=", PYPROJECT, re.M), "pyproject.toml has a static version"
    assert re.search(r'^dynamic\s*=\s*\["version"\]', PYPROJECT, re.M)
    hatch_version = r'^\[tool\.hatch\.version\]\npath = "src/bawbel_gate/__init__\.py"'
    assert re.search(hatch_version, PYPROJECT, re.M)


def test_the_package_version_equals_the_installed_metadata_version():
    # The CLI's --version and the server info the gate sends read the installed metadata.
    assert bawbel_gate.__version__ == importlib.metadata.version("bawbel-gate")


def test_the_wheel_metadata_version_equals_the_package_version(tmp_path, monkeypatch):
    from hatchling.build import build_wheel

    monkeypatch.chdir(REPO_ROOT)  # hatchling builds the project in the working directory
    wheel_name = build_wheel(str(tmp_path))
    with zipfile.ZipFile(tmp_path / wheel_name) as wheel:
        metadata_name = next(n for n in wheel.namelist() if n.endswith(".dist-info/METADATA"))
        metadata = wheel.read(metadata_name).decode("utf-8")
    match = re.search(r"^Version: (.+)$", metadata, re.M)
    assert match, "the wheel METADATA has no Version line"
    assert match.group(1) == bawbel_gate.__version__
    assert f"-{bawbel_gate.__version__}-" in wheel_name
