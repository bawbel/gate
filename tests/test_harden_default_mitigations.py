"""`harden` finds its mitigations file after a pip install (#369, GATE-100).

`harden --mitigations` used to default to the relative path `mitigations/ave-mitigations.json`, a
file at the root of the repository that the wheel did not hold. After `pip install bawbel-gate`,
`bawbel-gate harden --ave AVE-2026-00041` ended with "mitigations file not found". The file is now
package data, the default is the packaged copy, and `--mitigations PATH` still overrides it. These
tests were committed failing, before the change.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from bawbel_gate._const import SCHEMA_AVE_MITIGATIONS_V1
from bawbel_gate.cli import main

try:  # the function is new in #369
    from bawbel_gate.integrity.harden import default_mitigations_path
except ImportError:  # pragma: no cover - before the change, so the tests fail as "not built"

    def default_mitigations_path() -> Path:  # type: ignore[misc]
        raise NotImplementedError("default_mitigations_path is not built yet")


REPO_ROOT = Path(__file__).resolve().parent.parent
REPO_FILE = REPO_ROOT / "mitigations" / "ave-mitigations.json"
AVE_ID = next(iter(json.loads(REPO_FILE.read_text(encoding="utf-8"))["mitigations"]))
IN_WHEEL = "bawbel_gate/mitigations/ave-mitigations.json"


def _manifest(path: Path) -> Path:
    path.write_text(yaml.safe_dump({
        "schema": "bawbel/capability-manifest/v1",
        "subject": {"kind": "mcp-server", "name": "github"},
        "provenance_class": "tool.response.github",
        "instruction_authority": "none",
        "trifecta": {"private_data": True, "untrusted_content": True, "external_comms": True},
        "grants": {"tools": [{"name": "*", "effect": "deny"}]},
    }), encoding="utf-8")
    return path


def _elsewhere(tmp_path: Path, monkeypatch) -> Path:
    """An empty working directory, which has no `mitigations/` in it."""
    where = tmp_path / "elsewhere"
    where.mkdir()
    monkeypatch.chdir(where)
    assert not (where / "mitigations").exists()
    return where


class TestTheDefaultMitigationsFile:
    def test_it_is_a_file_that_exists(self):
        assert default_mitigations_path().is_file()

    def test_in_a_checkout_it_is_the_file_of_the_repository(self):
        assert default_mitigations_path().read_bytes() == REPO_FILE.read_bytes()

    def test_it_does_not_depend_on_the_working_directory(self, tmp_path, monkeypatch):
        before = default_mitigations_path()
        _elsewhere(tmp_path, monkeypatch)
        assert default_mitigations_path() == before
        assert default_mitigations_path().is_file()

    def test_it_is_the_mitigations_map_that_harden_reads(self):
        data = json.loads(default_mitigations_path().read_text(encoding="utf-8"))
        assert data["schema"] == SCHEMA_AVE_MITIGATIONS_V1
        assert AVE_ID in data["mitigations"]
        assert data["mitigations"][AVE_ID]["manifest_stanza"]


class TestHardenWithNoMitigationsOption:
    def test_it_finds_the_default_from_a_directory_that_is_not_a_checkout(
        self, tmp_path, monkeypatch
    ):
        _elsewhere(tmp_path, monkeypatch)
        result = CliRunner().invoke(main, ["harden", "--ave", AVE_ID, "--allow-unreviewed"])
        assert result.exit_code == 0, result.output
        assert "not found" not in result.output
        assert f"AVE: {AVE_ID}" in result.output

    def test_it_merges_the_stanza_into_a_manifest(self, tmp_path, monkeypatch):
        manifest = _manifest(tmp_path / "m.cap.yaml")
        _elsewhere(tmp_path, monkeypatch)
        result = CliRunner().invoke(main, ["harden", "--ave", AVE_ID, "--manifest", str(manifest)])
        assert result.exit_code == 0, result.output
        assert "dry-run" in result.output
        assert "not found" not in result.output

    def test_the_help_says_that_the_default_is_the_packaged_file(self):
        result = CliRunner().invoke(main, ["harden", "--help"])
        assert result.exit_code == 0
        assert "packaged" in " ".join(result.output.split())


class TestTheMitigationsOptionOverridesTheDefault:
    def _other_file(self, tmp_path: Path) -> Path:
        data = json.loads(REPO_FILE.read_text(encoding="utf-8"))
        data["mitigations"] = {"AVE-2099-00001": data["mitigations"][AVE_ID]}
        other = tmp_path / "other-mitigations.json"
        other.write_text(json.dumps(data), encoding="utf-8")
        return other

    def test_a_file_that_the_option_names_is_the_one_that_is_read(self, tmp_path, monkeypatch):
        other = self._other_file(tmp_path)
        _elsewhere(tmp_path, monkeypatch)
        result = CliRunner().invoke(main, [
            "harden", "--ave", "AVE-2099-00001", "--allow-unreviewed", "--mitigations", str(other),
        ])
        assert result.exit_code == 0, result.output
        assert "AVE: AVE-2099-00001" in result.output

    def test_the_default_is_not_consulted_when_the_option_is_given(self, tmp_path, monkeypatch):
        other = self._other_file(tmp_path)
        _elsewhere(tmp_path, monkeypatch)
        result = CliRunner().invoke(main, [
            "harden", "--ave", AVE_ID, "--allow-unreviewed", "--mitigations", str(other),
        ])
        assert result.exit_code == 1
        assert "not found" in result.output and str(other) in result.output

    def test_a_path_that_does_not_exist_is_an_error_that_names_it(self, tmp_path, monkeypatch):
        _elsewhere(tmp_path, monkeypatch)
        result = CliRunner().invoke(main, [
            "harden", "--ave", AVE_ID, "--mitigations", "no-such-file.json",
        ])
        assert result.exit_code == 1
        assert "mitigations file not found: no-such-file.json" in result.output


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory) -> Path:
    from hatchling.build import build_wheel

    out = tmp_path_factory.mktemp("wheel")
    cwd = os.getcwd()
    os.chdir(REPO_ROOT)  # hatchling builds the project in the working directory
    try:
        name = build_wheel(str(out))
    finally:
        os.chdir(cwd)
    return out / name


class TestTheBuiltWheel:
    def test_it_holds_the_mitigations_file_of_the_repository(self, built_wheel):
        with zipfile.ZipFile(built_wheel) as wheel:
            assert IN_WHEEL in wheel.namelist()
            assert wheel.read(IN_WHEEL) == REPO_FILE.read_bytes()

    def test_it_still_holds_the_schemas(self, built_wheel):
        with zipfile.ZipFile(built_wheel) as wheel:
            assert "bawbel_gate/schemas/bawbel-ave-mitigations-v1.json" in wheel.namelist()

    def test_an_installed_copy_runs_harden_outside_the_repository(self, built_wheel, tmp_path):
        target = tmp_path / "site"
        installed = subprocess.run(  # nosec B603 # noqa: S603 -- fixed argv, no shell
            [sys.executable, "-m", "pip", "install", "--no-deps", "--no-index",
             "--disable-pip-version-check", "--target", str(target), str(built_wheel)],
            capture_output=True, text=True, timeout=300,
        )
        assert installed.returncode == 0, installed.stdout + installed.stderr
        assert (target / IN_WHEEL).is_file()

        away = tmp_path / "away"
        away.mkdir()
        env = {k: v for k, v in os.environ.items() if not k.startswith("BAWBEL")}
        env["PYTHONPATH"] = str(target)
        where = subprocess.run(  # nosec B603 # noqa: S603 -- fixed argv, no shell
            [sys.executable, "-c", "import bawbel_gate; print(bawbel_gate.__file__)"],
            cwd=away, env=env, capture_output=True, text=True, timeout=60,
        )
        assert where.returncode == 0, where.stderr
        assert Path(where.stdout.strip()).is_relative_to(target), where.stdout

        ran = subprocess.run(  # nosec B603 # noqa: S603 -- fixed argv, no shell
            [sys.executable, "-c", "from bawbel_gate.cli import main; main()",
             "harden", "--ave", AVE_ID, "--allow-unreviewed"],
            cwd=away, env=env, capture_output=True, text=True, timeout=60,
        )
        assert ran.returncode == 0, ran.stdout + ran.stderr
        assert f"AVE: {AVE_ID}" in ran.stdout
        assert "not found" not in ran.stdout + ran.stderr
