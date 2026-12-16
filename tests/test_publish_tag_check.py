"""publish.yml fails the build unless the release tag is the built version (#328).

The step's own script is run here against a stand-in wheel. Nothing is built or fetched.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import yaml

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "publish.yml"
BUILT_VERSION = "0.2.0rc1"


def _build_steps() -> list[dict]:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["build"]["steps"]


def _tag_step() -> dict:
    steps = [s for s in _build_steps() if "tag" in s.get("name", "").lower()]
    assert len(steps) == 1, "the build job needs one step that checks the release tag"
    return steps[0]


def _index(predicate) -> int:
    return next(i for i, s in enumerate(_build_steps()) if predicate(s))


def test_the_tag_check_runs_after_the_build_and_before_the_upload():
    tag_step = _build_steps().index(_tag_step())
    built = _index(lambda s: s.get("run", "").strip() == "python -m build")
    upload = _index(lambda s: s.get("uses", "").startswith("actions/upload-artifact@"))
    assert built < tag_step < upload


def test_the_tag_reaches_the_script_through_an_environment_variable():
    step = _tag_step()
    assert list(step["env"].values()) == ["${{ github.event.release.tag_name }}"]
    assert "${{" not in step["run"], "an expression inside the script is a script injection"


def _wheel_dir(root: Path) -> Path:
    dist = root / "dist"
    dist.mkdir()
    with zipfile.ZipFile(dist / f"bawbel_gate-{BUILT_VERSION}-py3-none-any.whl", "w") as wheel:
        wheel.writestr(
            f"bawbel_gate-{BUILT_VERSION}.dist-info/METADATA",
            f"Metadata-Version: 2.4\nName: bawbel-gate\nVersion: {BUILT_VERSION}\n",
        )
    return root


def _run_check(root: Path, tag: str) -> subprocess.CompletedProcess:
    step = _tag_step()
    code = re.search(r"<<'(\w+)'\n(.*)\n\1\s*$", step["run"], re.S).group(2)
    env = {**os.environ, next(iter(step["env"])): tag}
    return subprocess.run(
        [sys.executable, "-c", code], cwd=root, env=env, capture_output=True, text=True, timeout=60
    )


def test_the_matching_tag_passes(tmp_path):
    done = _run_check(_wheel_dir(tmp_path), f"v{BUILT_VERSION}")
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize(
    "tag", ["v0.2.0", "v0.2.0rc2", "v0.1.1", f"vv{BUILT_VERSION}", "", "v"],
    ids=["final", "other-rc", "older", "two-v", "empty", "only-v"],
)
def test_a_tag_that_is_not_the_built_version_fails(tmp_path, tag):
    done = _run_check(_wheel_dir(tmp_path), tag)
    assert done.returncode != 0
    assert BUILT_VERSION in done.stderr and repr(tag) in done.stderr, done.stderr
