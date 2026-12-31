"""Every place that states the version of this package says the version in `__init__.py` (#370).

The version has one source, `src/bawbel_gate/__init__.py` (`tests/test_version_single_source.py`).
A release has to change the places below as well, and rc1 shipped with four of them disagreeing.
Each test names the place, so a version change that misses one fails with its name.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
README = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
CHANGELOG = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
TRY_IT = (REPO_ROOT / "docs" / "TRY-IT.md").read_text(encoding="utf-8")
SECURITY = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
INIT = (REPO_ROOT / "src" / "bawbel_gate" / "__init__.py").read_text(encoding="utf-8")

VERSION = re.search(r'^__version__ = "([^"]+)"$', INIT, re.M).group(1)  # type: ignore[union-attr]
SERIES = ".".join(VERSION.split(".")[:2])  # 0.2 for 0.2.0 and for 0.2.0rc2
COMPARE = "https://github.com/bawbel/gate/compare"


def _github_anchor(heading: str) -> str:
    """The anchor GitHub gives a heading: lower case, punctuation dropped, spaces to hyphens."""
    kept = re.sub(r"[^a-z0-9 \-]", "", heading.lower())
    return kept.replace(" ", "-")


def _status_heading() -> str:
    found = re.search(r"^## (Status: .*)$", README, re.M)
    assert found, "README.md has no '## Status:' heading"
    return found.group(1)


def test_the_readme_status_heading_names_the_version():
    assert VERSION in _status_heading(), _status_heading()


def test_the_status_badge_names_the_version_and_links_to_the_status_heading():
    badge = next(ln for ln in README.splitlines() if ln.startswith("[![Status]"))
    assert f"({VERSION})" in badge, badge
    anchor = _github_anchor(_status_heading())
    assert badge.endswith(f"](https://github.com/bawbel/gate#{anchor})"), (badge, anchor)


def test_the_readme_install_commands_name_the_version():
    first_block = re.search(r"^```bash\n(.*?)^```$", README, re.S | re.M).group(1)  # type: ignore[union-attr]
    assert f"pipx install bawbel-gate=={VERSION}" in first_block
    install = re.search(r"^### Install\n(.*?)(?=^### )", README, re.S | re.M).group(1)  # type: ignore[union-attr]
    assert f"`pipx install bawbel-gate=={VERSION}`" in " ".join(install.split())


def test_every_server_version_in_the_try_it_page_is_the_version():
    found = re.findall(r'"serverInfo":\{"name":"bawbel-gate","version":"([^"]+)"\}', TRY_IT)
    assert found, "docs/TRY-IT.md shows no serverInfo of the gate"
    assert set(found) == {VERSION}, found


def test_the_changelog_has_a_dated_section_for_the_version_right_below_unreleased():
    headings = re.findall(r"^## \[([^\]]+)\](?: - (\d{4}-\d{2}-\d{2}))?$", CHANGELOG, re.M)
    names = [name for name, _ in headings]
    assert names[:2] == ["Unreleased", VERSION], names
    assert dict(headings)[VERSION], f"the section for {VERSION} has no date"


def test_the_changelog_links_compare_each_version_with_the_one_before():
    names = re.findall(r"^## \[([^\]]+)\]", CHANGELOG, re.M)
    previous = names[2]
    assert f"[Unreleased]: {COMPARE}/v{VERSION}...HEAD" in CHANGELOG
    assert f"[{VERSION}]: {COMPARE}/v{previous}...v{VERSION}" in CHANGELOG


def test_the_try_it_page_says_which_release_series_it_targets():
    assert f"**alpha software** ({SERIES}.x, pre-release)" in TRY_IT
    assert f"- **Alpha.** {SERIES}.x, pre-release." in TRY_IT


def test_the_try_it_page_says_what_bawbel_gate_version_prints():
    shown = re.findall(r"^bawbel-gate, version (\S+)$", TRY_IT, re.M)
    assert shown == [VERSION], shown
    assert f"This page targets {VERSION}." in TRY_IT


def test_the_try_it_page_names_the_version_it_targets():
    assert f"**Which version this page targets.** `bawbel-gate` {VERSION}." in TRY_IT


def test_the_security_policy_names_the_series_that_gets_fixes():
    assert f"| Latest release ({SERIES}.x) | yes |" in SECURITY
