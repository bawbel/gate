"""The README shows an animation of the gate under the first paragraph (#404).

The image is a file of this repository, docs/images/gate-demo.gif. The README links it by its
address on the main branch, because the page that PyPI shows is built from the README and cannot
use a path of the repository. So the link works once the release is on main, and these tests pin
that the file is where the link says it is, that it is a GIF, and that it is small enough for the
repository (the hook that refuses added files stops at 500 KB).
"""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
README = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
IMAGE = REPO_ROOT / "docs" / "images" / "gate-demo.gif"
ADDRESS = "https://raw.githubusercontent.com/bawbel/gate/main/docs/images/gate-demo.gif"
LINE = (
    "![Demo of bawbel-gate: an agent and its sub-agent make five tool calls. The gate allows two, "
    "denies three, and records each decision in a hash-chained log.](" + ADDRESS + ")"
)


def test_the_readme_has_the_demo_line_below_its_first_paragraph():
    blocks = README.split("\n\n")
    assert blocks[0].startswith("# bawbel-gate")
    assert blocks[1].startswith("Runtime enforcement for MCP agents.")
    assert blocks[2] == LINE, blocks[2][:120]
    assert README.count(ADDRESS) == 1


def test_the_demo_line_is_ascii_and_has_no_dash_character():
    assert LINE.isascii()
    assert "–" not in LINE and "—" not in LINE


def test_the_file_the_readme_links_is_in_the_repository_and_is_a_gif():
    assert ADDRESS.endswith("/main/" + IMAGE.relative_to(REPO_ROOT).as_posix())
    assert IMAGE.is_file(), "docs/images/gate-demo.gif is not in the repository"
    assert IMAGE.read_bytes()[:6] in (b"GIF87a", b"GIF89a")


def test_the_file_is_under_500_kb():
    assert IMAGE.is_file(), "docs/images/gate-demo.gif is not in the repository"
    assert IMAGE.stat().st_size < 500 * 1024, IMAGE.stat().st_size
