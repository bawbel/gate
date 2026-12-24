"""The two pages that show scanner output name the scanner release they show (#380, GATE-108).

`docs/TRY-IT.md` (scene 11) and `docs/SCANNER-AND-GATE.md` (steps 1 and 2) print what
`bawbel scan` printed. The runner of `docs/TRY-IT.md` replaces the scanner's version number before
it compares, and nothing runs `docs/SCANNER-AND-GATE.md`, so neither page said which release its
output came from, and a page could show one release while naming another. These tests need no
scanner: they compare the text of the pages with each other. Whether the output is still what the
scanner prints is the job of `tests/test_try_it_doc.py`, which runs scene 11 when `bawbel` is
installed. They were committed failing, before the pages were changed.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

DOCS = Path(__file__).resolve().parent.parent / "docs"
PAGES = ["TRY-IT.md", "SCANNER-AND-GATE.md"]
FENCED = re.compile(r"^```.*?^```", re.S | re.M)
NAMED = re.compile(r"`bawbel-scanner` (\d+\.\d+\.\d+)")
SHOWN = re.compile(r"Bawbel Scanner v(\d+\.\d+\.\d+)")


def _text(page: str) -> str:
    return (DOCS / page).read_text(encoding="utf-8")


def _named(page: str) -> list[str]:
    """The releases the prose names, as in "`bawbel-scanner` 1.4.0". Fenced blocks are not prose."""
    return sorted(set(NAMED.findall(FENCED.sub("", _text(page)))))


def _shown(page: str) -> list[str]:
    """The releases in the header of the output blocks, as in "Bawbel Scanner v1.4.0"."""
    return sorted(set(SHOWN.findall(_text(page))))


class TestTheScannerVersionOnThePages:
    @pytest.mark.parametrize("page", PAGES)
    def test_the_page_shows_scanner_output(self, page):
        assert _shown(page), f"{page} has no output with a 'Bawbel Scanner v' header"

    @pytest.mark.parametrize("page", PAGES)
    def test_the_page_names_one_scanner_release_in_its_prose(self, page):
        assert len(_named(page)) == 1, f"{page} names {_named(page)}"

    @pytest.mark.parametrize("page", PAGES)
    def test_the_output_the_page_shows_is_from_the_release_it_names(self, page):
        assert _shown(page) == _named(page)

    def test_the_two_pages_name_the_same_release(self):
        assert _named(PAGES[0]) == _named(PAGES[1])
        assert len(_named(PAGES[0])) == 1
