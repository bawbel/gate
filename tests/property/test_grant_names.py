"""A grant may name a tool with a hyphen or a dot, and the name is compared as text (issue #431).

DESIGN.md 4.2 gives the pattern of a grant name, `^([a-zA-Z0-9_.-]+|\\*)$`, and 5.2, step 1, says
that a grant is selected when its name is equal, as text, to the tool name. `.` and `-` are
characters of the name: not a wildcard, not a separator, not a range. These tests were committed
before the change to the schema that makes them pass.
"""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path

import pytest
import yaml
from hypothesis import example, given, settings
from hypothesis import strategies as st

from bawbel_gate.policy.manifest import ManifestError, load_manifest
from tests.pin_helpers import BASE_MANIFEST

ROOT = Path(__file__).resolve().parents[2]
NAME = re.compile(r"[A-Za-z0-9_.\-]+")


def _load(grant_names: list[str]):
    """Load the base manifest with these grants, each `allow`, and `*` with `deny` last."""
    raw = yaml.safe_load(BASE_MANIFEST.read_text(encoding="utf-8"))
    raw["grants"]["tools"] = [
        *({"name": name, "effect": "allow"} for name in grant_names),
        {"name": "*", "effect": "deny"},
    ]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "files.cap.yaml"
        path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
        return load_manifest(path, "files")


def _outside_the_pattern(name: str) -> bool:
    """A name that the schema must refuse. One trailing new line is left out: the check of the
    schema (Python `re.search`, where `$` also matches before a final new line) lets it through
    for the old pattern as well, and this issue does not change that."""
    body = name[:-1] if name.endswith("\n") else name
    return NAME.fullmatch(body) is None and name != "*"


GOOD_NAMES = st.from_regex(r"[A-Za-z0-9_.\-]{1,40}", fullmatch=True)
ANY_TEXT = st.text(max_size=40)


class TestAGrantNameOfThePattern:
    @pytest.mark.parametrize(
        "name",
        ["list-files", "list.files", "a.b-c_d", "get-item", "v1.2.3", "-", ".", "..", "-x", "x-"],
    )
    def test_a_name_with_a_hyphen_or_a_dot_loads(self, name):
        manifest = _load([name])
        assert manifest.match_grant(name).name == name

    @settings(max_examples=150, deadline=None)
    @given(name=GOOD_NAMES)
    def test_any_name_of_the_pattern_loads_and_is_selected_for_its_tool(self, name):
        grant = _load([name]).match_grant(name)
        assert grant is not None and grant.name == name and grant.effect == "allow"

    @settings(max_examples=150, deadline=None)
    @given(name=ANY_TEXT.filter(_outside_the_pattern))
    @example(name="get issue")
    @example(name="list files")
    @example(name="caf\u00e9")
    @example(name="")
    @example(name="a*")
    @example(name="*a")
    @example(name="**")
    @example(name="a.*")
    @example(name="get/issue")
    def test_a_name_outside_the_pattern_is_refused(self, name):
        with pytest.raises(ManifestError):
            _load([name])

    def test_a_lone_star_is_still_the_wildcard(self):
        manifest = _load(["get_item"])
        assert manifest.match_grant("anything-else").name == "*"


class TestTheNameIsComparedAsTextAndNothingElse:
    @pytest.mark.parametrize(
        ("name", "other"),
        [
            ("list.files", "listXfiles"), ("list.files", "list_files"),
            ("list.files", "list-files"), ("list.files", "list files"),
            ("list.files", "list.filesX"), ("list.files", "LIST.FILES"),
            ("get-item", "get_item"), ("get-item", "get item"), ("get-item", "getXitem"),
            ("get-item", "get--item"), ("a.b", "a.bc"), ("a.b", "a"), ("a-b", "a-"),
            ("x.", "x"), (".x", "x"), ("a.*", "a.b"), ("a-*", "a-b"),
        ],
    )
    def test_a_grant_matches_no_tool_but_the_one_it_names(self, name, other):
        grants = [name] if NAME.fullmatch(name) else []
        manifest = _load(grants)
        assert manifest.match_grant(other).name == "*"

    @settings(max_examples=200, deadline=None)
    @given(name=GOOD_NAMES, other=ANY_TEXT)
    @example(name="list.files", other="listXfiles")
    @example(name="get-item", other="get_item")
    def test_a_tool_name_that_is_not_equal_is_never_selected_by_the_grant(self, name, other):
        selected = _load([name]).match_grant(other)
        assert (selected.name == name) == (other == name)

    @settings(max_examples=100, deadline=None)
    @given(names=st.lists(GOOD_NAMES, min_size=2, max_size=6, unique=True))
    def test_each_of_several_grants_is_selected_for_its_own_tool_only(self, names):
        manifest = _load(names)
        for name in names:
            assert manifest.match_grant(name).name == name


class TestTheSchemaAndTheDesignCarryOnePattern:
    PATTERN = "^([a-zA-Z0-9_.-]+|\\\\*)$"

    def test_the_schema_file_holds_the_pattern(self):
        schema = json.loads((ROOT / "schemas" / "capability-manifest-v1.json").read_text("utf-8"))
        pattern = schema["$defs"]["toolGrant"]["properties"]["name"]["pattern"]
        assert pattern == "^([a-zA-Z0-9_.-]+|\\*)$"

    def test_design_4_2_holds_the_same_pattern(self):
        text = (ROOT / "DESIGN.md").read_text(encoding="utf-8")
        assert f'"name": {{"type": "string", "pattern": "{self.PATTERN}"}}' in text
