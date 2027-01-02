"""The grants that `learn synthesize` writes load (DESIGN.md 7.5, issue #431).

Before the change, a tool named `list-files` got a grant that `load_manifest` refused, and so did a
tool with a space in its name. Now a tool with a hyphen or a dot gets its grant, and a tool whose
name cannot be a grant name gets no grant and one line on standard error. A draft that the
loader would refuse for another reason (a server name that `subject.name` does not accept, two
records for one tool) is not written, and one line says so. The tests of the last part were
committed before the code that makes them pass.
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import tempfile
from pathlib import Path

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from bawbel_gate.learn.synthesize import synthesize_manifests
from bawbel_gate.policy.manifest import load_manifest

GRANT_NAME = re.compile(r"[A-Za-z0-9_.\-]+")
ARG = {"arg_path": "text", "value_type": "str", "length_bucket": "1-8", "char_class": "alpha"}


def _records(*pairs: tuple[str, object]) -> list[dict]:
    return [
        {"server": server, "tool": tool, "call_count": 1, "last_seen": "2026-01-01",
         "arg_observations": [ARG]}
        for server, tool in pairs
    ]


def _synthesize(records: list[dict]) -> tuple[dict[str, Path], str, str]:
    """Run the synthesizer in a fresh directory. Return the files by server name, the text of
    standard error and the text of standard output."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        obs = root / "obs.jsonl"
        obs.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            written = synthesize_manifests(obs, root / "out")
        # read everything before the directory goes away
        texts = {p.name.removesuffix(".cap.yaml"): p.read_text(encoding="utf-8") for p in written}
        loaded = {}
        for name, text in texts.items():
            path = root / f"check-{name}.cap.yaml"
            path.write_text(text, encoding="utf-8")
            loaded[name] = load_manifest(path, name)  # raises if the draft does not load
        return {name: loaded[name] for name in loaded}, err.getvalue(), out.getvalue()


def _grant_names(manifest) -> list[str]:
    return [g.name for g in manifest.grants]


def _grantable(pairs, server) -> list[str]:
    return [t for s, t in pairs if s == server and isinstance(t, str) and GRANT_NAME.fullmatch(t)]


def _count_grantable(pairs, server) -> int:
    return len(_grantable(pairs, server))


def _grantable_set(pairs, server) -> set[str]:
    return set(_grantable(pairs, server))


class TestANameWithAHyphenOrADot:
    def test_a_read_tool_and_a_change_tool_with_a_hyphen_or_a_dot_get_their_grants(self):
        files, err, _ = _synthesize(_records(
            ("srv", "list-files"), ("srv", "read.file"), ("srv", "delete-all"), ("srv", "get_item"),
        ))
        grants = {g.name: g.effect for g in files["srv"].grants}
        assert grants == {
            "list-files": "allow", "read.file": "allow", "delete-all": "approve",
            "get_item": "allow", "*": "deny",
        }
        assert err == ""


class TestAToolThatCannotBeAGrantNameGetsNoGrant:
    @pytest.mark.parametrize(
        "name",
        ["get issue", "get/issue", "get:issue", "get_issue ", "caf\u00e9", "list_files;drop",
         "get\u200bdelete", "*", "a*", ""],
    )
    def test_no_grant_one_line_and_the_rest_of_the_draft_is_written(self, name):
        files, err, _ = _synthesize(_records(("srv", "get_item"), ("srv", name)))
        assert _grant_names(files["srv"]) == ["get_item", "*"]
        lines = [line for line in err.splitlines() if "no grant" in line]
        assert len(lines) == 1 and "srv" in lines[0]

    def test_a_name_with_a_new_line_or_an_escape_is_written_escaped_on_one_line(self):
        _, err, _ = _synthesize(_records(("srv", "get_item"), ("srv", "a\nb\x1b[31m")))
        lines = [line for line in err.splitlines() if "no grant" in line]
        assert len(lines) == 1
        assert "\x1b" not in err and "\n" not in lines[0]

    def test_a_very_long_name_is_cut_to_80_characters_in_the_line(self):
        _, err, _ = _synthesize(_records(("srv", "get_item"), ("srv", "x y" * 500)))
        line = next(line for line in err.splitlines() if "no grant" in line)
        assert len(line) < 400

    @pytest.mark.parametrize("name", [5, None, ["get"], {"get": 1}, True])
    def test_a_name_that_is_not_text_gets_no_grant_and_no_crash(self, name):
        files, err, _ = _synthesize(_records(("srv", "get_item"), ("srv", name)))
        assert _grant_names(files["srv"]) == ["get_item", "*"]
        assert "Traceback" not in err

    def test_the_closing_lines_count_the_tools_left_without_a_grant(self):
        _, _, out = _synthesize(_records(("srv", "get_item"), ("srv", "a b"), ("srv", "c d")))
        assert "2 without a grant" in out


class TestAToolNamedStar:
    def test_a_tool_named_star_does_not_turn_into_a_second_wildcard(self):
        files, _, _ = _synthesize(_records(("srv", "*"), ("srv", "get_item")))
        assert _grant_names(files["srv"]) == ["get_item", "*"]


BAD_SERVER_NAMES = [
    "Files", "a b", "x", "-lead", "a" * 65, "caf" + chr(233), "UPPER", "a;b", "Bad\n" + "x" * 200,
]


class TestADraftThatWouldNotLoadIsNotWritten:
    @pytest.mark.parametrize("server", BAD_SERVER_NAMES)
    def test_a_server_name_that_subject_name_refuses_gets_no_file_and_one_line(self, server):
        files, err, out = _synthesize(_records((server, "get_item"), ("files", "get_item")))

        assert list(files) == ["files"]  # the healthy server is written
        lines = [line for line in err.splitlines() if line]
        assert len(lines) == 1
        assert "skipped server" in lines[0] and "subject.name" in lines[0]
        assert "wrote" in out and f"{server}.cap.yaml" not in out

    def test_the_line_holds_printable_ascii_only_and_the_name_cut_to_80_characters(self):
        server = "Bad\n\x1b[31m" + chr(0x202E) + chr(233) + "x" * 300
        _, err, _ = _synthesize(_records((server, "get_item")))

        line = next(line for line in err.splitlines() if "skipped server" in line)
        assert all(" " <= c <= "~" for c in line)
        assert len(err.splitlines()) == 1
        assert json.dumps(server[:80], ensure_ascii=True) in line
        assert "x" * 100 not in line

    def test_two_records_for_one_tool_give_no_file_for_that_server_and_one_line(self):
        files, err, _ = _synthesize(_records(
            ("dup", "get_item"), ("dup", "get_item"), ("other", "get_item"),
        ))

        assert list(files) == ["other"]
        lines = [line for line in err.splitlines() if line]
        assert len(lines) == 1 and "skipped server" in lines[0] and "dup" in lines[0]
        assert "duplicate" in lines[0]

    def test_a_skipped_server_leaves_no_file_behind(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            obs = root / "obs.jsonl"
            obs.write_text("".join(json.dumps(r) + "\n" for r in _records(("Files", "get_item"))),
                           encoding="utf-8")
            sink = io.StringIO()
            with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                written = synthesize_manifests(obs, root / "out")
            assert written == []
            assert list((root / "out").glob("*")) == []


SUBJECT_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{1,63}")  # subject.name (DESIGN.md 4.2)
SERVER_NAMES = st.sampled_from(["files", "git-hub", "a.b", "x1", "Files", "a b", "x", "-lead"])
TOOL_NAMES = st.one_of(
    st.from_regex(r"[A-Za-z0-9_.\-]{1,20}", fullmatch=True),
    st.text(alphabet="ab _.-*/\u00e9\n:;1", max_size=12),
)


class TestForAnyObservations:
    @settings(max_examples=120, deadline=None)
    @given(pairs=st.lists(st.tuples(SERVER_NAMES, TOOL_NAMES), min_size=1, max_size=12))
    @example(pairs=[("files", "list-files"), ("files", "get issue")])
    @example(pairs=[("files", "a\nb"), ("files", "get_item")])
    @example(pairs=[("Files", "get_item"), ("files", "get_item")])
    @example(pairs=[("files", "get_item"), ("files", "get_item")])
    def test_every_file_that_is_written_loads_and_holds_only_observed_names(self, pairs):
        files, _, _ = _synthesize(_records(*pairs))  # raises if any written draft does not load
        observed = {server: {t for s, t in pairs if s == server} for server, _ in pairs}
        # a server is written exactly when its name and its tools give a draft that loads
        expected = {
            server for server in observed
            if SUBJECT_NAME.fullmatch(server)
            and _count_grantable(pairs, server) == len(_grantable_set(pairs, server))
        }
        assert set(files) == expected
        for server, manifest in files.items():
            names = [n for n in _grant_names(manifest) if n != "*"]
            assert set(names) <= observed[server]
            assert len(names) == len(set(names))
            assert all(GRANT_NAME.fullmatch(n) for n in names)
            # each observed name that a grant can hold has its grant
            for tool in observed[server]:
                if isinstance(tool, str) and GRANT_NAME.fullmatch(tool):
                    assert tool in names
