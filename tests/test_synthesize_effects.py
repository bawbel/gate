"""Issue #393: `learn synthesize` writes `allow` only for a tool whose name says it reads.

DESIGN.md 7.5: a tool gets `allow` when its name has a read word as a whole part and no word for a
change. Every other tool gets `approve`, with a comment that says why. A name is split on `_`,
`-` and `.`, on a change from lower case to upper case, on the end of a run of capitals and
between letters and digits; a part matches a word only as a whole, in any case.

These tests were committed failing, before the change. The names that get `approve` fail on
`develop`, which gave them `allow`. The names that get `allow` pass before and after, except the
ones the old rule turned into `approve` because a word was inside another word (`list_commits`).
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

from bawbel_gate.learn.synthesize import _classify, synthesize_manifests

CLI = [sys.executable, "-c", "from bawbel_gate.cli import main; main()"]
DESIGN = Path(__file__).resolve().parents[1] / "DESIGN.md"
READ_WORDS = ["get", "list", "read", "search", "find", "fetch", "view", "show", "describe", "count"]

# Names that change something, or that the rule does not know: approve.
CHANGE_NAMES = [
    "run_command", "execute_sql", "drop_table", "remove_user", "transfer_funds",
    "revoke_access", "deploy_release", "create_issue", "create_pull_request", "update_row",
    "frobnicate", "do_thing", "run", "execute", "sql", "settings",
]
# A read word is not enough when the name also has a word for a change.
READ_AND_CHANGE = [
    "get_and_delete", "getAndDelete", "GetAndDelete", "get-and-delete", "get.and.delete",
    "GET_AND_DELETE", "list_and_remove", "fetch_and_run", "read_or_write",
    "search_then_update", "describe_and_drop", "count_and_reset", "find_and_replace",
    "show_and_send", "view_and_merge", "get_and_delete2", "getAndDelete2", "HTTPGetAndDelete",
    "get_delete", "delete_get", "get_users_and_revoke_access", "read_patch_notes",
]
# A part has to be a whole word: these hold a read word only inside another word.
NO_READ_WORD = ["getters", "gets", "listing", "reader", "searches", "x", "a1", "123", "_", ".."]
# A character the rule does not read: the name is not read at all, and it cannot be a grant name
# (DESIGN.md 4.2), so the tool gets no grant.
OTHER_CHARACTERS = [
    "get issue", "get/issue", "get:issue", "get_issue ", "get_issue\t", "get_issue\n",
    "get_issue" + chr(0xE9), "get" + chr(0x200B) + "delete", "list_files;drop",
]
# A read word and no word for a change: allow. The last five were approve on the old rule.
READ_NAMES = [
    "get_issue", "list_files", "read_file", "search_code", "find_user", "fetch_user", "fetchUser",
    "view-logs", "show.status", "describe_table", "count_rows", "get", "list", "GET_ISSUE",
    "Get-Issue", "getIssue", "ListFiles", "HTTPGet", "get_deleted_items", "get_settings",
    "list_open_issues", "get2", "getV2", "search_v2",
    "list_commits", "get_pushed_at", "find_sender", "count_updates", "list_merged_prs",
]
WAS_APPROVE_BY_A_PIECE_OF_A_WORD = {
    "list_commits", "get_pushed_at", "find_sender", "count_updates", "list_merged_prs",
    "get_deleted_items",
}


def _observations(path: Path, names: list) -> Path:
    records = [{"server": "srv", "tool": name, "call_count": 1, "last_seen": "2026-01-01",
                "arg_observations": [{"arg_path": "text", "value_type": "str",
                                      "length_bucket": "1-8", "char_class": "alpha"}]}
               for name in names]
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return path


def _draft(tmp_path: Path, names: list) -> tuple[str, dict[str, str]]:
    """Run the synthesizer on one observation for each name: the draft and each grant's effect."""
    written = synthesize_manifests(_observations(tmp_path / "obs.jsonl", names), tmp_path / "out")
    text = written[0].read_text(encoding="utf-8")
    grants = yaml.safe_load(text)["grants"]["tools"]
    return text, {g["name"]: g["effect"] for g in grants}


def _effect(tmp_path: Path, name: str) -> str:
    return _draft(tmp_path, [name])[1][name]


class TestAToolThatChangesSomethingOrIsNotKnownGetsApprove:
    @pytest.mark.parametrize("name", CHANGE_NAMES)
    def test_a_name_that_is_not_a_read(self, tmp_path, name):
        assert _effect(tmp_path, name) == "approve"

    @pytest.mark.parametrize("name", NO_READ_WORD)
    def test_a_read_word_inside_another_word_is_not_a_read_word(self, tmp_path, name):
        assert _effect(tmp_path, name) == "approve"

    @pytest.mark.parametrize("name", READ_AND_CHANGE)
    def test_a_read_word_and_a_word_for_a_change(self, tmp_path, name):
        assert _effect(tmp_path, name) == "approve"

    @pytest.mark.parametrize("name", OTHER_CHARACTERS)
    def test_a_name_with_a_character_the_rule_does_not_read_gets_no_grant(self, tmp_path, name):
        _, effects = _draft(tmp_path, ["get_issue", name])
        assert effects == {"get_issue": "allow", "*": "deny"}

    @pytest.mark.parametrize("name", ["", 5, None, ["get"], {"get": 1}, True])
    def test_a_name_that_is_empty_or_not_text(self, name):
        assert _classify(name)[0] == "approve"


class TestAToolWithAReadNameKeepsAllow:
    @pytest.mark.parametrize("name", READ_WORDS)
    def test_each_read_word_alone(self, tmp_path, name):
        assert _effect(tmp_path, name) == "allow"
        assert _effect(tmp_path, name.upper()) == "allow"

    @pytest.mark.parametrize("name", READ_NAMES)
    def test_a_read_word_and_no_word_for_a_change(self, tmp_path, name):
        assert _effect(tmp_path, name) == "allow"

    @pytest.mark.parametrize("name", sorted(WAS_APPROVE_BY_A_PIECE_OF_A_WORD))
    def test_a_word_inside_a_longer_word_is_not_a_word_for_a_change(self, tmp_path, name):
        """These were approve on the old rule, which looked for a word anywhere in the name."""
        assert _effect(tmp_path, name) == "allow"


class TestEveryToolOfADraftGetsItsOwnEffect:
    def test_one_draft_with_all_of_them(self, tmp_path):
        names = ["get_issue", "run_command", "get_and_delete", "list_files", "frobnicate"]
        _, effects = _draft(tmp_path, names)

        assert effects == {
            "get_issue": "allow", "run_command": "approve", "get_and_delete": "approve",
            "list_files": "allow", "frobnicate": "approve", "*": "deny",
        }

    def test_a_tool_that_was_not_observed_still_gets_the_wildcard_deny(self, tmp_path):
        _, effects = _draft(tmp_path, ["run_command"])

        assert effects["*"] == "deny" and list(effects) == ["run_command", "*"]


class TestADraftSaysWhyAToolIsApprove:
    @staticmethod
    def _comment_above(text: str, name: str) -> str:
        lines = text.splitlines()
        index = next(i for i, line in enumerate(lines) if line.strip() == f"- name: {name}")
        return lines[index - 1].strip()

    def test_the_comment_names_the_word_for_a_change(self, tmp_path):
        text, _ = _draft(tmp_path, ["get_and_delete", "drop_table", "execute_sql"])

        assert "a word for a change (delete)" in self._comment_above(text, "get_and_delete")
        assert "no read word" not in self._comment_above(text, "get_and_delete")
        assert "a word for a change (drop)" in self._comment_above(text, "drop_table")
        assert "a word for a change (execute)" in self._comment_above(text, "execute_sql")

    def test_a_name_with_a_change_word_and_no_read_word_says_both(self, tmp_path):
        text, _ = _draft(tmp_path, ["run_command"])

        comment = self._comment_above(text, "run_command")
        assert comment.startswith("# approve:")
        assert "a word for a change (run)" in comment and "no read word" in comment

    def test_a_name_the_rule_does_not_know_says_it_has_no_read_word(self, tmp_path):
        text, _ = _draft(tmp_path, ["frobnicate"])

        comment = self._comment_above(text, "frobnicate")
        assert comment.startswith("# approve:") and "no read word" in comment
        assert all(word in comment for word in READ_WORDS)

    def test_a_name_with_a_character_the_rule_does_not_read_is_not_in_the_draft(self, tmp_path):
        text, _ = _draft(tmp_path, ["get issue"])

        assert "get issue" not in text

    def test_every_approve_grant_has_a_comment_and_no_other_grant_does(self, tmp_path):
        text, effects = _draft(tmp_path, [*CHANGE_NAMES, *READ_NAMES])

        lines = text.splitlines()
        grant_lines = [i for i, line in enumerate(lines) if re.match(r"\s*- name: ", line)]
        assert len(grant_lines) == len(effects)
        for i in grant_lines:
            effect = lines[i + 1].strip().removeprefix("effect: ")
            has_comment = lines[i - 1].strip().startswith("# approve:")
            assert has_comment == (effect == "approve"), (lines[i], lines[i - 1])

    def test_no_character_of_the_name_reaches_a_comment(self, tmp_path):
        # A name with a space cannot be a grant name (DESIGN.md 4.2): it gets no grant, and no
        # character of it reaches the draft, in a comment or anywhere else.
        crafted = "get_issue #INJECTED evil"
        text, effects = _draft(tmp_path, [crafted, "frobnicate"])

        assert effects == {"frobnicate": "approve", "*": "deny"}
        assert "INJECTED" not in text and "evil" not in text
        comments = [line for line in text.splitlines() if line.strip().startswith("#")]
        assert comments and not any("frobnicate" in c for c in comments)

    def test_a_name_with_line_breaks_adds_no_grant_and_no_text(self, tmp_path):
        crafted = "get_issue\n# INJECTED\n  - name: evil\n    effect: allow"
        text, effects = _draft(tmp_path, [crafted, "get_item"])

        assert effects == {"get_item": "allow", "*": "deny"}
        assert "INJECTED" not in text and "evil" not in text
        assert [g["name"] for g in yaml.safe_load(text)["grants"]["tools"]] == ["get_item", "*"]

    def test_the_placeholder_condition_and_its_comment_are_still_there(self, tmp_path):
        text, _ = _draft(tmp_path, ["run_command"])

        grant = yaml.safe_load(text)["grants"]["tools"][0]
        assert grant["conditions"] == {"args.text": {"pattern": "EDIT-ME-NO-VALUE-MATCHES"}}
        assert "# Edit this pattern: replace it with the values args.text may take." in text


class TestTheBannerAndTheSummaryLine:
    def test_the_banner_says_what_the_rule_is_and_what_it_cannot_know(self, tmp_path):
        text, _ = _draft(tmp_path, ["get_issue"])

        banner = text.split("\n\n", 1)[0]
        assert "has a read word and no word for a change" in banner
        assert "can still change things" in banner

    def test_the_summary_line_counts_allow_and_approve(self, tmp_path, capsys):
        _draft(tmp_path, ["get_issue", "list_files", "run_command"])

        out = capsys.readouterr().out
        assert re.search(r"\(2 allow, 1 approve, wildcard deny\)", out), out
        assert "allow grants" not in out

    def test_a_note_says_to_check_each_allow(self, tmp_path, capsys):
        _draft(tmp_path, ["get_issue"])

        notes = [line for line in capsys.readouterr().out.splitlines() if line.startswith("NOTE:")]
        assert any("check each allow" in line for line in notes), notes


class TestSplittingANameIsLinear:
    @pytest.mark.parametrize("name", ["A" * 100_000, "a" * 100_000, "aA" * 50_000, "1a" * 50_000,
                                      "get_" + "a" * 100_000, "A" * 99_999 + "a"])
    def test_a_name_of_100000_characters(self, tmp_path, name):
        started = time.monotonic()

        effect = _effect(tmp_path, name)

        assert time.monotonic() - started < 10
        assert effect == ("allow" if name.startswith("get_") else "approve")


class TestThroughTheCommandLine:
    def test_the_real_command_writes_the_drafts_the_tests_above_describe(self, tmp_path):
        _observations(tmp_path / "learn.observations.jsonl", ["get_issue", "run_command"])

        done = subprocess.run([*CLI, "learn", "synthesize", "--out", "drafts"],
                              capture_output=True, text=True, timeout=60, cwd=tmp_path)

        assert done.returncode == 0, done.stderr
        assert "(1 allow, 1 approve, wildcard deny)" in done.stdout
        text = (tmp_path / "drafts" / "srv.cap.yaml").read_text(encoding="utf-8")
        grants = {g["name"]: g["effect"] for g in yaml.safe_load(text)["grants"]["tools"]}
        assert grants == {"get_issue": "allow", "run_command": "approve", "*": "deny"}


class TestDesignListsTheWordsTheCodeUses:
    """A word is added to the rule by a change to DESIGN.md 7.5 and to the code together."""

    @staticmethod
    def _listed(sentence_start: str) -> set[str]:
        text = DESIGN.read_text(encoding="utf-8")
        # the text of DESIGN.md is wrapped, so a space in the sentence is any run of spaces
        start = r"\s+".join(re.escape(word) for word in sentence_start.split())
        match = re.search(start + r"(.*?)\.\s", text, re.S)
        assert match, f"DESIGN.md has no sentence that starts {sentence_start!r}"
        return set(re.findall(r"`([a-z]+)`", match.group(1)))

    def test_the_read_words(self):
        from bawbel_gate.learn import synthesize

        assert set(synthesize.READ_WORDS) == set(READ_WORDS)
        assert self._listed("The read words are") == set(READ_WORDS)

    def test_the_words_for_a_change(self):
        from bawbel_gate.learn import synthesize

        assert len(synthesize.CHANGE_WORDS) >= 12
        assert self._listed("The words for a change are") == set(synthesize.CHANGE_WORDS)

    def test_no_word_is_both_a_read_word_and_a_word_for_a_change(self):
        from bawbel_gate.learn import synthesize

        assert not set(synthesize.READ_WORDS) & set(synthesize.CHANGE_WORDS)

    def test_the_twelve_words_of_the_old_rule_are_still_words_for_a_change(self):
        from bawbel_gate.learn import synthesize

        old = {"create", "update", "write", "delete", "push", "post", "put", "patch", "merge",
               "send", "publish", "commit"}
        assert old <= set(synthesize.CHANGE_WORDS)
