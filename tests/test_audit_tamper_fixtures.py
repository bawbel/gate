"""The audit-tamper fixtures: what `bawbel-gate audit verify` reports for each file (#350).

tests/fixtures/audit-tamper/README.md has a table with one row per file. These tests check the
files against the generator, check what each altered file changed against the valid log, and
run `audit verify` on every file and compare the exit code and the first line it prints with
the row. Three altered files are detected. Four are not. If `audit verify` gets stronger, a
test here fails: update the table, the README section "Verifying a log you did not write" and
SECURITY.md "Limits of the audit chain" in the same change.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess  # nosec B404 # noqa: S404 -- runs the CLI of this package and the generator
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "tests" / "fixtures" / "audit-tamper"
GENERATOR = FIXTURES / "generate.py"
README = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

VALID = "valid.jsonl"
DETECTED = ["edited-record.jsonl", "removed-middle-record.jsonl", "swapped-records.jsonl"]
NOT_DETECTED = ["cut-off-end.jsonl", "emptied.jsonl", "rewritten.jsonl", "rolled-back.jsonl"]
NAMES = [VALID, *DETECTED, *NOT_DETECTED]


def _table() -> dict[str, tuple[int, str]]:
    """File name -> (exit code, first line printed), from the table of the fixtures README."""
    rows: dict[str, tuple[int, str]] = {}
    text = (FIXTURES / "README.md").read_text(encoding="utf-8")
    for line in text.splitlines():
        if not line.startswith("| `"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        assert len(cells) == 5, f"a table row has five cells: {line}"
        rows[cells[0].strip("`")] = (int(cells[2]), cells[3].strip("`"))
    return rows


def _unix(path: Path) -> bytes:
    """The bytes of a file with LF line endings, as a checkout that converts them would not."""
    return path.read_bytes().replace(b"\r\n", b"\n")


def _lines(name: str) -> list[bytes]:
    return _unix(FIXTURES / name).splitlines(keepends=True)


def _record(line: bytes) -> dict:
    return json.loads(line)


def _verify(chain: Path, cwd: Path) -> subprocess.CompletedProcess:
    """Run `bawbel-gate audit verify` as its own process, in a directory with nothing else."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("BAWBEL")}
    return subprocess.run(  # nosec B603 # noqa: S603 -- fixed argv, no shell
        [sys.executable, "-c", "from bawbel_gate.cli import main; main()",
         "audit", "verify", str(chain)],
        cwd=cwd, env=env, capture_output=True, text=True, timeout=60,
    )


def _generate(out: Path) -> subprocess.CompletedProcess:
    return subprocess.run(  # nosec B603 # noqa: S603 -- fixed argv, no shell
        [sys.executable, str(GENERATOR), str(out)],
        cwd=out.parent, capture_output=True, text=True, timeout=60,
    )


class TestFixturesMatchTheGenerator:
    def test_the_directory_holds_the_eight_files_the_generator_and_the_readme(self):
        names = sorted(p.name for p in FIXTURES.iterdir() if p.name != "__pycache__")
        assert names == sorted([*NAMES, "README.md", "generate.py"])

    def test_the_generator_writes_the_committed_bytes(self, tmp_path):
        done = _generate(tmp_path / "out")
        assert done.returncode == 0, done.stderr
        for name in NAMES:
            assert (tmp_path / "out" / name).read_bytes() == _unix(FIXTURES / name), name

    def test_a_second_run_writes_the_same_bytes_as_the_first(self, tmp_path):
        assert _generate(tmp_path / "first").returncode == 0
        assert _generate(tmp_path / "second").returncode == 0
        for name in NAMES:
            first, second = tmp_path / "first" / name, tmp_path / "second" / name
            assert first.read_bytes() == second.read_bytes(), name

    def test_the_generator_writes_line_feed_line_endings(self, tmp_path):
        assert _generate(tmp_path / "out").returncode == 0
        for name in NAMES:
            assert b"\r" not in (tmp_path / "out" / name).read_bytes(), name


class TestWhatEachFileChanged:
    """The "What changed" column of the table, checked against the valid log."""

    def test_the_valid_log_has_nine_records_in_two_sessions(self):
        records = [_record(line) for line in _lines(VALID)]
        assert [r["seq"] for r in records] == list(range(1, 10))
        assert [r["session"] for r in records] == ["s1"] * 5 + ["s2"] * 4
        assert records[2]["event"] == "CALL_DECIDED" and records[2]["effect"] == "deny"
        assert records[4]["event"] == "SESSION_END" and records[8]["event"] == "SESSION_END"

    def test_edited_record_differs_from_the_valid_log_in_one_word_of_record_3(self):
        valid, edited = _lines(VALID), _lines("edited-record.jsonl")
        assert len(edited) == len(valid)
        assert [i for i, (a, b) in enumerate(zip(valid, edited)) if a != b] == [2]
        assert edited[2] == valid[2].replace(b'"effect":"deny"', b'"effect":"allow"')

    def test_removed_middle_record_is_the_valid_log_without_record_3(self):
        valid = _lines(VALID)
        assert _lines("removed-middle-record.jsonl") == valid[:2] + valid[3:]

    def test_swapped_records_are_the_valid_log_with_records_2_and_3_exchanged(self):
        valid = _lines(VALID)
        assert _lines("swapped-records.jsonl") == [valid[0], valid[2], valid[1], *valid[3:]]

    def test_cut_off_end_is_the_valid_log_without_its_last_two_records(self):
        valid = _lines(VALID)
        cut = _lines("cut-off-end.jsonl")
        assert cut == valid[:-2] and len(cut) == 7
        assert _record(cut[-1])["event"] == "CALL_DECIDED"

    def test_emptied_is_a_file_of_no_bytes(self):
        assert _unix(FIXTURES / "emptied.jsonl") == b""

    def test_rewritten_keeps_the_first_two_records_and_changes_every_hash_from_record_3(self):
        valid = [_record(line) for line in _lines(VALID)]
        rewritten = [_record(line) for line in _lines("rewritten.jsonl")]
        assert len(rewritten) == 9
        assert rewritten[:2] == valid[:2]
        assert rewritten[2]["effect"] == "allow" and valid[2]["effect"] == "deny"
        assert all(a["hash"] != b["hash"] for a, b in zip(valid[2:], rewritten[2:]))
        assert rewritten[-1]["hash"] != valid[-1]["hash"]

    def test_rolled_back_is_the_valid_log_as_it_was_when_the_first_session_ended(self):
        valid = _lines(VALID)
        rolled = _lines("rolled-back.jsonl")
        assert rolled == valid[:5]
        assert _record(rolled[-1])["event"] == "SESSION_END"
        assert _record(rolled[-1])["session"] == "s1"

    def test_each_undetected_file_has_a_different_head_from_the_valid_log(self):
        def head(name: str) -> str | None:
            lines = _lines(name)
            return _record(lines[-1])["hash"] if lines else None

        assert head("emptied.jsonl") is None
        others = [head(name) for name in NOT_DETECTED if name != "emptied.jsonl"]
        assert None not in others and head(VALID) not in others
        assert len(set(others)) == 3


class TestVerifyAgainstTheTable:
    """`audit verify` on each file prints and exits as its row of the table says."""

    def test_the_table_has_one_row_for_each_file(self):
        assert sorted(_table()) == sorted(NAMES)

    @pytest.mark.parametrize("name", NAMES)
    def test_the_exit_code_and_the_first_line_match_the_row(self, name, tmp_path):
        exit_code, first_line = _table()[name]
        done = _verify(FIXTURES / name, tmp_path)
        printed = (done.stdout if done.returncode == 0 else done.stderr).splitlines()
        assert done.returncode == exit_code, (done.stdout, done.stderr)
        assert printed, "audit verify printed nothing"
        if exit_code == 0:
            assert printed[0] == first_line
        else:
            assert printed[0].startswith("FAIL: ") and printed[0].startswith(first_line)
            if "prev mismatch" in first_line:
                assert re.search(r"\(expected 'sha256:\w+', got 'sha256:\w+'\)$", printed[0])

    @pytest.mark.parametrize("name", NAMES)
    def test_a_copy_with_crlf_line_endings_gets_the_same_exit_code_and_first_line(
        self, name, tmp_path
    ):
        crlf = tmp_path / "crlf" / name
        crlf.parent.mkdir()
        crlf.write_bytes(_unix(FIXTURES / name).replace(b"\n", b"\r\n"))
        same, other = _verify(FIXTURES / name, tmp_path), _verify(crlf, tmp_path)
        assert other.returncode == same.returncode
        assert other.stdout.splitlines()[:1] == same.stdout.splitlines()[:1]
        assert other.stderr.splitlines()[:1] == same.stderr.splitlines()[:1]
        assert name == "emptied.jsonl" or b"\r\n" in crlf.read_bytes()

    def test_audit_verify_does_not_change_a_file(self, tmp_path):
        before = {name: (FIXTURES / name).read_bytes() for name in NAMES}
        for name in NAMES:
            _verify(FIXTURES / name, tmp_path)
        assert {name: (FIXTURES / name).read_bytes() for name in NAMES} == before

    def test_three_altered_files_are_detected_and_four_are_not(self):
        table = _table()
        altered = [name for name in NAMES if name != VALID]
        assert sorted(n for n in altered if table[n][0] == 1) == sorted(DETECTED)
        assert sorted(n for n in altered if table[n][0] == 0) == sorted(NOT_DETECTED)
        assert table[VALID][0] == 0

    def test_the_readme_of_the_fixtures_says_plainly_that_four_are_not_detected(self):
        text = " ".join((FIXTURES / "README.md").read_text(encoding="utf-8").split())
        assert "Four of the seven altered files are not detected" in text
        assert re.search(r"`audit verify` exits 0 on each of them", text)


class TestReadmeLinksTheFixtures:
    def test_the_section_on_verifying_a_log_you_did_not_write_links_the_fixtures(self):
        found = re.search(
            r"^#### Verifying a log you did not write\n(.*?)(?=^#{3,4} )", README, re.S | re.M
        )
        assert found, "README.md has no section on verifying a log you did not write"
        assert "tests/fixtures/audit-tamper" in found.group(1)


def _records_with_hash(chain: Path, head: str) -> int:
    """Lines that hold `"hash":"<head>"`, the count `grep -Fc` gives (see the README section)."""
    needle = f'"hash":"{head}"'.encode()
    return sum(1 for line in chain.read_bytes().split(b"\n") if needle in line)


class TestHeadOfTheValidLogAgainstTheFixtures:
    def _head(self) -> str:
        return _record(_lines(VALID)[-1])["hash"]

    def test_the_head_is_in_the_valid_log_and_in_none_of_the_four_undetected_files(self):
        assert _records_with_hash(FIXTURES / VALID, self._head()) == 1
        counts = [_records_with_hash(FIXTURES / name, self._head()) for name in NOT_DETECTED]
        assert counts == [0, 0, 0, 0]

    @pytest.mark.skipif(
        sys.platform == "win32" or shutil.which("grep") is None,
        reason="the README command is POSIX shell syntax (single quotes)",
    )
    def test_the_grep_command_of_the_readme_counts_the_same(self):
        for name in [VALID, *NOT_DETECTED]:
            command = f"grep -Fc '\"hash\":\"{self._head()}\"' {name}"
            found = subprocess.run(  # nosec B602 # noqa: S602 -- the README command; hex hash
                command, shell=True, cwd=FIXTURES, capture_output=True, text=True, timeout=60,
            )
            assert int(found.stdout.strip()) == _records_with_hash(FIXTURES / name, self._head())
