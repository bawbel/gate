"""`bawbel-gate verify` and the location of the tool-schema pin in a manifest.

These tests run the real command line and pin down what `verify` does with a manifest that has
the pin at the top level, with a pin in both places, and with a `subject` that is not a mapping.
"""

from __future__ import annotations

import re

import yaml
import pytest

from bawbel_gate.integrity.pinning import pin_tool_schema
from bawbel_gate.policy.manifest import load_manifest
from tests.pin_helpers import (
    live_tools,
    manifest_with_pin,
    run_cli,
    session_input,
    write_gate_yaml,
    write_tools_file,
)

OTHER_PIN = "sha256:" + "b" * 64
LEGACY_MESSAGE = "legacy top-level pin found; run verify --accept to move it under subject"


def _pins(manifest) -> tuple[object, object]:
    raw = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    return raw.get("tool_schema_integrity"), (raw.get("subject") or {}).get("tool_schema_integrity")


class TestVerifyAcceptMovesTheTopLevelPin:
    def test_a_top_level_pin_that_matches_moves_under_subject(self, tmp_path):
        tools = live_tools()
        pin = pin_tool_schema(tools)
        manifest = manifest_with_pin(tmp_path, pin, top_level=True)
        proc = run_cli("verify", str(write_tools_file(tmp_path, tools)), str(manifest), "--accept")
        assert proc.returncode == 0, proc.stderr
        assert _pins(manifest) == (None, pin)
        assert "moved tool_schema_integrity from the top level to subject" in proc.stderr
        assert "ok: no drift" in proc.stdout
        assert load_manifest(manifest, "files").tool_schema_integrity == pin

    def test_a_top_level_pin_that_differs_from_the_tools_is_reported_then_replaced(self, tmp_path):
        tools = live_tools()
        manifest = manifest_with_pin(tmp_path, OTHER_PIN, top_level=True)
        proc = run_cli("verify", str(write_tools_file(tmp_path, tools)), str(manifest), "--accept")
        assert proc.returncode == 0, proc.stderr
        assert _pins(manifest) == (None, pin_tool_schema(tools))
        assert "moved tool_schema_integrity from the top level to subject" in proc.stderr
        assert "DRIFT DETECTED" in proc.stderr
        assert f"stored:  {OTHER_PIN}" in proc.stderr

    def test_the_same_pin_in_both_places_leaves_one_under_subject(self, tmp_path):
        tools = live_tools()
        pin = pin_tool_schema(tools)
        manifest = manifest_with_pin(tmp_path, pin)
        raw = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        raw["tool_schema_integrity"] = pin
        manifest.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
        proc = run_cli("verify", str(write_tools_file(tmp_path, tools)), str(manifest), "--accept")
        assert proc.returncode == 0, proc.stderr
        assert _pins(manifest) == (None, pin)

    def test_different_pins_in_both_places_are_refused_and_nothing_is_written(self, tmp_path):
        tools = live_tools()
        manifest = manifest_with_pin(tmp_path, pin_tool_schema(tools))
        raw = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        raw["tool_schema_integrity"] = OTHER_PIN
        manifest.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
        before = manifest.read_bytes()
        proc = run_cli("verify", str(write_tools_file(tmp_path, tools)), str(manifest), "--accept")
        assert proc.returncode == 1
        assert manifest.read_bytes() == before
        assert "different values" in proc.stderr
        assert "Traceback" not in proc.stderr

    @pytest.mark.parametrize("matching", [True, False], ids=["matching", "differing"])
    def test_without_accept_a_top_level_pin_exits_1_and_names_verify_accept(
        self, tmp_path, matching
    ):
        tools = live_tools()
        pin = pin_tool_schema(tools) if matching else OTHER_PIN
        manifest = manifest_with_pin(tmp_path, pin, top_level=True)
        before = manifest.read_bytes()
        proc = run_cli("verify", str(write_tools_file(tmp_path, tools)), str(manifest))
        assert proc.returncode == 1
        assert LEGACY_MESSAGE in proc.stderr
        assert "no pin stored" not in proc.stdout + proc.stderr
        assert manifest.read_bytes() == before

    def test_without_accept_a_pin_in_both_places_exits_1_and_names_verify_accept(self, tmp_path):
        tools = live_tools()
        pin = pin_tool_schema(tools)
        manifest = manifest_with_pin(tmp_path, pin)
        raw = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        raw["tool_schema_integrity"] = pin
        manifest.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
        before = manifest.read_bytes()
        proc = run_cli("verify", str(write_tools_file(tmp_path, tools)), str(manifest))
        assert proc.returncode == 1
        assert LEGACY_MESSAGE in proc.stderr
        assert manifest.read_bytes() == before

    def test_lint_and_serve_accept_the_file_after_the_move(self, tmp_path):
        tools = live_tools()
        manifests = tmp_path / "manifests"
        manifests.mkdir()
        manifest = manifest_with_pin(manifests, pin_tool_schema(tools), top_level=True)
        before = run_cli("lint", str(manifests))
        assert before.returncode == 1, before.stderr
        assert "schema error" in before.stdout
        moved = run_cli("verify", str(write_tools_file(tmp_path, tools)), str(manifest), "--accept")
        assert moved.returncode == 0, moved.stderr
        after = run_cli("lint", str(manifests))
        assert after.returncode == 0, after.stdout + after.stderr
        gate_yaml = write_gate_yaml(tmp_path, manifest)
        served = run_cli("serve", "--config", str(gate_yaml), cwd=tmp_path, stdin=session_input())
        assert served.returncode == 0, served.stderr
        listed = [m for m in map(yaml.safe_load, served.stdout.splitlines()) if m["id"] == 2]
        assert listed[0]["result"]["tools"], "the pinned server is served after the move"


class TestVerifyRejectsAMalformedSubject:
    @pytest.mark.parametrize("subject", [None, [], "files", 3], ids=["null", "list", "str", "int"])
    @pytest.mark.parametrize("accept", [True, False], ids=["accept", "check"])
    def test_a_subject_that_is_not_a_mapping_is_an_error_message_and_not_a_traceback(
        self, tmp_path, subject, accept
    ):
        tools_file = write_tools_file(tmp_path, live_tools())
        manifest = manifest_with_pin(tmp_path, None)
        raw = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        raw["subject"] = subject
        manifest.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
        before = manifest.read_bytes()
        args = ["verify", str(tools_file), str(manifest), *(["--accept"] if accept else [])]
        proc = run_cli(*args)
        assert proc.returncode == 1
        assert "subject must be a mapping" in proc.stderr
        assert "Traceback" not in proc.stderr
        assert manifest.read_bytes() == before


def _manifest_with_null_top_level_pin(tmp_path, subject_pin=None):
    manifest = manifest_with_pin(tmp_path, subject_pin)
    raw = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    raw["tool_schema_integrity"] = None
    manifest.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    return manifest


class TestVerifyNullTopLevelPin:
    """A top-level tool_schema_integrity field that is null holds no pin."""

    def test_accept_removes_the_empty_field_and_does_not_say_a_pin_moved(self, tmp_path):
        tools = live_tools()
        manifest = _manifest_with_null_top_level_pin(tmp_path)
        proc = run_cli("verify", str(write_tools_file(tmp_path, tools)), str(manifest), "--accept")
        assert proc.returncode == 0, proc.stderr
        assert "moved tool_schema_integrity" not in proc.stderr
        assert "removed an empty tool_schema_integrity field" in proc.stderr
        assert _pins(manifest) == (None, pin_tool_schema(tools))

    def test_accept_keeps_a_pin_stored_under_subject(self, tmp_path):
        tools = live_tools()
        pin = pin_tool_schema(tools)
        manifest = _manifest_with_null_top_level_pin(tmp_path, subject_pin=pin)
        proc = run_cli("verify", str(write_tools_file(tmp_path, tools)), str(manifest), "--accept")
        assert proc.returncode == 0, proc.stderr
        assert "different values" not in proc.stderr
        assert "moved tool_schema_integrity" not in proc.stderr
        assert _pins(manifest) == (None, pin)

    def test_without_accept_it_is_not_reported_as_a_legacy_pin(self, tmp_path):
        tools = live_tools()
        manifest = _manifest_with_null_top_level_pin(tmp_path)
        before = manifest.read_bytes()
        proc = run_cli("verify", str(write_tools_file(tmp_path, tools)), str(manifest))
        assert proc.returncode == 0
        assert "legacy" not in proc.stderr
        assert manifest.read_bytes() == before


class TestVerifyHelp:
    def test_help_says_accept_is_the_review_step(self):
        proc = run_cli("verify", "--help")
        assert proc.returncode == 0
        text = " ".join(proc.stdout.split())
        assert "--accept is the review step" in text
        assert "prints the stored and the current hash" in text
        assert not re.search(r"\bdiff\b", text)


class TestVerifyAcceptStderr:
    """A script can tell a migration from accepted drift by the text on stderr."""

    def test_a_migration_without_drift_says_moved_and_not_accepted(self, tmp_path):
        tools = live_tools()
        manifest = manifest_with_pin(tmp_path, pin_tool_schema(tools), top_level=True)
        proc = run_cli("verify", str(write_tools_file(tmp_path, tools)), str(manifest), "--accept")
        assert proc.returncode == 0, proc.stderr
        assert "moved tool_schema_integrity from the top level to subject" in proc.stderr
        assert "accepted drift" not in proc.stderr

    def test_accepted_drift_names_the_old_and_the_new_hash_and_does_not_say_moved(self, tmp_path):
        tools = live_tools()
        manifest = manifest_with_pin(tmp_path, OTHER_PIN)
        proc = run_cli("verify", str(write_tools_file(tmp_path, tools)), str(manifest), "--accept")
        assert proc.returncode == 0, proc.stderr
        assert f"accepted drift; pin changed from {OTHER_PIN} to {pin_tool_schema(tools)}" in (
            proc.stderr
        )
        assert "moved tool_schema_integrity" not in proc.stderr

    def test_a_migration_with_drift_prints_both_lines(self, tmp_path):
        tools = live_tools()
        manifest = manifest_with_pin(tmp_path, OTHER_PIN, top_level=True)
        proc = run_cli("verify", str(write_tools_file(tmp_path, tools)), str(manifest), "--accept")
        assert proc.returncode == 0, proc.stderr
        moved = proc.stderr.index("moved tool_schema_integrity")
        accepted = proc.stderr.index("accepted drift; pin changed from")
        assert moved < accepted
