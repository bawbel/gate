"""Issue #431: manifest tool grant names may contain hyphens and dots."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bawbel_gate._const import SCHEMA_CAPABILITY_MANIFEST_V1
from bawbel_gate.learn.synthesize import synthesize_manifests
from bawbel_gate.policy.manifest import ManifestError, load_manifest


def _write_manifest(path: Path, tools: list[dict[str, str]]) -> Path:
    lines = [
        f"schema: {SCHEMA_CAPABILITY_MANIFEST_V1}",
        "subject:",
        "  kind: mcp-server",
        "  name: srv",
        "  transport: stdio",
        "provenance_class: tool.response.srv",
        "instruction_authority: none",
        "trifecta:",
        "  private_data: false",
        "  untrusted_content: false",
        "  external_comms: false",
        "grants:",
        "  tools:",
    ]
    for tool in tools:
        lines.append(f"    - name: {tool['name']!r}")
        lines.append(f"      effect: {tool['effect']}")
    lines.append("    - name: '*'")
    lines.append("      effect: deny")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@pytest.mark.parametrize("name", ["list-files", "view.logs", "a-b.c_1", "get-v2.0"])
def test_load_manifest_accepts_hyphen_and_dot_in_grant_name(tmp_path, name):
    path = _write_manifest(tmp_path / "srv.cap.yaml", [{"name": name, "effect": "allow"}])
    manifest = load_manifest(path, "srv")
    grant = manifest.match_grant(name)
    assert grant is not None
    assert grant.name == name
    assert grant.effect == "allow"


@pytest.mark.parametrize("name", ["bad tool", "bad/tool", "foo*", "", "caf\u00e9"])
def test_load_manifest_rejects_invalid_grant_name(tmp_path, name):
    path = _write_manifest(tmp_path / "srv.cap.yaml", [{"name": name, "effect": "allow"}])
    with pytest.raises(ManifestError):
        load_manifest(path, "srv")


def test_match_grant_compares_dot_and_hyphen_as_literal_text(tmp_path):
    path = _write_manifest(
        tmp_path / "srv.cap.yaml",
        [
            {"name": "a.b", "effect": "allow"},
            {"name": "a-z", "effect": "approve"},
        ],
    )
    manifest = load_manifest(path, "srv")

    assert manifest.match_grant("a.b").effect == "allow"
    assert manifest.match_grant("axb").name == "*"
    assert manifest.match_grant("axb").effect == "deny"
    assert manifest.match_grant("a/b").name == "*"

    assert manifest.match_grant("a-z").effect == "approve"
    assert manifest.match_grant("m").name == "*"
    assert manifest.match_grant("m").effect == "deny"


def test_synthesize_writes_loadable_manifest_with_hyphen_and_dot(tmp_path):
    obs = tmp_path / "obs.jsonl"
    records = [
        {"server": "srv", "tool": "list-files", "call_count": 1, "last_seen": "2026-01-01",
         "arg_observations": []},
        {"server": "srv", "tool": "view.logs", "call_count": 1, "last_seen": "2026-01-01",
         "arg_observations": []},
    ]
    obs.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")

    written = synthesize_manifests(obs, tmp_path / "out")
    assert len(written) == 1
    manifest = load_manifest(written[0], "srv")
    assert manifest.match_grant("list-files").effect == "allow"
    assert manifest.match_grant("view.logs").effect == "allow"
    assert manifest.match_grant("other").effect == "deny"


def test_synthesize_skips_invalid_tool_names_and_keeps_healthy_tools(tmp_path, capsys):
    obs = tmp_path / "obs.jsonl"
    long_bad = "bad " + ("x" * 120)
    records = [
        {"server": "srv", "tool": "list-files", "call_count": 1, "last_seen": "2026-01-01",
         "arg_observations": []},
        {"server": "srv", "tool": "", "call_count": 1, "last_seen": "2026-01-01",
         "arg_observations": []},
        {"server": "srv", "tool": "*", "call_count": 1, "last_seen": "2026-01-01",
         "arg_observations": []},
        {"server": "srv", "tool": 123, "call_count": 1, "last_seen": "2026-01-01",
         "arg_observations": []},
        {"server": "srv", "tool": long_bad, "call_count": 1, "last_seen": "2026-01-01",
         "arg_observations": []},
    ]
    obs.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")

    written = synthesize_manifests(obs, tmp_path / "out")
    captured = capsys.readouterr()

    assert len(written) == 1
    assert "(1 allow, 0 approve, wildcard deny)" in captured.out
    err_lines = [line for line in captured.err.splitlines() if line.strip()]
    assert len(err_lines) == 4
    assert repr(long_bad[:80]) in captured.err
    assert "x" * 100 not in captured.err

    manifest = load_manifest(written[0], "srv")
    assert manifest.match_grant("list-files").effect == "allow"
    assert manifest.match_grant("anything-else").effect == "deny"


def test_synthesize_skips_unloadable_server_and_writes_healthy_server(tmp_path, capsys):
    obs = tmp_path / "obs.jsonl"
    records = [
        {"server": "bad server", "tool": "list-files", "call_count": 1, "last_seen": "2026-01-01",
         "arg_observations": []},
        {"server": "good-srv", "tool": "list-files", "call_count": 1, "last_seen": "2026-01-01",
         "arg_observations": []},
    ]
    obs.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")

    out_dir = tmp_path / "out"
    written = synthesize_manifests(obs, out_dir)
    captured = capsys.readouterr()

    assert written == [out_dir / "good-srv.cap.yaml"]
    assert not (out_dir / "bad server.cap.yaml").exists()
    err_lines = [line for line in captured.err.splitlines() if line.strip()]
    assert len(err_lines) == 1
    assert "bad server" in err_lines[0]
    assert load_manifest(written[0], "good-srv").match_grant("list-files").effect == "allow"
