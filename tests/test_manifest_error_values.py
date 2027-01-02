"""A manifest load error never repeats a value from the manifest (#347; DESIGN.md 3.4, point 2).

A manifest that wrongly holds a credential would print it, because the schema validator's
message and the YAML parser's message both repeat what they were given. Here a known string sits
in a wrong-typed field of each kind, in a member name the schema does not know, in a name that
is the key of a mapping, and in a YAML syntax error. It must appear nowhere in what `serve`,
`serve --learn`, `lint`, `verify` and `harden` print, and in no traceback. What the error keeps is
the file, the field path and the expected type, or, for a syntax error, the line and the column.
"""

from __future__ import annotations

import traceback
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from bawbel_gate import cli
from bawbel_gate.policy.manifest import ManifestError, load_manifest
from tests.pin_helpers import BASE_MANIFEST, run_cli, write_gate_yaml, write_tools_file

CANARY = "CANARY-8d41c6e0-must-not-print"
CANARY_NAME = "CANARY_8d41c6e0_must_not_print"  # a valid tool name, for a duplicate grant name
CANARY_SPACED = "CANARY 8d41c6e0 must not print"  # not a grant name: DESIGN.md 4.2 refuses a space
NUMBER = 7424242
PIECES = ("8d41c6e0", str(NUMBER))  # a part of the string or the number counts as repeating it

MITIGATIONS = Path(__file__).resolve().parent.parent / "mitigations" / "ave-mitigations.json"


def _base() -> dict:
    return yaml.safe_load(BASE_MANIFEST.read_text(encoding="utf-8"))


def _set(path: tuple, value):
    def apply(manifest: dict) -> None:
        node = manifest
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
    return apply


def _drop(key: str):
    def apply(manifest: dict) -> None:
        del manifest[key]
    return apply


TOOL = ("grants", "tools", 0)

# A manifest the schema refuses. The first line of each comment says what kind of error it is.
SCHEMA_CASES = {
    # type: a string, a list, an object, a number or a document where another type is expected
    "string-where-boolean": _set(("trifecta", "private_data"), CANARY),
    "string-where-array": _set(("grants", "tools"), CANARY),
    "string-where-object": _set(("trifecta",), CANARY),
    "string-where-integer": _set(("approval",), {"timeout_seconds": CANARY}),
    "list-where-string": _set(("provenance_class",), [CANARY]),
    "object-where-string": _set(("provenance_class",), {CANARY: CANARY}),
    "object-where-array": _set(("grants", "tools"), {"name": CANARY}),
    "list-where-object": _set(("trifecta",), [CANARY]),
    "number-where-boolean": _set(("trifecta", "private_data"), NUMBER),
    "number-where-string": _set(("provenance_class",), NUMBER),
    # enum, const and pattern
    "enum-effect": _set((*TOOL, "effect"), CANARY),
    "enum-instruction-authority": _set(("instruction_authority",), CANARY),
    "enum-subject-kind": _set(("subject", "kind"), CANARY),
    "const-schema": _set(("schema",), CANARY),
    "pattern-subject-name": _set(("subject", "name"), CANARY),
    "pattern-tool-name": _set((*TOOL, "name"), CANARY_SPACED),
    "pattern-provenance-class": _set(("provenance_class",), CANARY),
    "pattern-sha256": _set(("subject", "tool_schema_integrity"), CANARY),
    # minimum and maximum
    "below-minimum": _set(("approval",), {"timeout_seconds": -NUMBER}),
    "above-maximum": _set(("approval",), {"timeout_seconds": NUMBER}),
    # a name that the schema does not know
    "unknown-member-at-the-top": _set((CANARY,), True),
    "unknown-member-in-an-object": _set(("trifecta", CANARY), True),
    "unknown-member-in-a-grant": _set((*TOOL, CANARY), "x"),
    "unknown-member-holding-the-string": _set(("unknown_member",), CANARY),
    "unknown-member-in-environment": _set(("environment",), {CANARY: [CANARY]}),
    # a name chosen by the manifest: the key of a mapping
    "key-that-fails-the-name-pattern": _set((*TOOL, "conditions"), {CANARY: {"equals": 1}}),
    "valid-key-with-a-wrong-type": _set((*TOOL, "conditions"), {f"args.{CANARY_NAME}": 5}),
    "valid-key-with-an-unknown-member": _set(
        (*TOOL, "conditions"), {f"args.{CANARY_NAME}": {CANARY: 1}}
    ),
    "valid-key-with-a-wrong-value": _set(
        (*TOOL, "conditions"), {f"args.{CANARY_NAME}": {"max_bytes": CANARY}}
    ),
    # oneOf: both alternatives hold, so the validator would print the whole object
    "one-of": _set(("taint_rules",), [{
        "when": {"tainted_by_any": ["web.fetched"]},
        "then": [{"effect": "deny", "tool": CANARY_NAME, "tools_with": "private_data"}],
    }]),
    # a required member is missing
    "missing-member": _drop("grants"),
}

SEMANTIC_CASES = {
    "duplicate-grant-names": _set(("grants", "tools"), [
        {"name": CANARY_NAME, "effect": "allow"}, {"name": CANARY_NAME, "effect": "deny"},
    ]),
}

# Text the YAML parser refuses, or that is not a manifest at all. Each holds the known string.
SYNTAX_CASES = {
    "unclosed-flow-sequence": f"provenance_class: [{CANARY}\ntrifecta: {{}}\n",
    "mapping-value-not-allowed": f"a: b: {CANARY}\n",
    "undefined-alias": f"x: *{CANARY}\n",
    "unknown-tag": f"x: !{CANARY} y\n",
    "python-object-tag": f"x: !!python/object:{CANARY} {{}}\n",
    "unterminated-quote": f'subject: "{CANARY}\n',
    "tab-indentation": f"subject:\n\t{CANARY}: 1\n",
    "control-character": f"x: {CANARY}\x00\n",
    "second-document": f"a: 1\n---\nb: {CANARY}\n",
    "list-document": f"- {CANARY}\n- b\n",
    "scalar-document": f"{CANARY}\n",
    "invalid-utf-8": b"provenance_class: " + CANARY.encode() + b"\xff\xfe\n",
}


def _write(tmp_path: Path, content: dict | str | bytes) -> Path:
    path = tmp_path / "manifests" / "files.cap.yaml"
    path.parent.mkdir(exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    elif isinstance(content, str):
        path.write_text(content, encoding="utf-8")
    else:
        path.write_text(yaml.safe_dump(content, sort_keys=False), encoding="utf-8")
    return path


def _schema_manifest(tmp_path: Path, mutate) -> Path:
    manifest = _base()
    mutate(manifest)
    return _write(tmp_path, manifest)


def _assert_no_value(text: str, where: str) -> None:
    for piece in (CANARY, CANARY_NAME, *PIECES):
        assert piece not in text, f"{where} repeats {piece!r}:\n{text}"


def _invoke(*args: str):
    return CliRunner().invoke(cli.main, list(args), input="")


def _assert_a_clean_refusal(result, where: str) -> None:
    """Exit 1 through sys.exit, never a traceback, and nothing from the manifest on any stream."""
    assert result.exit_code == 1, f"{where}: exit {result.exit_code}\n{result.output}"
    assert result.exception is None or isinstance(result.exception, SystemExit), (
        f"{where} ended with an uncaught {type(result.exception).__name__}"
    )
    _assert_no_value(result.output, where)
    if result.exception is not None:
        _assert_no_value("".join(traceback.format_exception(result.exception)), where)


def _load_error(path: Path) -> ManifestError:
    with pytest.raises(ManifestError) as caught:
        load_manifest(path, "files")
    return caught.value


class TestLoadManifestNeverRepeatsAValue:
    @pytest.mark.parametrize("case", sorted(SCHEMA_CASES))
    def test_a_schema_error_holds_no_value(self, tmp_path, case):
        error = _load_error(_schema_manifest(tmp_path, SCHEMA_CASES[case]))
        _assert_no_value(str(error), case)
        _assert_no_value("".join(traceback.format_exception(error)), f"{case} traceback")

    @pytest.mark.parametrize("case", sorted(SEMANTIC_CASES))
    def test_a_semantic_error_holds_no_value(self, tmp_path, case):
        error = _load_error(_schema_manifest(tmp_path, SEMANTIC_CASES[case]))
        _assert_no_value(str(error), case)

    @pytest.mark.parametrize("case", sorted(SYNTAX_CASES))
    def test_a_syntax_error_is_a_manifest_error_that_holds_no_value(self, tmp_path, case):
        error = _load_error(_write(tmp_path, SYNTAX_CASES[case]))
        _assert_no_value(str(error), case)
        _assert_no_value("".join(traceback.format_exception(error)), f"{case} traceback")

    def test_a_valid_value_next_to_an_error_is_not_printed_either(self, tmp_path):
        manifest = _base()
        manifest["subject"]["name"] = "canary-8d41c6e0-valid"
        manifest["trifecta"]["private_data"] = "yes"
        error = _load_error(_write(tmp_path, manifest))
        assert "8d41c6e0" not in str(error)
        assert "trifecta.private_data" in str(error)


class TestTheErrorIsStillUseful:
    """The file, the field path and the expected type stay."""

    CASES = {
        "string-where-boolean": ["$.trifecta.private_data", "boolean"],
        "string-where-array": ["$.grants.tools", "array"],
        "string-where-object": ["$.trifecta", "object"],
        "string-where-integer": ["$.approval.timeout_seconds", "integer"],
        "enum-effect": ["$.grants.tools[0].effect", "allow", "approve", "deny"],
        "const-schema": ["$.schema", "bawbel/capability-manifest/v1"],
        "pattern-subject-name": ["$.subject.name", "pattern"],
        "below-minimum": ["$.approval.timeout_seconds", "5"],
        "above-maximum": ["$.approval.timeout_seconds", "3600"],
        "unknown-member-at-the-top": ["$", "provenance_class", "instruction_authority"],
        "unknown-member-in-an-object": ["$.trifecta", "private_data"],
        "valid-key-with-a-wrong-type": ["$.grants.tools[0].conditions.<name>", "object"],
        "key-that-fails-the-name-pattern": ["$.grants.tools[0].conditions", "member names", "args"],
        "one-of": ["$.taint_rules[0].then[0]", "exactly one", "tool, tools_with"],
        "missing-member": ["grants"],
    }

    @pytest.mark.parametrize("case", sorted(CASES))
    def test_the_message_names_the_file_the_path_and_the_expected_type(self, tmp_path, case):
        path = _schema_manifest(tmp_path, SCHEMA_CASES[case])
        message = str(_load_error(path))
        assert str(path) in message
        for part in self.CASES[case]:
            assert part in message, f"{part!r} is not in: {message}"

    @pytest.mark.parametrize("case", ["unclosed-flow-sequence", "mapping-value-not-allowed"])
    def test_a_syntax_error_names_the_file_the_line_and_the_column(self, tmp_path, case):
        path = _write(tmp_path, SYNTAX_CASES[case])
        message = str(_load_error(path))
        assert str(path) in message
        assert "line 1" in message or "line 2" in message
        assert "column" in message

    def test_a_document_that_is_not_a_mapping_says_so(self, tmp_path):
        message = str(_load_error(_write(tmp_path, SYNTAX_CASES["list-document"])))
        assert "mapping" in message


class TestEveryCommandKeepsTheValueOffItsOutput:
    @pytest.mark.parametrize("case", sorted(SCHEMA_CASES) + sorted(SEMANTIC_CASES))
    @pytest.mark.parametrize("extra", [[], ["--learn"]], ids=["serve", "serve-learn"])
    def test_serve_on_a_refused_manifest(self, tmp_path, case, extra):
        mutate = {**SCHEMA_CASES, **SEMANTIC_CASES}[case]
        manifest = _schema_manifest(tmp_path, mutate)
        gate_yaml = write_gate_yaml(tmp_path, manifest)
        result = _invoke("serve", "--config", str(gate_yaml), *extra)
        _assert_a_clean_refusal(result, f"serve {' '.join(extra)} on {case}")
        assert "manifest error" in result.output

    @pytest.mark.parametrize("case", sorted(SCHEMA_CASES))
    def test_lint_on_a_refused_manifest(self, tmp_path, case):
        manifest = _schema_manifest(tmp_path, SCHEMA_CASES[case])
        result = _invoke("lint", str(manifest.parent))
        _assert_a_clean_refusal(result, f"lint on {case}")
        assert "FAIL files.cap.yaml" in result.output

    @pytest.mark.parametrize("case", sorted(SYNTAX_CASES))
    @pytest.mark.parametrize("extra", [[], ["--learn"]], ids=["serve", "serve-learn"])
    def test_serve_on_text_that_is_not_a_manifest(self, tmp_path, case, extra):
        manifest = _write(tmp_path, SYNTAX_CASES[case])
        gate_yaml = write_gate_yaml(tmp_path, manifest)
        result = _invoke("serve", "--config", str(gate_yaml), *extra)
        _assert_a_clean_refusal(result, f"serve {' '.join(extra)} on {case}")
        assert "manifest error" in result.output

    @pytest.mark.parametrize("case", sorted(SYNTAX_CASES))
    def test_lint_on_text_that_is_not_a_manifest(self, tmp_path, case):
        manifest = _write(tmp_path, SYNTAX_CASES[case])
        result = _invoke("lint", str(manifest.parent))
        _assert_a_clean_refusal(result, f"lint on {case}")
        assert "FAIL files.cap.yaml" in result.output

    @pytest.mark.parametrize("case", sorted(SYNTAX_CASES))
    def test_verify_on_text_that_is_not_a_manifest(self, tmp_path, case):
        manifest = _write(tmp_path, SYNTAX_CASES[case])
        tools = write_tools_file(tmp_path, [{"name": "get_file", "description": "x"}])
        result = _invoke("verify", str(tools), str(manifest))
        _assert_a_clean_refusal(result, f"verify on {case}")

    @pytest.mark.parametrize("case", sorted(SYNTAX_CASES))
    def test_harden_on_text_that_is_not_a_manifest(self, tmp_path, case):
        manifest = _write(tmp_path, SYNTAX_CASES[case])
        result = _invoke(
            "harden", "--ave", "AVE-2026-00041", "--manifest", str(manifest),
            "--mitigations", str(MITIGATIONS), "--allow-unreviewed",
        )
        _assert_a_clean_refusal(result, f"harden on {case}")


class TestTheRealCommandLine:
    """The same through a separate process, where an uncaught exception prints a traceback."""

    END_TO_END = ["unknown-tag", "undefined-alias", "unclosed-flow-sequence", "invalid-utf-8"]

    @pytest.mark.parametrize("case", END_TO_END)
    @pytest.mark.parametrize("extra", [[], ["--learn"]], ids=["serve", "serve-learn"])
    def test_serve_prints_no_value_and_no_traceback(self, tmp_path, case, extra):
        manifest = _write(tmp_path, SYNTAX_CASES[case])
        gate_yaml = write_gate_yaml(tmp_path, manifest)
        proc = run_cli("serve", "--config", str(gate_yaml), *extra, cwd=tmp_path)
        assert proc.returncode == 1
        assert "Traceback" not in proc.stderr
        _assert_no_value(proc.stdout + proc.stderr, f"serve {extra} on {case}")

    @pytest.mark.parametrize(
        "case", ["unknown-member-at-the-top", "string-where-boolean", "one-of"]
    )
    @pytest.mark.parametrize("extra", [[], ["--learn"]], ids=["serve", "serve-learn"])
    def test_serve_on_a_schema_error_prints_no_value(self, tmp_path, case, extra):
        manifest = _schema_manifest(tmp_path, SCHEMA_CASES[case])
        gate_yaml = write_gate_yaml(tmp_path, manifest)
        proc = run_cli("serve", "--config", str(gate_yaml), *extra, cwd=tmp_path)
        assert proc.returncode == 1
        assert "Traceback" not in proc.stderr
        _assert_no_value(proc.stdout + proc.stderr, f"serve {extra} on {case}")

    @pytest.mark.parametrize("case", END_TO_END)
    def test_lint_verify_and_harden_print_no_value_and_no_traceback(self, tmp_path, case):
        manifest = _write(tmp_path, SYNTAX_CASES[case])
        tools = write_tools_file(tmp_path, [{"name": "get_file", "description": "x"}])
        for args in (
            ["lint", str(manifest.parent)],
            ["verify", str(tools), str(manifest)],
            ["harden", "--ave", "AVE-2026-00041", "--manifest", str(manifest),
             "--mitigations", str(MITIGATIONS), "--allow-unreviewed"],
        ):
            proc = run_cli(*args, cwd=tmp_path)
            assert proc.returncode == 1, (args[0], proc.stdout, proc.stderr)
            assert "Traceback" not in proc.stderr, args[0]
            _assert_no_value(proc.stdout + proc.stderr, f"{args[0]} on {case}")
