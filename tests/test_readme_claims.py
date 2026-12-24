"""README claims that the code or a command does not back, and limits it has to state (#295)."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
README = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
SRC = REPO_ROOT / "src" / "bawbel_gate"


def _section(heading: str) -> str:
    """The text of a README section, from its heading line to the next heading of any level."""
    match = re.search(rf"^#+ {re.escape(heading)}\n(.*?)(?=^#+ )", README, re.S | re.M)
    assert match, f"no README section named {heading!r}"
    return match.group(1)


def _event_names_in(bullet_start: str) -> set[str]:
    """The upper-case names in backticks of one bullet, which may wrap onto indented lines."""
    lines = README.splitlines()
    start = next((i for i, ln in enumerate(lines) if ln.startswith(bullet_start)), None)
    assert start is not None, f"no README bullet starts with {bullet_start!r}"
    bullet = [lines[start]]
    for line in lines[start + 1:]:
        if not line.startswith("  "):
            break
        bullet.append(line)
    return set(re.findall(r"`([A-Z_]+)`", " ".join(bullet)))


def test_the_readme_does_not_say_the_gate_never_reads_model_output():
    assert "reads model output" not in README, "the gate reads argument values"


def test_the_readme_has_no_paid_tier_sentence():
    assert "paid tier" not in README


def test_the_readme_does_not_call_the_otel_spans_an_operational_feed():
    assert "operational feed" not in README
    assert "Without it, decision spans are no-ops" not in README


def test_the_readme_says_serve_does_not_start_the_otel_exporter():
    assert "`serve` does not start the exporter" in README


def test_the_approvals_text_says_what_happens_to_webhook_and_slack():
    approvals = " ".join(_section("Approvals").split())
    assert "pass config validation but are not implemented" not in approvals
    assert "is not implemented; 'terminal' is the only channel available" in approvals


def test_the_approvals_text_does_not_call_the_arguments_secret_redacted():
    assert "secret-redacted" not in _section("Approvals")


def test_the_approvals_text_says_which_values_are_shown_in_full():
    text = " ".join(_section("Approvals").split())
    assert "<redacted:secret>" in text
    assert "numbers and dictionary keys" in text


def test_the_windows_sentence_does_not_say_the_job_fails_today():
    assert "it fails today" not in README


def test_the_readme_says_enforcement_covers_the_routed_traffic_only():
    flat = " ".join(README.split())
    assert "does not confine an agent that has another route" in flat
    assert "non-bypassable" not in README


def test_the_audit_log_text_says_the_argument_hash_has_no_salt():
    flat = " ".join(_section("7. Audit and operate").split())
    assert "no salt" in flat


def test_the_readme_names_jq_as_a_prerequisite_of_the_pinning_example():
    assert "`jq`" in _section("Install")


def test_the_readme_says_lint_reaches_a_draft_directory_under_the_manifest_directory():
    flat = " ".join(_section("4. Review and synthesize draft manifests").split())
    assert "`lint` also checks `manifests/draft/`" in flat


def test_the_event_types_the_readme_calls_written_are_the_ones_the_code_appends():
    constants = dict(
        re.findall(r'^(EVENT_[A-Z_]+) = "([A-Z_]+)"', (SRC / "_const.py").read_text("utf-8"), re.M)
    )
    appended = set()
    for path in SRC.rglob("*.py"):
        for constant in re.findall(r'"event":\s*(EVENT_[A-Z_]+)', path.read_text("utf-8")):
            appended.add(constants[constant])
    never_appended = set(constants.values()) - appended
    assert _event_names_in("- Event types the gate writes:") == appended
    assert _event_names_in("- Event types named in the code and never written:") == never_appended


def test_the_known_limits_section_states_each_limit():
    limits = " ".join(_section("Known limits").split())
    for phrase in (
        "does not confine an agent that has another route",
        "is written before the call is forwarded",
        "denied with `audit_unavailable`",
        "does not call `fsync`",
        "holds only complete records",
        "until it is restarted",
        "ends in a partial line when the gate starts",
        "`audit verify` accepts a gap in `seq`",
        "is not re-checked",
        "no `DRIFT_DETECTED` record",
        "`posture` shows 0",
        "receives the baseline and the names its manifest lists",
        "Do not use `--console` under an MCP client",
    ):
        assert phrase in limits, f"the Known limits section does not say: {phrase}"


def test_the_readme_no_longer_says_the_record_is_written_after_the_forward():
    assert "written after the call is forwarded" not in README
    assert "has already reached the server" not in README


def test_the_deny_reasons_table_lists_audit_unavailable_as_the_code_sets_it():
    from bawbel_gate._const import REASON_AUDIT_UNAVAILABLE

    table = _section("Deny reasons")
    reasons = re.findall(r"^\| `([^`]+)` \|", table, re.M)
    assert REASON_AUDIT_UNAVAILABLE in reasons
    flat = " ".join(table.split())
    assert "keeps its own reason" in flat, "a denied call whose record fails is not relabelled"


def test_the_deny_reasons_table_lists_upstream_unavailable_as_the_code_sets_it():
    from bawbel_gate._const import REASON_UPSTREAM_UNAVAILABLE

    table = _section("Deny reasons")
    reasons = re.findall(r"^\| `([^`]+)` \|", table, re.M)
    assert REASON_UPSTREAM_UNAVAILABLE in reasons
    assert "the call may have reached the server" in " ".join(table.split())
