"""bawbel-gate CLI entry point. See DESIGN.md 11.5 for the full command surface."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from bawbel_gate._const import (
    CONSOLE_DEFAULT_HOST,
    CONSOLE_DEFAULT_PORT,
    HUB_DEFAULT_HOST,
    HUB_DEFAULT_PORT,
    HUB_MAX_BODY_BYTES,
    HUB_REQUEST_TIMEOUT_S,
    LINT_UNENFORCED_ISSUE,
    LINT_WARN_UNENFORCED,
)



@click.group()
@click.version_option(package_name="bawbel-gate")
def main() -> None:
    """bawbel-gate: runtime enforcement proxy for MCP agents."""


# ---------------------------------------------------------------------------
# serve
# ---------------------------------------------------------------------------

@main.command()
@click.option("--config", "-c", required=True, type=click.Path(exists=True, path_type=Path),
              help="Path to gate.yaml.")
@click.option("--learn", "learn_mode", is_flag=True, default=False,
              help="Observe-only mode: enforce nothing, record everything.")
@click.option(
    "--console", "console_addr", default=None, metavar="HOST:PORT",
    envvar="BAWBEL_CONSOLE_ADDR",
    help=f"Start the embedded console on HOST:PORT. Env: BAWBEL_CONSOLE_ADDR. "
         f"Default: {CONSOLE_DEFAULT_HOST}:{CONSOLE_DEFAULT_PORT}.",
)
@click.option(
    "--keep-argument-values", "keep_values", is_flag=True, default=False,
    help="With --learn: also keep the first 32 characters of each string argument value, in "
         "clear text, in learn.observations.jsonl (mode 0600).",
)
def serve(
    config: Path, learn_mode: bool, console_addr: str | None, keep_values: bool = False
) -> None:
    """Start the gate proxy (or in learning mode, a transparent recorder)."""
    from bawbel_gate.mux.config import load_config, ConfigError
    from bawbel_gate.mux.transport import use_utf8
    if keep_values and not learn_mode:
        click.echo("bawbel-gate: --keep-argument-values needs --learn", err=True)
        sys.exit(2)
    try:
        cfg = load_config(config)
    except ConfigError as exc:
        click.echo(f"bawbel-gate: config error: {exc}", err=True)
        sys.exit(1)

    console_state = _start_console_server(console_addr, cfg) if console_addr is not None else None
    use_utf8(sys.stdout)  # MCP requires UTF-8; the codec of the process may not be (DESIGN.md 3.3)

    # stdout is the JSON-RPC channel of an MCP stdio server. The banner goes to stderr.
    if learn_mode:
        click.echo(
            "bawbel-gate: learning mode active: enforcing NOTHING, recording everything", err=True
        )
        if keep_values:
            click.echo(
                "bawbel-gate: warning: --keep-argument-values keeps the first 32 characters of "
                "every string argument value in clear text in learn.observations.jsonl (mode "
                "0600 on POSIX systems; Windows ignores it). Treat that file as sensitive.",
                err=True,
            )
        _warn_if_argument_text(Path("learn.observations.jsonl"))
        _run_learn_serve(cfg, console_state, keep_values)
    else:
        click.echo("bawbel-gate: enforcement mode active", err=True)
        _run_enforce_serve(cfg, console_state)


def _start_console_server(addr: str, cfg) -> "ConsoleState":  # type: ignore[no-untyped-def]
    """Parse HOST:PORT and start the embedded console in a background thread."""
    from bawbel_gate.console.server import ConsoleServer
    from bawbel_gate.console.state import ConsoleState
    import datetime

    if ":" in addr:
        host, port_str = addr.rsplit(":", 1)
        port = int(port_str)
    else:
        host = addr
        port = CONSOLE_DEFAULT_PORT

    state = ConsoleState(
        sessions={},
        manifests={},
        audit_log=cfg.audit_log,
        started_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        config_sha256="sha256:" + "0" * 64,
    )
    server = ConsoleServer(state=state, host=host, port=port)
    server.start_background()
    # Standard output is the JSON-RPC channel to the host (DESIGN.md 3.3, 13.1).
    click.echo(f"console: http://{host}:{server.port}/?t={server.token}", err=True)
    return state


def _warn_if_argument_text(obs: Path) -> None:
    """Say so when an observations file holds argument text (an earlier version, or the flag)."""
    import shlex
    from bawbel_gate.learn.recorder import file_holds_argument_text
    if file_holds_argument_text(obs):
        exact = obs.resolve()
        delete = f'del "{exact}"' if sys.platform == "win32" else f"rm {shlex.quote(str(exact))}"
        click.echo(
            f"bawbel-gate: warning: {exact} holds argument text in clear text (written by an "
            "earlier version or with --keep-argument-values). Treat it as sensitive. The gate "
            "never rewrites or deletes this file, and serve --learn only appends to it. "
            f"To delete it, run: {delete}",
            err=True,
        )


def _run_learn_serve(cfg, console_state, keep_values=False) -> None:  # type: ignore[no-untyped-def]
    """Transparent proxy with learning recorder. See DESIGN.md 7.5, mux/proxy.py."""
    from bawbel_gate.mux.proxy import SessionNotStarted, run_learn
    from bawbel_gate.mux.stop import StopOnSigterm
    from bawbel_gate.mux.transport import HostSpeaksHttp2
    from bawbel_gate.policy.manifest import ManifestError
    try:
        with StopOnSigterm(len(cfg.servers)):  # SIGTERM ends the session as SIGINT does
            run_learn(cfg, console_state=console_state, keep_argument_values=keep_values)
    except KeyboardInterrupt:
        click.echo("bawbel-gate: stopped", err=True)
    except HostSpeaksHttp2:
        _refuse_http2_host()
    except SessionNotStarted as exc:
        _refuse_to_start(exc)
    except ManifestError as exc:
        click.echo(f"bawbel-gate: manifest error: {exc}", err=True)
        sys.exit(1)


def _refuse_to_start(exc: Exception) -> None:
    """DESIGN.md 8.6, rule 4: SESSION_START could not be written, so no session was started. One
    stderr line that names the reason, no stdout, status 1."""
    click.echo(f"bawbel-gate: no session was started: {exc}", err=True)
    sys.exit(1)


def _refuse_http2_host() -> None:
    """DESIGN.md 3.3, "A host that speaks HTTP/2": one stderr line, no stdout, status 1."""
    click.echo(
        "bawbel-gate: this client needs MCP over HTTP/2, which this version of the gate does not "
        "support",
        err=True,
    )
    sys.exit(1)


def _run_enforce_serve(cfg, console_state) -> None:  # type: ignore[no-untyped-def]
    """Full enforcement proxy. See DESIGN.md 3.3, 5.2, mux/proxy.py."""
    from bawbel_gate.mux.proxy import SessionNotStarted, run_enforce
    from bawbel_gate.mux.stop import StopOnSigterm
    from bawbel_gate.mux.transport import HostSpeaksHttp2
    from bawbel_gate.policy.manifest import ManifestError
    try:
        with StopOnSigterm(len(cfg.servers)):  # SIGTERM ends the session as SIGINT does
            run_enforce(cfg, console_state=console_state)
    except KeyboardInterrupt:
        click.echo("bawbel-gate: stopped", err=True)
    except HostSpeaksHttp2:
        _refuse_http2_host()
    except SessionNotStarted as exc:
        _refuse_to_start(exc)
    except ManifestError as exc:
        click.echo(f"bawbel-gate: manifest error: {exc}", err=True)
        sys.exit(1)


# ---------------------------------------------------------------------------
# learn subgroup
# ---------------------------------------------------------------------------

@main.group("learn")
def learn_group() -> None:
    """Learning mode commands."""


@learn_group.command("report")
@click.option("--obs", default="learn.observations.jsonl", type=click.Path(path_type=Path),
              help="Observations JSONL file written by learning mode.")
def learn_report(obs: Path) -> None:
    """Print per-server tool usage report from learning mode observations."""
    from bawbel_gate.learn.report import render_report
    _warn_if_argument_text(obs)
    render_report(obs, sys.stdout)


@learn_group.command("synthesize")
@click.option("--obs", default="learn.observations.jsonl", type=click.Path(path_type=Path),
              help="Observations JSONL file.")
@click.option("--out", required=True, type=click.Path(file_okay=False, path_type=Path),
              help="Output directory for draft manifests.")
def learn_synthesize(obs: Path, out: Path) -> None:
    """Generate draft capability manifests from learning mode observations."""
    from bawbel_gate.learn.synthesize import synthesize_manifests
    _warn_if_argument_text(obs)
    synthesize_manifests(obs, out)


# ---------------------------------------------------------------------------
# audit subgroup
# ---------------------------------------------------------------------------

@main.group("audit")
def audit_group() -> None:
    """Audit log commands."""


@audit_group.command("verify")
@click.argument("file", type=click.Path(exists=True, path_type=Path))
def audit_verify(file: Path) -> None:
    """Verify hash chain integrity of an audit log file."""
    from bawbel_gate.audit.writer import verify_chain
    result = verify_chain(file)
    if result.ok:
        click.echo(f"ok: {result.records} records, chain intact")
        click.echo(f"chain verified: {file}")
    else:
        click.echo(f"FAIL: {result.error}", err=True)
        sys.exit(1)


@audit_group.command("tail")
@click.argument("file", type=click.Path(exists=True, path_type=Path))
@click.option("--follow", "-f", is_flag=True, default=False,
              help="Follow log (like tail -f).")
@click.option("--lines", "-n", default=20, show_default=True)
def audit_tail(file: Path, follow: bool, lines: int) -> None:
    """Print the last N records from an audit log."""
    import time
    all_lines = file.read_text(encoding="utf-8").splitlines()
    for line in all_lines[-lines:]:
        if line.strip():
            click.echo(line)
    if follow:
        with file.open(encoding="utf-8") as fh:
            fh.seek(0, 2)
            while True:
                line = fh.readline()
                if line:
                    click.echo(line.rstrip())
                else:
                    time.sleep(0.1)


# ---------------------------------------------------------------------------
# clear
# ---------------------------------------------------------------------------

@main.command("clear")
@click.option("--session", required=True, help="Session ID to clear.")
@click.option("--confirm", is_flag=True, required=True,
              help="Required explicit confirmation flag.")
@click.option("--audit-log", default="bawbel-audit.jsonl", type=click.Path(path_type=Path),
              help="Audit log file to append the SESSION_CLEAR record to.")
def clear_session(session: str, confirm: bool, audit_log: Path) -> None:
    """Reset taint for a session (operator action, audited). See DESIGN.md 6.1."""
    import datetime
    from bawbel_gate.audit.errors import AuditUnavailable
    from bawbel_gate.audit.writer import AuditWriter
    from bawbel_gate._const import EVENT_SESSION_CLEAR

    if not confirm:
        click.echo("bawbel-gate: --confirm flag required for SESSION_CLEAR", err=True)
        sys.exit(1)

    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    writer = AuditWriter.from_existing(audit_log)
    try:
        record_hash = writer.append({
            "ts": ts,
            "event": EVENT_SESSION_CLEAR,
            "session": session,
            "operator": "cli",
        })
    except AuditUnavailable as exc:  # DESIGN.md 8.6, rule 3: an error, and nothing is written
        click.echo(f"bawbel-gate: SESSION_CLEAR was not written: {exc.describe()}", err=True)
        sys.exit(1)
    click.echo(f"bawbel-gate: SESSION_CLEAR written for session {session}")
    click.echo(f"  audit record: {record_hash}")
    click.echo(f"  log: {audit_log}")


# ---------------------------------------------------------------------------
# lint
# ---------------------------------------------------------------------------

@main.command("lint")
@click.argument("manifest_dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--schema", default="capability-manifest/v1", show_default=True)
@click.option("--forbid-effect", default=None,
              help="Fail if any grant has this effect (e.g. 'allow' for prod check).")
@click.option("--tools-with", default=None,
              help="Scope --forbid-effect to tools with this trifecta flag.")
def lint(
    manifest_dir: Path, schema: str, forbid_effect: str | None, tools_with: str | None
) -> None:
    """Validate manifests in MANIFEST_DIR against the capability-manifest schema."""
    import yaml as _yaml
    from bawbel_gate.lint_checks import unenforced_declarations
    from bawbel_gate.policy.manifest import schema_problems, yaml_problem

    errors_found = False

    for manifest_file in sorted(manifest_dir.rglob("*.yaml")):
        # DESIGN.md 4: an error names the field and the expected type and repeats no value.
        try:
            raw = _yaml.safe_load(manifest_file.read_text(encoding="utf-8"))
        except UnicodeDecodeError:
            errors_found = True
            click.echo(f"FAIL {manifest_file.name}: not valid UTF-8 text")
            continue
        except _yaml.YAMLError as exc:
            errors_found = True
            click.echo(f"FAIL {manifest_file.name}: {yaml_problem(exc)}")
            continue
        errs = schema_problems(raw)
        if errs:
            errors_found = True
            click.echo(f"FAIL {manifest_file.name}: {len(errs)} schema error(s)")
            for message in errs:
                click.echo(f"  {message}")
            continue

        # Warn only. See DESIGN.md 11.5: a warning never changes the exit code.
        for declaration in unenforced_declarations(raw):
            click.echo(
                f"warn {manifest_file.name}: {LINT_WARN_UNENFORCED} {declaration} is declared"
                f" and not enforced (DESIGN.md 2.2, issue #{LINT_UNENFORCED_ISSUE})"
            )

        if forbid_effect:
            for grant in raw.get("grants", {}).get("tools", []):
                if (
                    grant.get("effect") == forbid_effect
                    and (tools_with is None or raw.get("trifecta", {}).get(tools_with))
                ):
                    click.echo(
                        f"FAIL {manifest_file.name}: grant '{grant['name']}'"
                        f" has forbidden effect '{forbid_effect}'"
                    )
                    errors_found = True
                    break
            else:
                click.echo(f"ok   {manifest_file.name}")
        else:
            click.echo(f"ok   {manifest_file.name}")

    if errors_found:
        sys.exit(1)


def _warn_grants_matching_no_tool(
    manifest_raw: dict, manifest_file: Path, tools: list, tools_file: Path
) -> None:
    """One stderr line for each grant other than `*` that names no tool of the tools file (5.4).

    Only an entry that is an object with a string name counts as a tool. The exit status and
    standard output of the command are not touched.
    """
    from bawbel_gate.policy.unmatched import grants_matching_no_tool, quote, warning_lines

    # verify applies no schema to the manifest (DESIGN.md 5.4): any shape under `grants` is
    # possible, and what is not a mapping with a list of grants holds no rule.
    section = manifest_raw.get("grants")
    grants = section.get("tools") if isinstance(section, dict) else None
    if not isinstance(grants, list):
        grants = []
    names = [g["name"] for g in grants if isinstance(g, dict) and isinstance(g.get("name"), str)]
    offered = [t["name"] for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)]
    rules = grants_matching_no_tool(names, offered)
    for line in warning_lines("manifest", manifest_file.name, rules, quote(tools_file.name)):
        click.echo(f"bawbel-gate: warning: {line}", err=True)


# ---------------------------------------------------------------------------
# verify - tool schema pinning check and re-pin
# ---------------------------------------------------------------------------

@main.command("verify")
@click.argument("tools_json", type=click.Path(exists=True, path_type=Path))
@click.argument("manifest_file", type=click.Path(exists=True, path_type=Path))
@click.option("--accept", is_flag=True, default=False,
              help="Store the current hash of TOOLS_JSON in the manifest. "
                   "Review what changed first.")
def verify(tools_json: Path, manifest_file: Path, accept: bool) -> None:
    """Check or update the tool schema pin in a manifest. See DESIGN.md 8.1.

    TOOLS_JSON is a JSON file containing the tools/list response body (list of tool objects).
    MANIFEST_FILE is the capability manifest YAML to check or update.

    --accept is the review step. verify prints the stored and the current hash and nothing else
    about what changed, so compare the tool descriptions yourself before you run it. With
    --accept it stores the current hash of TOOLS_JSON in the manifest, replacing a stored pin
    that no longer matches, and it moves a pin found at the top level of the manifest under
    subject. Without --accept, it compares the pin under subject, and a pin at the top level
    exits 1.
    """
    import json as _json
    import yaml as _yaml
    from bawbel_gate.integrity.pinning import pin_tool_schema, detect_drift
    from bawbel_gate.policy.manifest import ManifestError, parse_manifest_text, read_manifest_text

    tools = _json.loads(tools_json.read_text(encoding="utf-8"))
    if not isinstance(tools, list):
        click.echo("bawbel-gate: tools JSON must be a list of tool objects", err=True)
        sys.exit(1)

    try:
        manifest_raw = parse_manifest_text(read_manifest_text(manifest_file), manifest_file)
    except ManifestError as exc:
        click.echo(f"bawbel-gate: {exc}", err=True)
        sys.exit(1)
    subject = manifest_raw.get("subject", {})
    if not isinstance(subject, dict):
        click.echo(f"bawbel-gate: {manifest_file.name}: subject must be a mapping", err=True)
        sys.exit(1)

    _warn_grants_matching_no_tool(manifest_raw, manifest_file, tools, tools_json)

    def _save() -> None:
        manifest_file.write_text(
            _yaml.dump(manifest_raw, default_flow_style=False, sort_keys=False),
            encoding="utf-8",
        )

    # The pin belongs under subject (DESIGN.md 4.1). The schema does not allow it at the top
    # level. Without --accept, a pin found there is reported and nothing is changed; with
    # --accept it is moved under subject. A top-level field that is null holds no pin.
    has_top_level_field = "tool_schema_integrity" in manifest_raw
    top_level_pin = manifest_raw.get("tool_schema_integrity")
    if has_top_level_field and top_level_pin is not None and not accept:
        click.echo(
            f"bawbel-gate: {manifest_file.name}: legacy top-level pin found; "
            "run verify --accept to move it under subject",
            err=True,
        )
        sys.exit(1)
    if accept and has_top_level_field:
        if top_level_pin is None:
            del manifest_raw["tool_schema_integrity"]
            _save()
            click.echo(
                "bawbel-gate: removed an empty tool_schema_integrity field from the top "
                f"level of {manifest_file.name}",
                err=True,
            )
        else:
            if subject.get("tool_schema_integrity") not in (None, top_level_pin):
                click.echo(
                    f"bawbel-gate: {manifest_file.name}: tool_schema_integrity is set at the "
                    "top level and under subject with different values; nothing was changed. "
                    "Remove one of them by hand and run verify again.",
                    err=True,
                )
                sys.exit(1)
            del manifest_raw["tool_schema_integrity"]
            manifest_raw.setdefault("subject", {})["tool_schema_integrity"] = top_level_pin
            _save()
            click.echo(
                f"bawbel-gate: moved tool_schema_integrity from the top level to subject "
                f"in {manifest_file.name}",
                err=True,
            )
        subject = manifest_raw.get("subject", {})

    stored_pin = subject.get("tool_schema_integrity")
    current_pin = pin_tool_schema(tools)

    if stored_pin is None:
        click.echo(f"no pin stored in {manifest_file.name}")
        if accept:
            manifest_raw.setdefault("subject", {})["tool_schema_integrity"] = current_pin
            _save()
            click.echo(f"pinned: {current_pin}")
        else:
            click.echo(f"current hash: {current_pin}")
            click.echo("run with --accept to pin this schema")
        return

    result = detect_drift(tools, stored_pin)
    if not result.drifted:
        click.echo(f"ok: no drift ({manifest_file.name} pin matches current tools/list)")
        click.echo(f"  pin: {stored_pin}")
        return

    click.echo(f"DRIFT DETECTED in {manifest_file.name}", err=True)
    click.echo(f"  stored:  {stored_pin}", err=True)
    click.echo(f"  current: {current_pin}", err=True)
    if accept:
        manifest_raw.setdefault("subject", {})["tool_schema_integrity"] = current_pin
        _save()
        click.echo(f"accepted: pin updated to {current_pin}")
        click.echo(
            f"bawbel-gate: {manifest_file.name}: accepted drift; pin changed from "
            f"{stored_pin} to {current_pin}",
            err=True,
        )
    else:
        click.echo("run with --accept to update the pin after reviewing the diff", err=True)
        sys.exit(1)


# ---------------------------------------------------------------------------
# harden - merge AVE mitigation stanza into a manifest
# ---------------------------------------------------------------------------

@main.command("harden")
@click.option("--ave", "ave_id", required=True, help="AVE ID to harden against.")
@click.option(
    "--manifest", default=None, type=click.Path(path_type=Path),
    help="Target manifest file to merge into.",
)
@click.option("--allow-unreviewed", is_flag=True, default=False,
              help="Proceed even if the stanza review_status is not 'reviewed'.")
@click.option(
    "--mitigations",
    default=None,
    type=click.Path(path_type=Path),
    help="Path to ave-mitigations.json. Default: the file packaged with bawbel-gate.",
)
@click.option("--write", is_flag=True, default=False,
              help="Write the merged manifest back to --manifest.")
def harden(
    ave_id: str, manifest: Path | None, allow_unreviewed: bool,
    mitigations: Path | None, write: bool,
) -> None:
    """Merge an AVE mitigation stanza into a capability manifest. See DESIGN.md 11.5."""
    from bawbel_gate.integrity.harden import apply_harden, default_mitigations_path, HardenError

    try:
        result = apply_harden(
            ave_id=ave_id,
            manifest_path=manifest,
            mitigations_path=mitigations if mitigations is not None else default_mitigations_path(),
            allow_unreviewed=allow_unreviewed,
            write=write,
        )
    except HardenError as exc:
        click.echo(f"bawbel-gate: harden error: {exc}", err=True)
        sys.exit(1)

    click.echo(f"AVE: {result.ave_id}  review_status: {result.review_status}")
    if result.diff:
        click.echo(result.diff)
    if result.applied:
        click.echo(f"written: {result.manifest_path}")
    elif manifest is not None:
        click.echo("dry-run: pass --write to apply the merge")


# ---------------------------------------------------------------------------
# posture - agent-risk-posture report (see DESIGN.md 8.5, M5)
# ---------------------------------------------------------------------------

@main.command("posture")
@click.option(
    "--audit-log",
    default="bawbel-audit.jsonl",
    type=click.Path(path_type=Path),
    show_default=True,
    envvar="BAWBEL_AUDIT_LOG",
    help="Audit log file to analyse. Env: BAWBEL_AUDIT_LOG.",
)
@click.option("--json", "as_json", is_flag=True, default=False,
              help="Emit report as JSON instead of human-readable text.")
def posture(audit_log: Path, as_json: bool) -> None:
    """Generate an agent-risk-posture report from an audit log. See DESIGN.md 8.5."""
    from bawbel_gate.ops.posture import compute_posture, render_posture_report, PostureError

    try:
        stats = compute_posture(audit_log)
    except PostureError as exc:
        click.echo(f"bawbel-gate: {exc}", err=True)
        sys.exit(1)

    fmt = "json" if as_json else "text"
    click.echo(render_posture_report(stats, fmt=fmt))


# ---------------------------------------------------------------------------
# enroll - gate-side hub enrollment (see DESIGN.md 14.3, M7)
# ---------------------------------------------------------------------------

@main.command("enroll")
@click.option("--hub", "hub_url", required=True, help="Hub base URL (e.g. https://hub.internal:8443).")
@click.option("--token", required=True, help="Single-use enrollment token from 'hub token new'.")
def enroll(hub_url: str, token: str) -> None:
    """Enroll this gate with a bawbel-hub. See DESIGN.md 14.3."""
    import urllib.request as _req
    import urllib.error as _err
    body = json.dumps({"token": token}).encode()
    request = _req.Request(
        f"{hub_url}/v1/enroll",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with _req.urlopen(request, timeout=10) as resp:  # nosec B310 # noqa: S310 -- URL from CLI arg
            data = json.loads(resp.read())
        gate_id = data.get("gate_id", "")
        click.echo(f"enrolled: gate_id={gate_id}")
        click.echo(f"  hub: {hub_url}")
    except _err.HTTPError as exc:
        click.echo(f"bawbel-gate: enroll failed: HTTP {exc.code}", err=True)
        sys.exit(1)
    except Exception as exc:  # noqa: BLE001 -- CLI error display
        click.echo(f"bawbel-gate: enroll error: {exc}", err=True)
        sys.exit(1)


# ---------------------------------------------------------------------------
# hub subgroup - bawbel-hub server commands (see DESIGN.md 14, M7)
# ---------------------------------------------------------------------------

@main.group("hub")
def hub_group() -> None:
    """bawbel-hub fleet management commands."""


@hub_group.command("serve")
@click.option(
    "--db", default="bawbel-hub.db", type=click.Path(path_type=Path),
    show_default=True, envvar="BAWBEL_HUB_DB",
    help="SQLite database path (use ':memory:' for testing). Env: BAWBEL_HUB_DB.",
)
@click.option(
    "--port", default=HUB_DEFAULT_PORT, show_default=True,
    envvar="BAWBEL_HUB_PORT", help="Port to listen on. Env: BAWBEL_HUB_PORT.",
)
@click.option(
    "--host", default=HUB_DEFAULT_HOST, show_default=True,
    envvar="BAWBEL_HUB_HOST", help="Host to bind. Env: BAWBEL_HUB_HOST.",
)
@click.option(
    "--max-body-bytes", default=HUB_MAX_BODY_BYTES, show_default=True,
    type=click.IntRange(min=1), envvar="BAWBEL_HUB_MAX_BODY_BYTES",
    help="Largest request body the hub reads, in bytes. Env: BAWBEL_HUB_MAX_BODY_BYTES.",
)
@click.option(
    "--request-timeout", "request_timeout_s", default=HUB_REQUEST_TIMEOUT_S, show_default=True,
    type=click.FloatRange(min=0, min_open=True), envvar="BAWBEL_HUB_REQUEST_TIMEOUT_S",
    help="Seconds a client may take to send a request body. Env: BAWBEL_HUB_REQUEST_TIMEOUT_S.",
)
def hub_serve(
    db: Path, port: int, host: str, max_body_bytes: int, request_timeout_s: float
) -> None:
    """Start the bawbel-hub ingest + fleet console server. See DESIGN.md 14."""
    from bawbel_gate.hub.store import FleetStore
    from bawbel_gate.hub.enroll import EnrollmentRegistry
    from bawbel_gate.hub.server import HubServer

    store = FleetStore(str(db))
    enroll_reg = EnrollmentRegistry(str(db) if str(db) != ":memory:" else ":memory:")
    server = HubServer(
        store=store, enroll=enroll_reg, host=host, port=port,
        max_body_bytes=max_body_bytes, request_timeout_s=request_timeout_s,
    )
    server.start_background()
    click.echo(f"hub: listening on http://{host}:{server.port}")
    click.echo(f"  admin token: {server.admin_token}")
    try:
        import time
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.stop()
        click.echo("hub: stopped")


@hub_group.command("token")
@click.argument("action", type=click.Choice(["new"]))
@click.option(
    "--db", default="bawbel-hub.db", type=click.Path(path_type=Path),
    show_default=True, envvar="BAWBEL_HUB_DB",
    help="SQLite database path. Env: BAWBEL_HUB_DB.",
)
def hub_token(action: str, db: Path) -> None:
    """Mint a new single-use enrollment token. Usage: hub token new."""
    from bawbel_gate.hub.enroll import EnrollmentRegistry
    enroll_reg = EnrollmentRegistry(str(db))
    token = enroll_reg.mint_token()
    click.echo(f"enrollment token: {token}")
