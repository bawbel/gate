"""The MCP multiplexer request loop. See DESIGN.md 3.3, 6.2.

run_enforce() and run_learn() are the two blocking entry points cli.py's `serve`
command drives. Both spawn every configured upstream server, do the initialize and
tools/list handshake, then loop reading JSON-RPC from the host: run_enforce() routes every
tools/call through the policy decision pipeline (policy/engine.py) before ever
forwarding upstream; run_learn() forwards everything unconditionally and records
observations for `learn report` / `learn synthesize`.

Deliberately out of scope for this pass (DESIGN.md features not yet wired here):
console-driven approval (webhook/slack channels; terminal only), integrity_watch
kind=remote_resource (only tool_schema VERIFY runs), task-scoped sub-sessions and
duplicate-call collapsing (both already deferred to v1.1 in DESIGN.md 7.3/7.5).
One call is in flight per server at a time; DESIGN.md does not mandate pipelining.
"""

from __future__ import annotations

import contextlib
import hashlib
import itertools
import re
import subprocess  # nosec B404 # noqa: S404 -- only .wait()/.terminate(), spawn is transport.py
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from importlib.metadata import version as _pkg_version
from pathlib import Path
from types import SimpleNamespace
from typing import IO, Callable

from bawbel_gate._const import (
    ALERT_DRIFT_DETECTED,
    AUDIT_HASH_PREFIX,
    EFFECT_ALLOW,
    EFFECT_APPROVE,
    EFFECT_DENY,
    EVENT_CALL_DECIDED,
    EVENT_DRIFT_DETECTED,
    EVENT_SESSION_END,
    EVENT_SESSION_START,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_UNSUPPORTED_PROTOCOL_VERSION,
    MCP_PEER_NAME,
    MCP_META_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION, MCP_STATELESS_PROTOCOL_VERSION,
    REASON_AUDIT_UNAVAILABLE,
    REASON_DRIFT_SUSPENDED,
    REASON_NO_GRANT,
    TRIFECTA_PRIVATE_DATA,
    TRIFECTA_UNTRUSTED_CONTENT,
)
from bawbel_gate.audit.canonical import canonical_bytes
from bawbel_gate.audit.writer import AuditWriter
from bawbel_gate.console.state import ConsoleState
from bawbel_gate.integrity.pinning import detect_drift
from bawbel_gate.learn.recorder import LearnRecorder
from bawbel_gate.mux.config import GateConfig
from bawbel_gate.mux.namespace import from_namespaced, to_namespaced
from bawbel_gate.mux.session import SessionState
from bawbel_gate.mux.environment import build_upstream_env, names_passed
from bawbel_gate.mux.transport import (
    read_host_messages, read_messages, spawn_server, warn, write_message,
)
from bawbel_gate.ops.otel import emit_alert_event, record_decision_span
from bawbel_gate.policy.approval import request_approval
from bawbel_gate.policy.engine import Decision, resolve
from bawbel_gate.policy.manifest import Manifest, load_manifest


@dataclass
class _ProxyContext:
    session: SessionState
    manifests: dict[str, Manifest]
    procs: dict[str, subprocess.Popen]
    call_ids: dict[str, "itertools.count[int]"]
    merged_tools: list[dict]
    writer: AuditWriter


def run_enforce(
    cfg: GateConfig,
    *,
    console_state: ConsoleState | None = None,
    host_in: IO[str] | None = None,
    host_out: IO[str] | None = None,
    approval_input_fn: Callable[[], str] | None = None,
) -> None:
    """Full enforcement proxy: every tools/call passes through resolve() first."""
    host_in = host_in or sys.stdin
    host_out = host_out or sys.stdout
    ctx = _bootstrap(cfg, console_state, enforce=True)
    try:
        for message in read_host_messages(host_in):
            response = _dispatch_enforce(message, ctx, cfg, approval_input_fn)
            if response is not None:
                write_message(host_out, _declared_revision_result(message, response))
    except KeyboardInterrupt:
        pass
    finally:
        _shutdown(ctx)


def run_learn(
    cfg: GateConfig,
    *,
    console_state: ConsoleState | None = None,
    host_in: IO[str] | None = None,
    host_out: IO[str] | None = None,
    obs_path: Path = Path("learn.observations.jsonl"), keep_argument_values: bool = False,
) -> None:
    """Transparent proxy: enforces nothing, records every call for synthesis."""
    host_in = host_in or sys.stdin
    host_out = host_out or sys.stdout
    ctx = _bootstrap(cfg, console_state, enforce=False)
    recorder = LearnRecorder(keep_values=keep_argument_values)
    try:
        for message in read_host_messages(host_in):
            response = _dispatch_learn(message, ctx, recorder)
            if response is not None:
                write_message(host_out, _declared_revision_result(message, response))
    except KeyboardInterrupt:
        pass
    finally:
        recorder.flush(obs_path)
        _shutdown(ctx)


# ---------------------------------------------------------------------------
# Bootstrap: spawn servers, handshake, VERIFY, merge tools/list
# ---------------------------------------------------------------------------

def _bootstrap(cfg: GateConfig, console_state: ConsoleState | None, *, enforce: bool):
    session = SessionState()
    manifests: dict[str, Manifest] = {}
    procs: dict[str, subprocess.Popen] = {}
    call_ids: dict[str, "itertools.count[int]"] = {}
    merged_tools: list[dict] = []
    writer = AuditWriter.from_existing(cfg.audit_log)

    for server_cfg in cfg.servers:
        manifest = load_manifest(server_cfg.manifest, server_cfg.name)
        manifests[server_cfg.name] = manifest
        session.manifest_hashes[server_cfg.name] = manifest.manifest_sha256

        upstream_env = build_upstream_env(manifest.environment_allow)
        for name in upstream_env.missing:
            # One line for each name, naming the server and the variable and never a value
            # (DESIGN.md 3.4 point 3).
            warn(
                f"upstream {server_cfg.name}: declared environment variable {name} is not set "
                f"in the gate's environment, so it was not passed"
            )
        proc = spawn_server(server_cfg.command, server_cfg.args, upstream_env.env)
        session.upstream_env[server_cfg.name] = names_passed(upstream_env.env)
        procs[server_cfg.name] = proc
        call_ids[server_cfg.name] = itertools.count(3)

        live_tools: list[dict] = []
        handshake = _handshake(proc, server_cfg.name)
        if handshake.ok:
            tools_resp = _send_and_recv(
                proc, server_cfg.name,
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            live_tools = tools_resp.get("result", {}).get("tools", [])

            if enforce and manifest.tool_schema_integrity:
                _check_drift(manifest, server_cfg.name, live_tools, session, writer)
        else:
            # Fail closed (DESIGN.md 3.3): a server that refused the handshake is suspended,
            # so none of its tools are listed and tools/call to it is denied, not forwarded.
            session.suspend_server(server_cfg.name)
            if handshake.versions is not None:
                # Error -32022 (DESIGN.md 3.3): the server does not support the version the gate
                # sends. A variable is not the cause, so the environment line is not written.
                warn(_unsupported_version_line(server_cfg.name, handshake.versions))
            else:
                warn(f"upstream {server_cfg.name}: initialize failed, server suspended")
                if not manifest.environment_declared:
                    # DESIGN.md 3.4 point 8: there is no migration aid, only this line. It names
                    # the field and no value.
                    warn(
                        f"upstream {server_cfg.name}: started with the baseline only, because its "
                        f"manifest has no environment member; list the variables it needs in "
                        f"environment.allow"
                    )

        if console_state is not None:
            console_state.manifests[server_cfg.name] = manifest

        if session.is_suspended(server_cfg.name):
            continue

        for tool in live_tools:
            if enforce:
                grant = manifest.match_grant(tool["name"])
                if grant is None or grant.effect == EFFECT_DENY:
                    continue
            namespaced_tool = dict(tool)
            namespaced_tool["name"] = to_namespaced(server_cfg.name, tool["name"])
            merged_tools.append(namespaced_tool)

    if console_state is not None:
        console_state.sessions[session.session_id] = session

    writer.append({
        "ts": _now_iso(),
        "session": session.session_id,
        "event": EVENT_SESSION_START,
        "manifest_hashes": dict(session.manifest_hashes),
        "upstream_env": {name: list(names) for name, names in session.upstream_env.items()},
    })

    return _ProxyContext(
        session=session, manifests=manifests, procs=procs, call_ids=call_ids,
        merged_tools=merged_tools, writer=writer,
    )


@dataclass
class _Handshake:
    ok: bool
    # Set for error -32022: the printable versions the server listed (DESIGN.md 3.3).
    versions: list[str] | None = None


_VERSION_IDENTIFIER = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_MAX_VERSIONS_PRINTED = 8


def _handshake(proc: subprocess.Popen, server: str) -> _Handshake:
    """MCP initialize, then notifications/initialized. Not ok when the upstream refused.

    The notification goes out once, after the initialize response has been read, and only
    when that response is a result. A server that answers with an error, or with anything
    but an object result, has not completed the handshake: nothing more is sent to it.
    The upstream's own error text is not repeated anywhere (DESIGN.md 3.3).
    """
    response = _send_and_recv(
        proc, server,
        {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": MCP_PEER_NAME, "version": _pkg_version("bawbel-gate")},
            },
        },
    )
    error = response.get("error")
    if isinstance(error, dict) and _is_unsupported_version(error):
        return _Handshake(ok=False, versions=_listed_versions(error))
    if "error" in response or not isinstance(response.get("result"), dict):
        return _Handshake(ok=False)
    write_message(proc.stdin, {"jsonrpc": "2.0", "method": "notifications/initialized"})
    return _Handshake(ok=True)


def _is_unsupported_version(error: dict) -> bool:
    code = error.get("code")
    return type(code) is int and code == JSONRPC_UNSUPPORTED_PROTOCOL_VERSION


def _listed_versions(error: dict) -> list[str]:
    """The entries of error.data.supported that can be printed: strings of the form YYYY-MM-DD,
    at most eight. Nothing else the upstream wrote is kept (DESIGN.md 3.3)."""
    data = error.get("data")
    supported = data.get("supported") if isinstance(data, dict) else None
    if not isinstance(supported, list):
        return []
    printable = [
        entry for entry in supported
        if isinstance(entry, str) and _VERSION_IDENTIFIER.fullmatch(entry)
    ]
    return printable[:_MAX_VERSIONS_PRINTED]


def _unsupported_version_line(server: str, versions: list[str]) -> str:
    listed = (
        f"it supports {', '.join(versions)}" if versions
        else "it did not say which versions it supports"
    )
    return (
        f"upstream {server}: does not support MCP version {MCP_PROTOCOL_VERSION} "
        f"(error {JSONRPC_UNSUPPORTED_PROTOCOL_VERSION}; {listed}), server suspended"
    )


def _check_drift(
    manifest: Manifest, server: str, live_tools: list[dict],
    session: SessionState, writer: AuditWriter,
) -> None:
    drift = detect_drift(live_tools, manifest.tool_schema_integrity)
    if not drift.drifted:
        return
    session.suspend_server(server)
    writer.append({
        "ts": _now_iso(),
        "session": session.session_id,
        "event": EVENT_DRIFT_DETECTED,
        "server": server,
        "stored_hash": drift.stored_hash,
        "current_hash": drift.current_hash,
    })
    emit_alert_event(ALERT_DRIFT_DETECTED, {
        "server": server, "stored": drift.stored_hash, "current": drift.current_hash,
    })


def _send_and_recv(proc: subprocess.Popen, server: str, message: dict) -> dict:
    """Send one request upstream and return the response whose id matches it.

    Nothing else the server writes reaches the host (DESIGN.md 3.3): notifications
    and responses to other ids are dropped, and server-to-client requests are refused.
    """
    write_message(proc.stdin, message)
    incoming = read_messages(proc.stdout)
    while True:
        upstream_message = next(incoming)
        if _is_response_to(upstream_message, message["id"]):
            return upstream_message
        _refuse_unsolicited(proc, server, upstream_message)


def _is_response_to(upstream_message, request_id) -> bool:
    # JSON-RPC ids match by value and type; the type check keeps True from matching 1.
    return (
        isinstance(upstream_message, dict)
        and "method" not in upstream_message
        and type(upstream_message.get("id")) is type(request_id)
        and upstream_message.get("id") == request_id
    )


def _refuse_unsolicited(proc: subprocess.Popen, server: str, upstream_message) -> None:
    if not isinstance(upstream_message, dict):
        warn(f"upstream {server}: dropped a non-object message")
        return
    method = upstream_message.get("method")
    if method is None:
        warn(f"upstream {server}: dropped a response to an id the gate did not send")
        return
    if "id" not in upstream_message:
        return  # notification: dropped, never forwarded to the host
    write_message(proc.stdin, _method_not_found(upstream_message["id"], method))
    warn(f"upstream {server}: refused server-to-client request {str(method)[:64]!r}")


def _shutdown(ctx: _ProxyContext) -> None:
    for proc in ctx.procs.values():
        with contextlib.suppress(BrokenPipeError, OSError):
            proc.stdin.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=2)
        if proc.poll() is None:
            proc.terminate()
    try:
        head = ctx.writer.append({
            "ts": _now_iso(),
            "session": ctx.session.session_id,
            "event": EVENT_SESSION_END,
        })
    except Exception as exc:  # the writer may be stopped (DESIGN.md 8.6, point 4)
        warn(f"the audit record of the session end could not be written ({type(exc).__name__})")
        return
    sys.stderr.write(f"bawbel-gate: session end -- chain head {head}\n")


# ---------------------------------------------------------------------------
# Enforce-mode dispatch
# ---------------------------------------------------------------------------

def _dispatch_enforce(
    message: dict, ctx: _ProxyContext, cfg: GateConfig,
    approval_input_fn: Callable[[], str] | None,
) -> dict | None:
    request_id = message.get("id")
    method = message.get("method")
    if request_id is None:
        return None  # notification, no response
    if method == "initialize":
        return _initialize_result(request_id)
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": ctx.merged_tools}}
    if method == "tools/call":
        params = message.get("params", {})
        return _handle_tools_call(
            request_id, params, ctx, cfg.approval.timeout_seconds, approval_input_fn,
        )
    return _method_not_found(request_id, method)


def _handle_tools_call(
    request_id, params: dict, ctx: _ProxyContext,
    timeout_s: int, approval_input_fn: Callable[[], str] | None,
) -> dict:
    namespaced = params.get("name", "")
    args = params.get("arguments", {})

    try:
        server, bare_tool = from_namespaced(namespaced)
    except ValueError:
        decision = Decision(effect=EFFECT_DENY, reason=REASON_NO_GRANT)
        _record_denial(ctx, "", namespaced, decision, args, None)
        return decision.to_jsonrpc_error(request_id)

    manifest = ctx.manifests.get(server)
    if manifest is None or ctx.session.is_suspended(server):
        decision = Decision(effect=EFFECT_DENY, reason=REASON_DRIFT_SUSPENDED)
        _record_denial(ctx, server, bare_tool, decision, args, manifest)
        return decision.to_jsonrpc_error(request_id)

    start = time.monotonic()
    # The taint the decision is made against. _forward_and_tag adds this call's own provenance
    # class to the session, so the record and the span must not read the session after it.
    taint_at_decision = sorted(ctx.session.tainted_by)
    decision = resolve(bare_tool, args, manifest, ctx.session)
    final_effect, final_reason, executed = decision.effect, decision.reason, False

    if decision.effect == EFFECT_APPROVE:
        outcome = request_approval(
            bare_tool, args, ctx.session.tainted_by, decision.reason, decision.ave,
            timeout_s=timeout_s, input_fn=approval_input_fn,
        )
        if outcome == "":
            final_effect, executed = EFFECT_APPROVE, True
        else:
            final_effect, final_reason = EFFECT_DENY, outcome
    elif decision.effect == EFFECT_ALLOW:
        executed = True

    final_decision = SimpleNamespace(effect=final_effect, reason=final_reason, ave=decision.ave)
    if executed:
        # No record, no forward (DESIGN.md 8.6): the record is written first, and a call whose
        # record cannot be written is denied here and never reaches the upstream.
        if _record_before_forward(
            ctx, server, bare_tool, final_decision, args, manifest, taint_at_decision,
        ):
            response = _forward_and_tag(request_id, server, bare_tool, args, ctx)
        else:
            final_decision = SimpleNamespace(
                effect=EFFECT_DENY, reason=REASON_AUDIT_UNAVAILABLE, ave=[],
            )
            response = Decision(
                effect=EFFECT_DENY, reason=REASON_AUDIT_UNAVAILABLE,
            ).to_jsonrpc_error(request_id)
    else:
        response = Decision(
            effect=final_effect, reason=final_reason, ave=decision.ave,
        ).to_jsonrpc_error(request_id)
        _record_denial(ctx, server, bare_tool, final_decision, args, manifest, taint_at_decision)
    record_decision_span(
        bare_tool, server, final_decision, list(taint_at_decision),
        (time.monotonic() - start) * 1000,
    )
    return response


def _forward_and_tag(request_id, server: str, bare_tool: str, args: dict, ctx: _ProxyContext):
    proc = ctx.procs[server]
    upstream_id = next(ctx.call_ids[server])
    upstream_req = {
        "jsonrpc": "2.0", "id": upstream_id, "method": "tools/call",
        "params": {"name": bare_tool, "arguments": args},
    }
    upstream_resp = _send_and_recv(proc, server, upstream_req)

    manifest = ctx.manifests[server]
    ctx.session.add_taint(manifest.provenance_class)
    if manifest.trifecta.get(TRIFECTA_UNTRUSTED_CONTENT, False):
        ctx.session.mark_untrusted_seen()
    if manifest.trifecta.get(TRIFECTA_PRIVATE_DATA, False):
        ctx.session.mark_private_touched()

    out: dict = {"jsonrpc": "2.0", "id": request_id}
    if "error" in upstream_resp:
        out["error"] = upstream_resp["error"]
    else:
        out["result"] = upstream_resp.get("result")
    return out


# ---------------------------------------------------------------------------
# Learn-mode dispatch
# ---------------------------------------------------------------------------

def _dispatch_learn(message: dict, ctx: _ProxyContext, recorder: LearnRecorder) -> dict | None:
    request_id = message.get("id")
    method = message.get("method")
    if request_id is None:
        return None
    if method == "initialize":
        return _initialize_result(request_id)
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": ctx.merged_tools}}
    if method == "tools/call":
        params = message.get("params", {})
        namespaced = params.get("name", "")
        args = params.get("arguments", {})
        try:
            server, bare_tool = from_namespaced(namespaced)
        except ValueError:
            return _method_not_found(request_id, "tools/call")
        if server not in ctx.procs:
            # Nothing can be forwarded to a server the gate does not have, so nothing is recorded
            # as decided to forward (DESIGN.md 8.6). It used to raise KeyError and end the gate.
            return _method_not_found(request_id, "tools/call")
        recorder.record_call(server, bare_tool, args)
        taint_at_decision = sorted(ctx.session.tainted_by)
        decision = SimpleNamespace(effect=EFFECT_ALLOW, reason="resolved", ave=[])
        # Learning mode follows the same rule as enforcement: no record, no forward.
        if not _record_before_forward(
            ctx, server, bare_tool, decision, args, ctx.manifests.get(server), taint_at_decision,
        ):
            return Decision(
                effect=EFFECT_DENY, reason=REASON_AUDIT_UNAVAILABLE,
            ).to_jsonrpc_error(request_id)
        return _forward_and_tag(request_id, server, bare_tool, args, ctx)
    return _method_not_found(request_id, method)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _declared_revision_result(message: dict, response: dict) -> dict:
    """Add the result fields MCP 2026-07-28 requires, when the request declares that revision.

    The declaration is params._meta["io.modelcontextprotocol/protocolVersion"]. Any other request,
    and any response that is not a result, goes back as it was. The values are the most
    conservative the specification allows: a result that is complete, immediately stale
    (ttlMs 0), and not to be shared between callers (cacheScope private). An upstream's own
    resultType is kept.
    """
    params = message.get("params")
    meta = params.get("_meta") if isinstance(params, dict) else None
    result = response.get("result")
    if not isinstance(meta, dict) or not isinstance(result, dict):
        return response
    if meta.get(MCP_META_PROTOCOL_VERSION) != MCP_STATELESS_PROTOCOL_VERSION:
        return response
    if message.get("method") == "tools/list":
        result = {"resultType": "complete", "ttlMs": 0, "cacheScope": "private", **result}
    elif message.get("method") == "tools/call":
        result = {"resultType": "complete", **result}
    return {**response, "result": result}


def _initialize_result(request_id) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "serverInfo": {"name": MCP_PEER_NAME, "version": _pkg_version("bawbel-gate")},
            "capabilities": {"tools": {}},
        },
    }


def _method_not_found(request_id, method: str) -> dict:
    return {
        "jsonrpc": "2.0", "id": request_id,
        "error": {"code": JSONRPC_METHOD_NOT_FOUND, "message": f"Method not found: {method}"},
    }


def _audit_call(
    ctx: _ProxyContext, server: str, tool: str, decision, args: dict, manifest,
    taint: list[str] | None = None,
) -> None:
    """Write the CALL_DECIDED record. `taint` is the taint the decision was made against.

    A call that is not forwarded changes no taint, so those callers leave it out and the
    session's current taint is read.
    """
    ctx.writer.append({
        "ts": _now_iso(),
        "session": ctx.session.session_id,
        "event": EVENT_CALL_DECIDED,
        "server": server,
        "tool": tool,
        "effect": decision.effect,
        "reason": decision.reason,
        "taint": sorted(ctx.session.tainted_by) if taint is None else list(taint),
        "args_sha256": _hash_args(args),
        "manifest_sha256": manifest.manifest_sha256 if manifest else None,
        "ave": list(decision.ave),
    })


def _record_before_forward(
    ctx: _ProxyContext, server: str, tool: str, decision, args: dict, manifest,
    taint: list[str],
) -> bool:
    """Write the record of a call the gate will forward. False when it could not be written.

    DESIGN.md 8.6: the record is on disk before the call is sent, and a call whose record cannot
    be written is not forwarded. Any failure counts, so a call is never forwarded without one.
    The stderr line names the kind of error and nothing from the call or the error text.
    """
    try:
        _audit_call(ctx, server, tool, decision, args, manifest, taint=taint)
    except Exception as exc:  # fail closed: whatever stopped the record, nothing is forwarded
        warn(
            f"the audit record could not be written ({type(exc).__name__}), so the call was "
            f"not forwarded and was denied with {REASON_AUDIT_UNAVAILABLE}"
        )
        return False
    return True


def _record_denial(
    ctx: _ProxyContext, server: str, tool: str, decision, args: dict, manifest,
    taint: list[str] | None = None,
) -> None:
    """Write the record of a call the gate denies. If that fails the denial stands.

    DESIGN.md 8.6: the host gets the denial with its own reason, nothing is forwarded, and the
    gate writes one line to stderr. The denial is not itself recorded.
    """
    try:
        _audit_call(ctx, server, tool, decision, args, manifest, taint=taint)
    except Exception as exc:  # the call was denied already; only the record is missing
        warn(
            f"the audit record of a denied call could not be written ({type(exc).__name__}); "
            f"the denial stands"
        )


def _hash_args(args: dict) -> str:
    return AUDIT_HASH_PREFIX + hashlib.sha256(canonical_bytes(args)).hexdigest()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
