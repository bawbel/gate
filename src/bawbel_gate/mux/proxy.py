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
import json
import re
import subprocess  # nosec B404 # noqa: S404 -- only .wait()/.terminate(), spawn is transport.py
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib.metadata import version as _pkg_version
from pathlib import Path
from types import SimpleNamespace
from typing import IO, Any, Callable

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
    JSONRPC_INVALID_PARAMS,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_UNSUPPORTED_PROTOCOL_VERSION,
    MCP_PEER_NAME,
    MCP_META_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION, MCP_STATELESS_PROTOCOL_VERSION,
    REASON_AUDIT_UNAVAILABLE,
    REASON_DRIFT_SUSPENDED,
    REASON_INVALID_PARAMS,
    REASON_NO_GRANT,
    REASON_UPSTREAM_UNAVAILABLE,
    TRIFECTA_PRIVATE_DATA,
    TRIFECTA_UNTRUSTED_CONTENT,
)
from bawbel_gate.audit.canonical import canonical_bytes
from bawbel_gate.audit.writer import AuditWriter
from bawbel_gate.console.state import ConsoleState
from bawbel_gate.audit.errors import describe_failure
from bawbel_gate.integrity.pinning import detect_drift
from bawbel_gate.learn.recorder import LearnRecorder
from bawbel_gate.mux.config import GateConfig
from bawbel_gate.mux.namespace import from_namespaced, to_namespaced
from bawbel_gate.mux.session import SessionState
from bawbel_gate.mux.stop import mark_ending
from bawbel_gate.mux.environment import build_upstream_env, names_passed
from bawbel_gate.mux.transport import (
    HOST_CALL_WITHOUT_ID, TOO_DEEP, UnreadableMessage, deny_response, read_host_messages,
    read_messages, spawn_server, warn, write_message,
)
from bawbel_gate.ops.otel import emit_alert_event, record_decision_span
from bawbel_gate.policy.approval import request_approval
from bawbel_gate.policy.engine import Decision, resolve
from bawbel_gate.policy.manifest import Manifest, load_manifest
from bawbel_gate.policy.unmatched import grants_matching_no_tool, warning_lines


@dataclass
class _ProxyContext:
    session: SessionState
    manifests: dict[str, Manifest]
    procs: dict[str, subprocess.Popen]
    call_ids: dict[str, "itertools.count[int]"]
    merged_tools: list[dict]
    writer: AuditWriter
    # Servers suspended because they failed (DESIGN.md 3.3, "An upstream that fails"). They are
    # also in session.suspended; this set says why, so their calls are denied with
    # upstream_unavailable and not with drift:suspended.
    unavailable: set[str] = field(default_factory=set)


# How an upstream failed. Fixed values: nothing the upstream wrote, and no text of an error, is
# kept or printed (DESIGN.md 3.3).
_NOT_FOUND = "not_found"
_NOT_STARTED = "not_started"
_CLOSED_INPUT = "closed_input"
_CLOSED_OUTPUT = "closed_output"
_NOT_TEXT = "not_text"
_NO_TOOL_LIST = "no_tool_list"
_TOO_DEEP = "too_deep"
_TOO_MANY_DIGITS = "too_many_digits"
# How long to wait for a process that stopped talking to say whether it has exited.
_EXIT_WAIT_SECONDS = 0.5
_NO_ENVIRONMENT_MEMBER_HINT = (
    "upstream {server}: started with the baseline only, because its manifest has no environment "
    "member; list the variables it needs in environment.allow"
)
_IN_FLIGHT_MESSAGE = "bawbel-gate: upstream unavailable; the call may have reached the server"


class SessionNotStarted(Exception):
    """The audit log could not take SESSION_START (or a DRIFT_DETECTED record written while the
    servers start), so no session was opened (DESIGN.md 8.6, rule 4 of "Two gates on one audit
    file"). The upstream servers the gate had started are already ended. `reason` is one phrase
    that names why, with no path and no text from the log."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _StartWriter:
    """The writer as the start of a session sees it: a record that cannot be written ends the
    start, with the reason, and not with whatever error the write raised."""

    def __init__(self, writer: AuditWriter) -> None:
        self._writer = writer

    def append(self, event: dict) -> str:
        try:
            return self._writer.append(event)
        except Exception as exc:  # fail closed: whatever stopped the record, no session starts
            raise SessionNotStarted(describe_failure(exc)) from None


class _UpstreamFailure(Exception):
    """An upstream could not be used. Carries a kind from the values above and no upstream text."""

    def __init__(self, kind: str, detail: str = "", step: str = "") -> None:
        super().__init__(kind)
        self.kind = kind
        self.detail = detail  # the name of an error class, never its text
        self.step = step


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
        mark_ending()  # from here a SIGTERM does not interrupt the end (DESIGN.md 6.2)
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
        mark_ending()
        recorder.flush(obs_path)
        _shutdown(ctx)


# ---------------------------------------------------------------------------
# Bootstrap: spawn servers, handshake, VERIFY, merge tools/list
# ---------------------------------------------------------------------------

def _bootstrap(cfg: GateConfig, console_state: ConsoleState | None, *, enforce: bool):
    """Start the servers and open the session. If SESSION_START cannot be written, end the servers
    that were started and raise SessionNotStarted: no session starts (DESIGN.md 8.6, rule 4)."""
    procs: dict[str, subprocess.Popen] = {}
    try:
        return _open_session(cfg, console_state, enforce, procs)
    except SessionNotStarted:
        _stop_upstreams(procs)
        raise


def _open_session(
    cfg: GateConfig, console_state: ConsoleState | None, enforce: bool,
    procs: dict[str, subprocess.Popen],
):
    session = SessionState()
    manifests: dict[str, Manifest] = {}
    call_ids: dict[str, "itertools.count[int]"] = {}
    merged_tools: list[dict] = []
    writer = AuditWriter.from_existing(cfg.audit_log)
    start_writer = _StartWriter(writer)

    unavailable: set[str] = set()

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
        live_tools: list[dict] = []
        tools_answered = False  # tools/list was answered with a result (DESIGN.md 5.4)
        proc: subprocess.Popen | None = None
        step = "initialize"
        try:
            proc = _spawn(server_cfg.command, server_cfg.args, upstream_env.env)
            session.upstream_env[server_cfg.name] = names_passed(upstream_env.env)
            procs[server_cfg.name] = proc
            call_ids[server_cfg.name] = itertools.count(3)

            handshake = _handshake(proc, server_cfg.name)
            if handshake.ok:
                step = "tools/list"
                tools_resp = _send_and_recv(
                    proc, server_cfg.name,
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                )
                live_tools = _tools_of(tools_resp)
                tools_answered = isinstance(tools_resp.get("result"), dict)

                if enforce and manifest.tool_schema_integrity:
                    try:
                        _check_drift(manifest, server_cfg.name, live_tools, session, start_writer)
                    except UnicodeEncodeError:  # a lone surrogate: the list cannot be hashed
                        raise _UpstreamFailure(_NOT_TEXT) from None
                    except RecursionError:
                        raise _UpstreamFailure(_TOO_DEEP) from None
            else:
                # Fail closed (DESIGN.md 3.3): a server that refused the handshake is suspended,
                # so none of its tools are listed and tools/call to it is denied, not forwarded.
                session.suspend_server(server_cfg.name)
                if handshake.versions is not None:
                    # Error -32022 (DESIGN.md 3.3): the server does not support the version the
                    # gate sends. A variable is not the cause, so the environment line is not
                    # written.
                    warn(_unsupported_version_line(server_cfg.name, handshake.versions))
                else:
                    warn(f"upstream {server_cfg.name}: initialize failed, server suspended")
                    if not manifest.environment_declared:
                        # DESIGN.md 3.4 point 8: there is no migration aid, only this line. It
                        # names the field and no value.
                        warn(_NO_ENVIRONMENT_MEMBER_HINT.format(server=server_cfg.name))
        except _UpstreamFailure as failure:
            # One upstream failing does not end the gate (DESIGN.md 3.3, "An upstream that
            # fails"): this server is suspended and the others are started as before.
            live_tools = []
            when = f"before it answered {failure.step or step}"
            _suspend_failed(
                session, unavailable, server_cfg.name, _describe(proc, failure, when),
            )
            if proc is not None and not manifest.environment_declared:
                warn(_NO_ENVIRONMENT_MEMBER_HINT.format(server=server_cfg.name))

        if console_state is not None:
            console_state.manifests[server_cfg.name] = manifest

        if session.is_suspended(server_cfg.name):
            continue

        if tools_answered:
            _warn_grants_matching_no_tool(server_cfg.name, manifest, live_tools)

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

    start_writer.append({
        "ts": _now_iso(),
        "session": session.session_id,
        "event": EVENT_SESSION_START,
        "manifest_hashes": dict(session.manifest_hashes),
        "upstream_env": {name: list(names) for name, names in session.upstream_env.items()},
    })

    return _ProxyContext(
        session=session, manifests=manifests, procs=procs, call_ids=call_ids,
        merged_tools=merged_tools, writer=writer, unavailable=unavailable,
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
    try:
        write_message(proc.stdin, {"jsonrpc": "2.0", "method": "notifications/initialized"})
    except (OSError, ValueError):  # a closed pipe, or a closed file
        raise _UpstreamFailure(_CLOSED_INPUT, step="tools/list") from None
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


def _spawn(command: str, args: list[str], env: dict[str, str]) -> subprocess.Popen:
    """Start an upstream. A command that cannot be started is a failure of that upstream only."""
    try:
        return spawn_server(command, args, env)
    except FileNotFoundError:
        raise _UpstreamFailure(_NOT_FOUND) from None
    except OSError as exc:
        raise _UpstreamFailure(_NOT_STARTED, detail=type(exc).__name__) from None


def _warn_grants_matching_no_tool(server: str, manifest: Manifest, live_tools: list[dict]) -> None:
    """One stderr line for each grant other than `*` that names no tool of `live_tools` (5.4).

    Nothing is decided here: the lines are text, and the effect of every call is the one 5.2 gives.
    """
    rules = grants_matching_no_tool(
        (grant.name for grant in manifest.grants), (tool["name"] for tool in live_tools),
    )
    for line in warning_lines("server", server, rules, "the tools/list answer"):
        warn(line)


def _tools_of(response: dict) -> list[dict]:
    """The tools in a tools/list response.

    An error response lists none, as before. A result that is not an object, or a `tools` member
    that is not a list of objects with a string name, is a failure of the upstream.
    """
    result = response.get("result", {})
    tools = result.get("tools", []) if isinstance(result, dict) else None
    if not isinstance(tools, list) or not all(
        isinstance(tool, dict) and isinstance(tool.get("name"), str) for tool in tools
    ):
        raise _UpstreamFailure(_NO_TOOL_LIST)
    return tools


def _check_drift(
    manifest: Manifest, server: str, live_tools: list[dict],
    session: SessionState, writer: AuditWriter | _StartWriter,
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
    An upstream that cannot be written to, ends, or writes output that is not text raises
    _UpstreamFailure. Only the pipes of the upstream are guarded here: an error on the host's
    side is not an upstream failure.
    """
    try:
        write_message(proc.stdin, message)
    except UnicodeEncodeError:
        raise  # the message cannot be encoded for the pipe: not a failure of the upstream
    except (OSError, ValueError):  # BrokenPipeError is an OSError; ValueError is a closed file
        raise _UpstreamFailure(_CLOSED_INPUT) from None
    incoming = read_messages(proc.stdout)
    while True:
        try:
            upstream_message = next(incoming)
        except StopIteration:
            raise _UpstreamFailure(_CLOSED_OUTPUT) from None
        except UnicodeDecodeError:
            raise _UpstreamFailure(_NOT_TEXT) from None
        except UnreadableMessage as exc:
            kind = _TOO_DEEP if exc.reason == TOO_DEEP else _TOO_MANY_DIGITS
            raise _UpstreamFailure(kind) from None
        except (OSError, ValueError):
            raise _UpstreamFailure(_CLOSED_OUTPUT) from None
        if _is_response_to(upstream_message, message["id"]):
            return upstream_message
        try:
            _refuse_unsolicited(proc, server, upstream_message)
        except UnicodeEncodeError:
            raise _UpstreamFailure(_NOT_TEXT) from None  # the refusal repeats the upstream's text
        except (OSError, ValueError):
            raise _UpstreamFailure(_CLOSED_INPUT) from None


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


def _stop_upstreams(procs: dict[str, subprocess.Popen]) -> None:
    """Close the input of each upstream server, give it two seconds to end, then terminate it."""
    for proc in procs.values():
        with contextlib.suppress(BrokenPipeError, OSError):
            proc.stdin.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=2)
        if proc.poll() is None:
            proc.terminate()


def _shutdown(ctx: _ProxyContext) -> None:
    _stop_upstreams(ctx.procs)
    try:
        head = ctx.writer.append({
            "ts": _now_iso(),
            "session": ctx.session.session_id,
            "event": EVENT_SESSION_END,
        })
    except Exception as exc:  # the writer may be stopped (DESIGN.md 8.6, point 4)
        warn(f"the audit record of the session end could not be written ({describe_failure(exc)})")
        return
    sys.stderr.write(f"bawbel-gate: session end -- chain head {head}\n")


def _describe(proc: subprocess.Popen | None, failure: _UpstreamFailure, when: str) -> str:
    """What happened to an upstream, in the words of DESIGN.md 3.3. Never text from the upstream.

    `when` is "before it answered initialize" or "during a call". An upstream that stopped talking
    is reported as exited, with its status, if it has exited by now.
    """
    if failure.kind == _NOT_FOUND:
        return "its command was not found"
    if failure.kind == _NOT_STARTED:
        return f"could not be started ({failure.detail})"
    if failure.kind == _NO_TOOL_LIST:
        return "answered tools/list with a result that has no list of tools"
    if failure.kind == _NOT_TEXT:
        return f"wrote output that is not text {when}"
    if failure.kind == _TOO_DEEP:
        return f"wrote JSON nested too deeply to read {when}"
    if failure.kind == _TOO_MANY_DIGITS:
        return f"wrote a number with too many digits to read {when}"
    status = _exit_status(proc)
    if status is not None:
        return f"exited {when} (exit status {status})"
    side = "input" if failure.kind == _CLOSED_INPUT else "output"
    return f"closed its {side} {when}"


def _exit_status(proc: subprocess.Popen | None) -> int | None:
    if proc is None:
        return None
    try:
        return proc.wait(timeout=_EXIT_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        return None


def _suspend_failed(
    session: SessionState, unavailable: set[str], server: str, what: str,
) -> None:
    """Suspend a server that failed, and write the one line that names it and says why."""
    session.suspend_server(server)
    unavailable.add(server)
    warn(f"upstream {server}: {what}, server suspended")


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
        _drop_message_without_id(message, ctx)
        return None  # no response: there is no id to answer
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
    if not _call_is_usable(params):
        return _refuse_invalid_params(request_id, params, ctx)
    namespaced = params.get("name", "")
    args = params.get("arguments", {})

    try:
        server, bare_tool = from_namespaced(namespaced)
    except ValueError:
        decision = Decision(effect=EFFECT_DENY, reason=REASON_NO_GRANT)
        _record_denial(ctx, "", namespaced, decision, args, None)
        return decision.to_jsonrpc_error(request_id)

    manifest = ctx.manifests.get(server)
    if server in ctx.unavailable:
        # Suspended because it failed (DESIGN.md 3.3): denied before the decision pipeline, and not
        # with the reason that says drift.
        decision = Decision(effect=EFFECT_DENY, reason=REASON_UPSTREAM_UNAVAILABLE)
        _record_denial(ctx, server, bare_tool, decision, args, manifest)
        return decision.to_jsonrpc_error(request_id)
    if manifest is None or ctx.session.is_suspended(server):
        decision = Decision(effect=EFFECT_DENY, reason=REASON_DRIFT_SUSPENDED)
        _record_denial(ctx, server, bare_tool, decision, args, manifest)
        return decision.to_jsonrpc_error(request_id)

    start = time.monotonic()
    # The taint the decision is made against. _forward_and_tag adds this call's own provenance
    # class to the session, so the record and the span must not read the session after it.
    taint_at_decision = sorted(ctx.session.tainted_by)
    try:
        decision = resolve(bare_tool, args, manifest, ctx.session)
    except RecursionError:
        # Arguments nested too deeply for the argument guard to walk (DESIGN.md 3.3): the call
        # cannot be decided, so it is refused, not forwarded.
        return _refuse_invalid_params(request_id, params, ctx)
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
    try:
        upstream_resp = _send_and_recv(proc, server, upstream_req)
    except _UpstreamFailure as failure:
        # DESIGN.md 3.3, "An upstream that fails": the host gets an error for this call, the server
        # is suspended, and nothing the server answered reaches the session, so no taint is added.
        # The CALL_DECIDED record was written before the forward and stays as it is.
        _suspend_failed(
            ctx.session, ctx.unavailable, server, _describe(proc, failure, "during a call"),
        )
        error = Decision(effect=EFFECT_DENY, reason=REASON_UPSTREAM_UNAVAILABLE)
        response = error.to_jsonrpc_error(request_id)
        response["error"]["message"] = _IN_FLIGHT_MESSAGE
        return response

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
        _drop_message_without_id(message, ctx)
        return None
    if method == "initialize":
        return _initialize_result(request_id)
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": ctx.merged_tools}}
    if method == "tools/call":
        params = message.get("params", {})
        if not _call_is_usable(params):
            return _refuse_invalid_params(request_id, params, ctx)
        namespaced = params.get("name", "")
        args = params.get("arguments", {})
        try:
            server, bare_tool = from_namespaced(namespaced)
        except ValueError:
            return _method_not_found(request_id, "tools/call")
        if server in ctx.unavailable:
            # Suspended because it failed (DESIGN.md 3.3): the same error, and nothing is forwarded.
            return Decision(
                effect=EFFECT_DENY, reason=REASON_UPSTREAM_UNAVAILABLE,
            ).to_jsonrpc_error(request_id)
        if server not in ctx.procs:
            # Nothing can be forwarded to a server the gate does not have, so nothing is recorded
            # as decided to forward (DESIGN.md 8.6). It used to raise KeyError and end the gate.
            return _method_not_found(request_id, "tools/call")
        if ctx.session.is_suspended(server):
            # Its initialize was answered with an error (DESIGN.md 3.3, points 3 and 5): the same
            # denial as in enforcement, recorded, and nothing is sent to the server.
            suspended = Decision(effect=EFFECT_DENY, reason=REASON_DRIFT_SUSPENDED)
            _record_denial(ctx, server, bare_tool, suspended, args, ctx.manifests.get(server))
            return suspended.to_jsonrpc_error(request_id)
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


def _is_text(value: Any) -> bool:
    """False for a value that cannot be written as UTF-8 JSON: a lone surrogate in a string or in
    a name, or nesting that the encoder cannot walk."""
    try:
        json.dumps(value, ensure_ascii=False).encode("utf-8")
    except (UnicodeEncodeError, RecursionError, ValueError):
        return False
    return True


def _call_is_usable(params: Any) -> bool:
    """Whether a tools/call has what the gate needs to decide it (DESIGN.md 3.3): params that are an
    object, a name that is text, arguments that are an object of text. A name or arguments that are
    missing are not wrong here: a missing name is a call that no grant covers."""
    if not isinstance(params, dict):
        return False
    name, arguments = params.get("name", ""), params.get("arguments", {})
    return (
        isinstance(name, str) and isinstance(arguments, dict)
        and _is_text(name) and _is_text(arguments)
    )


def _record_undecidable_call(params: Any, ctx: _ProxyContext) -> None:
    """Record a tools/call the gate cannot decide as a denial: reason invalid_params.

    The record names the server and the tool when the name is text the gate can split, and carries
    the hash of no arguments: they were not used.
    """
    server = tool = ""
    name = params.get("name") if isinstance(params, dict) else None
    if isinstance(name, str) and _is_text(name):
        with contextlib.suppress(ValueError):
            server, tool = from_namespaced(name)
    _record_denial(
        ctx, server, tool, Decision(effect=EFFECT_DENY, reason=REASON_INVALID_PARAMS), {},
        ctx.manifests.get(server),
    )


def _refuse_invalid_params(request_id, params: Any, ctx: _ProxyContext) -> dict:
    """Answer a tools/call that cannot be decided with -32602, record it, forward nothing."""
    _record_undecidable_call(params, ctx)
    return deny_response(
        request_id, JSONRPC_INVALID_PARAMS, "bawbel-gate: invalid params",
        {"reason": REASON_INVALID_PARAMS},
    )


def _drop_message_without_id(message: dict, ctx: _ProxyContext) -> None:
    """A message with no id cannot be answered. A tools/call among them is a call the gate
    recognised and did not forward: one warning and one denial (DESIGN.md 3.3)."""
    if message.get("method") == "tools/call":
        warn(HOST_CALL_WITHOUT_ID)
        _record_undecidable_call(message.get("params"), ctx)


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
            f"the audit record could not be written ({describe_failure(exc)}), so the call was "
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
            f"the audit record of a denied call could not be written ({describe_failure(exc)}); "
            f"the denial stands"
        )


def _hash_args(args: dict) -> str:
    return AUDIT_HASH_PREFIX + hashlib.sha256(canonical_bytes(args)).hexdigest()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
