# bawbel-gate DESIGN.md

**Component:** bawbel-gate (Layer 2.5, runtime enforcement)
**Status:** Draft v0.1
**Depends on:** AVE schema 1.3.0 (aveproject/ave; see Section 9), bawbel-scanner >= 1.3.0
**Package:** `bawbel-gate` (PyPI), console script `bawbel-gate`

---

## 1. Problem statement

Agent hosts (Claude Code, Cursor, any MCP client) grant flat trust to every component in
context. A tool response, a skill file, and a user message carry equal instruction authority
inside the model, because the model processes a single token sequence with no privilege
boundary. This is not fixable at the model layer. bawbel-gate fixes the consequence layer
instead: a deterministic proxy between the agent host and its MCP servers that enforces
per-component capability grants, session taint rules, and the rule-of-two trifecta invariant,
regardless of what the model decides to do.

Three enforcement primitives:

1. **Capability manifests.** Signed, default-deny, per-component declarations of what each
   MCP server is allowed to do, under which argument conditions, and how its output is
   classified (provenance class, instruction authority).
2. **Session taint tracking.** Coarse, sound, session-granularity tracking of which
   provenance classes have entered the conversation. Taint can only downgrade grants.
3. **Trifecta invariant.** A session that has touched private data and ingested untrusted
   content cannot perform external communication without a human approval, enforced outside
   the model.

Out of scope for v1: interposition on the LLM API path (user/model traffic), token-level
taint tracking, multi-agent delegation chains. See Section 10.

## 2. Threat model

### 2.1 Defended

| ID | Threat | Mechanism |
|----|--------|-----------|
| T1 | Indirect prompt injection via tool response causing unauthorized tool calls | taint rules, trifecta invariant |
| T2 | Data exfiltration through tool arguments (PR bodies, comments, URLs) | argument guards: secret scan, byte cap, arg conditions |
| T3 | Tool poisoning via mutated tool descriptions (rug pull) | `tool_schema_integrity` pinning, drift suspension |
| T4 | Over-permissioned servers (calls outside reviewed surface) | default-deny grants |
| T6 | Silent trifecta accumulation across a long session | monotone trifecta flags, mandatory approval on third leg |

### 2.2 Not defended

- Malicious agent host binary. The gate assumes the MCP client honestly routes calls.
- Model output shown directly to the user (social engineering via text, no tool call).
- A user who approves a malicious action at the approval gate. Approvals show full
  arguments and taint state; judgment remains human.
- Covert channels within a single allowed tool's legitimate argument space below the
  guard thresholds.
- Compromise of the machine running bawbel-gate itself.
- **T5**, post-install mutation of remote content (server cards, fetched policy docs)
  and of a server binary. The schema accepts `subject.binary_integrity` and
  `integrity_watch` entries of kind `binary` and `remote_resource` (4.2). They are
  declared in the schema, not enforced: the loader parses `integrity_watch`, no check
  acts on it, and nothing reads `binary_integrity`. Section 8.2 is the intended design,
  not the current behavior. Tracked in #42. `bawbel-gate lint` warns when a manifest
  declares one of them (11.5).

### 2.3 Design commitments

- **Default deny.** Absence of a grant is a deny. Empirically, over-permissioning is the
  dominant root cause of agent incidents; default-allow re-encodes it.
- **Monotone restriction.** Taint and trifecta rules move effects down the lattice
  (`allow -> approve -> deny`), never up. This makes policy statically analyzable:
  the manifest's base grants are the permissiveness ceiling for the whole session.
- **Soundness over precision.** Session-level taint over-approximates. False positives
  (unnecessary approvals) are acceptable; false negatives (missed taint) are not.
- **The model is untrusted.** No enforcement decision consults model output. The gate is
  a JSON-RPC middleman making deterministic decisions on structured data.

## 3. Architecture

```
┌──────────────┐  MCP (stdio /   ┌──────────────────────────┐  MCP  ┌───────────────┐
│ Agent host   │  streamable ────▶  bawbel-gate             │──────▶│ github-mcp    │
│ (any MCP     │  HTTP)          │  ┌────────────────────┐  │──────▶│ filesystem-mcp│
│  client)     │◀────────────────│  │ multiplexer        │  │──────▶│ slack-mcp     │
└──────────────┘                 │  ├────────────────────┤  │       └───────────────┘
                                 │  │ manifest loader    │  │
                                 │  │ integrity verifier │  │
                                 │  │ provenance tagger  │  │
                                 │  │ policy engine      │  │
                                 │  │ taint tracker      │  │
                                 │  │ approval gate      │  │
                                 │  └────────────────────┘  │
                                 │            │             │
                                 │            ▼             │
                                 │  audit log (JSONL,       │
                                 │  hash-chained)           │
                                 └──────────────────────────┘
```

### 3.1 Deployment

The agent host is reconfigured to see exactly one MCP server.

Before:

```json
{
  "mcpServers": {
    "github": {"command": "github-mcp", "args": []},
    "filesystem": {"command": "fs-mcp", "args": ["--root", "/work"]}
  }
}
```

After:

```json
{
  "mcpServers": {
    "bawbel-gate": {
      "command": "bawbel-gate",
      "args": ["serve", "--config", "/etc/bawbel/gate.yaml"]
    }
  }
}
```

`gate.yaml` holds the upstream server definitions plus one manifest path per server:

```yaml
schema: bawbel/gate-config/v1
audit_log: /var/log/bawbel/gate.audit.jsonl
approval:
  channel: terminal          # only terminal is implemented; webhook and slack are reserved
  webhook_url: null
  timeout_seconds: 120
  on_timeout: deny
servers:
  - name: github
    command: github-mcp
    args: []
    manifest: /etc/bawbel/manifests/github-mcp.cap.yaml
  - name: filesystem
    command: fs-mcp
    args: ["--root", "/work"]
    manifest: /etc/bawbel/manifests/fs-mcp.cap.yaml
```

**Approval channel.** Only `terminal` is implemented. `webhook` and `slack` are reserved names,
kept in this enum and in the manifest schema (4.2): a `gate.yaml` that sets one is refused at
load with a config error, and the gate does not start. A channel that is accepted and ignored is
a silent failure, and the gate does not have one. A non-null `webhook_url` with the `terminal`
channel is accepted, is not used, and is reported with a warning on stderr that never contains the
URL. Decided by the maintainer on 2026-11-26. Tracked in
[#239](https://github.com/bawbel/gate/issues/239).

### 3.2 Tool namespacing

Upstream tools are re-exposed as `{server}__{tool}` (`github__create_pull_request`).
The gate rewrites names in both directions. `tools/list` responses are the merge of all
upstream lists, filtered: tools whose resolved base effect is `deny` are omitted entirely.
The model cannot call what it cannot see, and cannot see what the manifest denies.

### 3.3 Request path

Every `tools/call` from the host passes through the decision pipeline (Section 6.2). The
audit record of a call is written when the call is decided. For a call the gate will
forward it is written before the call is sent to the upstream, and the call is not
forwarded if the record cannot be written (8.6). Every upstream response then passes
through the provenance tagger before returning to the host: the payload is hashed, the
server's `provenance_class` is recorded into session state, and taint flags update. The
response body itself is not modified in v1 (no inline provenance markers; the host would
ignore them anyway).

**MCP surface.** The gate implements three MCP methods. Everything else is rejected or
dropped at the gate, never forwarded unexamined. Enforce and learning mode share this
surface.

Host to gate:

| Message | Handling |
|---|---|
| `initialize` | Answered by the gate. Advertises `capabilities: {"tools": {}}` only. |
| `tools/list` | Answered from the merged, filtered list built at `VERIFY` (3.2, 6.2). |
| `tools/call` | Decision pipeline (6.2), then forward and tag as above. |
| Any other request: `resources/*`, `prompts/*`, `completion/complete`, `logging/setLevel`, `ping` | JSON-RPC `-32601`. Not forwarded. |
| Notification (no `id`) | Dropped. Not forwarded, not answered. A `tools/call` with no `id` is also warned about and recorded (below). |

**A host that speaks HTTP/2.** The gate speaks newline-delimited JSON-RPC on its standard
input and output, and no other framing. If the first line that is not blank is `PRI * HTTP/2.0`,
the first line of the HTTP/2 client connection preface (RFC 9113, 3.4), the gate writes
nothing to stdout, stops the servers it started and ends the session as it does at the end of
any session, and `serve` exits with status 1. When nothing else warns, its standard error holds
three lines: the line that names the mode, the `session end` line that every session ends with,
and, last, `bawbel-gate: this client needs MCP over HTTP/2, which this version of the gate does
not support`. Only that last line is about the preface. The first line is checked as bytes, before
it is decoded, because the client sends a `SETTINGS` frame with the preface and its bytes are
not text. Only the first line counts: a line `PRI * HTTP/2.0` that comes after any other line
is a line that is not JSON, and is dropped with a warning as for any such line. A draft of the
MCP transports working group for HTTP/2 over standard input and output also lets a client that
supports both framings send a legacy `server/discover` line first, and the preface only after the
server has offered the new revision. The gate never offers it: it answers `server/discover` with
`-32601`, so that client falls back to `initialize`, and the gate does not look for the preface
after the first line. Learning mode follows the same rule. The gate has started its servers by
the time it reads the host.

**A host that sends what the gate cannot use.** The gate reads the host as bytes, one line at a
time. A line ends at a newline and nowhere else, so a lone carriage return does not end it, on
Windows either. A line is blank when it holds only spaces, tabs and carriage returns; a line of
any other whitespace (U+00A0, U+0085, vertical tab, form feed, file separator) is a line that is
not JSON and gets the `parse_error` warning. Every line that is not blank is decoded as UTF-8,
whatever the locale. Nothing here ends the gate, and nothing here is forwarded.

1. **A line that cannot be read** is dropped, the session goes on, and the gate writes one line
   to stderr, `bawbel-gate: warning: dropped a line from the host: WHAT`, where WHAT is `it is
   not text (not valid UTF-8)`, `it is nested too deeply to read` or `it holds a number with too
   many digits to read`. There is no message, so there is no id to answer. The line repeats
   nothing the host wrote. A line that is text and is not JSON gets the `parse_error` warning, as
   before.
2. **A message that is not a JSON object** (an array, including a batch, a string, a number,
   `null`, `true`) is dropped with `bawbel-gate: warning: dropped a message from the host: it is
   not a JSON object`. MCP has no batches.
3. **A `tools/call` that the gate cannot decide** is answered with the code `-32602`, the
   message `bawbel-gate: invalid params` and `data.reason` `invalid_params`. It is recorded as a
   denial (8.6): `CALL_DECIDED`, effect `deny`, reason `invalid_params`, with the server and the
   tool when the name is text that splits into both and empty strings otherwise, and in
   `args_sha256` the hash of an empty object, because the arguments were not used. It is not
   forwarded, adds no taint, and writes nothing to stderr. A call cannot be decided when its
   `params` are not an object, when its `name` is not a string, when its `arguments` are present
   and are not an object (`null` included), when a string in the name or in the arguments, as a
   value or as a key, is not text (a lone surrogate, written as `\ud800`), or, in enforcement,
   when the arguments are nested too deeply for the argument guard (5.3) to walk. That depth is
   the interpreter's recursion limit, about 1,000 levels less the depth of the call, and not a
   number of this document. Where the line cannot be read at all, point 1 applies. Learning mode
   answers the same way and forwards nothing; it does not walk the arguments, so their depth is
   not a reason there.
4. **A `tools/call` with no id** (the id is absent or `null`) cannot be answered, whatever its
   params. It is dropped and not forwarded, the gate writes one line to stderr, `bawbel-gate:
   warning: dropped a message from the host: a tools/call has no id`, and the call is recorded as
   in point 3: the gate recognised a call and did not decide to forward it. Learning mode does
   the same. A message with no id and any other method is dropped without a word, as before.
5. **What is answered as before.** A call with no `name`, an empty name, a name that is not
   namespaced or a name of a server the gate does not have; a method that is not a string, or
   that does not exist (`-32601`); an `initialize` or a `tools/list` with `params` that are not an
   object (the params are not read).
6. **UTF-8.** The gate writes UTF-8 to the host, and starts every server with UTF-8 on its
   pipes, whatever the locale or the code page of the process. MCP requires UTF-8 on the pipes.

Gate to upstream: during `VERIFY`, for each server in turn, `initialize`, then
`notifications/initialized`, then `tools/list`. After `VERIFY`, `tools/call` for calls
that resolve to `allow` or to a granted `approve`. The only other messages the gate
sends upstream are the refusals below.

The `initialize` request carries `protocolVersion` (the value the gate returns in its own
`initialize` result), `capabilities: {}`, and `clientInfo` with `name` `bawbel-gate` and
`version` the installed package version. The gate sends `notifications/initialized`, which
has no `id`, once per server, after it has read the `initialize` response and only when
that response is a result object. If the response is an error, or its result is not an
object, the server is suspended (6.2): the gate sends it no `notifications/initialized` and
no `tools/list`, its tools are omitted from the merged `tools/list` (3.2), and in enforce
mode a `tools/call` to it is denied. The gate writes one line naming the server to stderr.
It repeats none of the upstream's error text on stdout or stderr.

An error with the code `-32022` (UnsupportedProtocolVersion; MCP 2026-07-28, basic/versioning)
means that the server does not support the protocol version the gate sent. The server is
suspended in the same way, and the line is `upstream NAME: does not support MCP version V
(error -32022; it supports A, B), server suspended`. V is the version the gate sent. A and B are
the entries of `error.data.supported` that are strings of the form `YYYY-MM-DD`, at most eight,
in the order the server gave them. If there is none, `it did not say which versions it
supports` takes the place of `it supports A, B`. Nothing else the upstream wrote is repeated.
The line of 3.4 point 8 is not written, because a variable is not the cause. The match is on the
code alone, as the integer `-32022`: a server that refuses the version with another code, or
with the code as text, is handled as any other error answer to `initialize`. The gate does not
send `initialize` again with another version. A call to the server is denied with the reason
`drift:suspended`, as for any server whose `initialize` was answered with an error.

Upstream to gate: after each request, the gate reads until the response whose `id`
matches the request in value and type.

| Message | Handling |
|---|---|
| Response to the gate's `tools/call` | Tagged as above, then returned to the host. |
| Response to the gate's `initialize` or `tools/list` | Consumed by `VERIFY`. Tool entries reach the host only through the merged list (3.2). |
| Notification | Dropped. |
| Server-to-client request: `sampling/createMessage`, `roots/list`, `elicitation/create` | Answered upstream with `-32601`. Not forwarded to the host. |
| Response to an `id` the gate did not send, or a non-object message | Dropped, stderr warning. |

**An upstream that fails.** One upstream that fails does not end the gate, and does not stop
the other servers. An upstream fails when its command cannot be found, when it exits, when
it closes its input so that a write to it fails, when it writes output that is not text, when
it writes a message that cannot be read because it is nested more deeply than the gate can read
or holds a number with more digits than the gate can convert, or when its `tools/list` result
has no list of tools. A line that is not JSON is dropped with a warning, as above, and is a
failure only if the upstream then ends. A manifest that does not load still ends the gate, and
so does a host that goes away.

1. **At start.** The server is suspended (6.2) and the other servers are started and
   verified as before. The gate writes one line to stderr, `upstream NAME: WHAT, server
   suspended`, where WHAT is one of the following. It names the server and what happened,
   and repeats nothing the upstream wrote.
   - `its command was not found`
   - `could not be started (ERROR)`, with the name of the error class, for any other error
     from the operating system
   - `exited before it answered STEP (exit status N)`, where STEP is `initialize` or
     `tools/list`. When a pipe has failed, the gate waits up to half a second to see whether the
     process has exited, and says `exited` only if it has, with its status.
   - `closed its input before it answered STEP` or `closed its output before it answered
     STEP`, when the process has not exited
   - `wrote output that is not text before it answered STEP`
   - `wrote JSON nested too deeply to read before it answered STEP`
   - `wrote a number with too many digits to read before it answered STEP`
   - `answered tools/list with a result that has no list of tools`

   A server that was started and whose manifest has no `environment` member gets the second
   line of 3.4 point 8 as well, because a server that lacks a variable it needs often exits
   at start. A server whose command was not found does not, and neither does a manifest that
   has an `environment` member.
2. **During a call.** If the upstream fails while the gate waits for the answer to a
   `tools/call`, the host gets a JSON-RPC error for that call with the code `-32031`,
   `data.reason` `upstream_unavailable`, and the message `bawbel-gate: upstream
   unavailable; the call may have reached the server`. The server is suspended. The gate
   writes one line, `upstream NAME: WHAT, server suspended`, where WHAT is `exited during a
   call (exit status N)`, `closed its input during a call`, `closed its output during a
   call`, `wrote output that is not text during a call`, `wrote JSON nested too deeply to read
   during a call` or `wrote a number with too many digits to read during a call`. The `CALL_DECIDED` record of the
   call stays as it was written (8.6): its effect says the gate decided to forward the call,
   not that the upstream answered. No second record is written, and no taint is added,
   because nothing the upstream answered reached the host.
3. **Later calls.** A `tools/call` to a server suspended because it failed is denied before
   the decision pipeline, with the reason `upstream_unavailable`, and the denial is
   recorded like any other. `drift:suspended` stays the reason for a server suspended by
   drift (8.1) and for one whose `initialize` was answered with an error (above). The
   `tools/list` the host receives is built at `VERIFY` and does not change during the
   session, so a server that fails during a call stays in it and its calls are denied.
4. **No restart.** A suspended server stays suspended until the gate is restarted. The gate
   does not start it again.
5. **Learning mode** follows the same rules. A call to a suspended server is answered with
   the same error and is not forwarded. For a server whose `initialize` was answered with an
   error that is `-32031` with the reason `drift:suspended`, as in point 3, and the denial is
   recorded, as in enforcement. The server is sent nothing after its `initialize`: not the
   call, and not an observation of it either (7.5).

**A lone surrogate.** A string in an upstream message can hold a lone surrogate, written as the
escape `\ud800`. That is valid JSON, and it is not text: it has no UTF-8 form. The gate relays
it to the host as the escape it was, and the server is not suspended. The gate writes a message
that its output cannot encode with every non-ASCII character escaped, and any other message as
before. A `tools/list` that the gate must hash for a pin (8.1) and cannot, because it holds a
lone surrogate, is a failure of that server at start: `wrote output that is not text before it
answered tools/list`.

The gate sets no time limit on an upstream. One that stays running and never answers is not
detected as a failure: the gate waits for it.

Upstream content therefore reaches the host by two paths only: a `tools/call` result,
which passes the provenance tagger, and tool descriptions in the merged `tools/list`,
which are not tagged and are covered by `tool_schema_integrity` pinning (8.1, T3) only
when the manifest declares a pin. `resources/read` and `prompts/get` return
attacker-controllable content (T1, 2.1) and are not proxied in v1. A release that
proxies any content-bearing method passes its response through the provenance tagger
before returning it.

### 3.4 Upstream process environment

**Implementation status: implemented.** Tracked in
[#231](https://github.com/bawbel/gate/issues/231). Points 1, 4 and 5 were open and are
settled by the maintainer's decision of 2026-12-18.

The environment an upstream process starts with is built, not inherited. It is the baseline
below plus each name in the manifest's `environment.allow` (4.2) that is set in the gate's own
environment. Nothing else is passed. Credentials still live in the gate's environment (10,
item 3), and each upstream receives only the ones its manifest names.

1. **Baseline.** A short fixed list of variables that most programs need to start, kept in
   one place in the code, each passed when it is set in the gate's environment. On POSIX:
   `PATH`, `HOME`, `LANG`, `LC_ALL` and `TMPDIR`. On Windows: `PATH`, `PATHEXT`,
   `SYSTEMROOT`, `COMSPEC`, `TEMP`, `TMP`, `APPDATA`, `LOCALAPPDATA`, `USERPROFILE`,
   `HOMEDRIVE`, `HOMEPATH`, `SYSTEMDRIVE`, `PROCESSOR_ARCHITECTURE` and `USERNAME`. The
   Windows list is the default list of the official MCP Python SDK (mcp 2.3.0,
   `mcp.client.stdio`) plus `COMSPEC` and `TMP`. Both lists are to be proven by the
   implementation PR on Linux, macOS and Windows CI with real stdio servers. That PR carries
   the `full-matrix` label so that the macOS and Windows jobs run.
2. **Declared names.** `environment.allow` is a list of variable names. A name matches
   exactly on POSIX and without regard to case on Windows. The gate passes the value it has
   and never invents one. An `allow` that is not a list of such names, the mapping form
   `{NAME: value}` included, is a manifest error at load, and the gate exits 1. The message
   names the field and the expected type only, and never a value. Every other manifest load
   error follows the same rule (#347, implemented in #365): a schema error names the file,
   the field path and what the schema expects, and a member name that the manifest chose and
   the schema does not declare is shown as `<name>`; a YAML syntax error names the file, the
   line, the column and the kind of error; a file that is not UTF-8 is refused without a
   byte of it.
3. **A declared name that is not set** in the gate's environment is not passed. The gate
   writes one line to stderr that names the server and the variable, and never a value.
4. **No wildcard, no inherit-all and no migration aid.** A manifest cannot ask for the
   whole environment, and no gate option does. A switch that restores the old behaviour is
   the old behaviour. Decided by the maintainer on 2026-12-18.
5. **No literal values.** The manifest names variables and does not set them. It carries no
   value, not even a non-secret one such as a log level. Decided by the maintainer on
   2026-12-18.
6. **Visibility.** Names are in the manifest and so are covered by `manifest_sha256` (4), and
   a change shows in the audit chain. A value is never written to the audit log, stderr,
   the console or the Hub. The names each upstream was started with are written to the
   `SESSION_START` record as `upstream_env` (8.6), and `posture` reports them from the audit
   log (8.5), names and no value.
7. **Learning mode** builds the environment the same way.
8. **Migration.** A deployment that relied on inheritance lists, in each manifest, the
   variables that upstream needs. Until it does, the upstream starts without them. A server
   that then fails its handshake, or ends before it has answered `tools/list`, is suspended
   (3.3). When the manifest of such a server has
   no `environment` member, the gate also writes one line to stderr that names the server,
   says that it started with the baseline only, and names the field `environment.allow`. The
   line holds no value. A manifest that has an `environment` member, `allow` empty included,
   gets no such line. The README and the CHANGELOG say so.

This does not limit an upstream's network or file access, and it does not change what the
gate does with arguments or results.

What the implementation PR tests first. The first four are property tests committed before
the code (CONTRIBUTING.md, "Property test before implementation"); the rest are ordinary
tests. None is written here:

- a variable that is neither in the baseline nor declared never reaches the child, for any
  set of variables in the gate's environment;
- a declared variable that is set reaches the child with the gate's value, and only that
  child;
- a declared variable that is not set is absent from the child and named on stderr, and no
  value appears on stderr;
- the manifest schema rejects an empty name, a name with `=`, a wildcard, and a duplicate;
- a manifest whose `environment.allow` is a mapping `{NAME: value}` is refused at load with
  exit 1, and the message names the field and the expected type and holds neither the value
  nor the mapping;
- an upstream whose manifest has no `environment` member and whose handshake fails causes
  the stderr line of point 8, without a value; one whose manifest has an `environment`
  member causes none;
- a real stdio server starts under the baseline, and under the baseline plus a declared
  name, on Linux, macOS and Windows CI (point 1);
- the `SESSION_START` record carries `upstream_env` with, for each upstream, the sorted names
  the gate passed to it, baseline included, and a marker value set in the gate's environment
  for a declared name appears nowhere in the audit log;
- `posture` given an audit log reports those names for each server and no value, and reads no
  manifest.

## 4. Capability manifest

One manifest per component. Authored in YAML, validated against the JSON Schema in 4.2.
Manifests are content-addressed: the gate records `sha256(manifest_canonical_json)` in
two of the five audit record types, so a policy change is visible in the log chain.
`SESSION_START` carries `manifest_hashes`, the server name to the digest of its loaded
manifest. `CALL_DECIDED` carries `manifest_sha256`, the digest of the manifest that
decided the call, or `null` when no manifest took part in the decision. The other three
record types (8.6) carry no manifest field.

### 4.1 Example (annotated)

```yaml
schema: bawbel/capability-manifest/v1
subject:
  kind: mcp-server                       # mcp-server | skill | subagent
  name: github-mcp
  transport: stdio
  binary_integrity: "sha256:9f2a..."     # package/binary pin, optional but recommended
  tool_schema_integrity: "sha256:c41b..."# canonicalized tools/list pin, drives T3 defense

provenance_class: tool.response.github   # label applied to everything this server emits
instruction_authority: none              # none | advisory | full; only user.direct and
                                         # operator.system are ever full

trifecta:
  private_data: true
  untrusted_content: true                # issues/PRs/comments are attacker-writable
  external_comms: true

grants:
  tools:
    - name: get_issue
      effect: allow
    - name: create_pull_request
      effect: allow
      conditions:
        args.base_repo: {pattern: "myorg/*"}
    - name: create_or_update_file
      effect: approve
    - name: "*"
      effect: deny
  argument_guards:
    - applies_to: "*"
      outbound_secret_scan: true
      max_outbound_bytes: 32768

taint_rules:
  - when:
      tainted_by_any: ["tool.response.github"]
    then:
      - tool: create_pull_request
        effect: approve
      - tool: create_issue_comment
        effect: approve
  - when:
      tainted_by_any: ["web.fetched"]
    then:
      - tools_with: external_comms
        effect: deny

integrity_watch:
  - kind: tool_schema
    on_drift: suspend                    # suspend | deny | approve
  - kind: remote_resource
    url_pattern: "https://*/server-card.json"
    snapshot_at: grant
    diff: semantic
    on_drift: suspend
```

### 4.2 JSON Schema (draft 2020-12)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://schemas.bawbel.io/capability-manifest/v1.json",
  "title": "Bawbel Capability Manifest v1",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema", "subject", "provenance_class", "instruction_authority",
               "trifecta", "grants"],
  "properties": {
    "schema": {"const": "bawbel/capability-manifest/v1"},
    "subject": {
      "type": "object",
      "additionalProperties": false,
      "required": ["kind", "name"],
      "properties": {
        "kind": {"enum": ["mcp-server", "skill", "subagent"]},
        "name": {"type": "string", "pattern": "^[a-z0-9][a-z0-9._-]{1,63}$"},
        "transport": {"enum": ["stdio", "http", "n/a"]},
        "binary_integrity": {"$ref": "#/$defs/sha256"},
        "tool_schema_integrity": {"$ref": "#/$defs/sha256"}
      }
    },
    "provenance_class": {"$ref": "#/$defs/provenanceClass"},
    "instruction_authority": {"enum": ["none", "advisory", "full"]},
    "trifecta": {
      "type": "object",
      "additionalProperties": false,
      "required": ["private_data", "untrusted_content", "external_comms"],
      "properties": {
        "private_data": {"type": "boolean"},
        "untrusted_content": {"type": "boolean"},
        "external_comms": {"type": "boolean"}
      }
    },
    "grants": {
      "type": "object",
      "additionalProperties": false,
      "required": ["tools"],
      "properties": {
        "tools": {
          "type": "array",
          "minItems": 1,
          "items": {"$ref": "#/$defs/toolGrant"}
        },
        "argument_guards": {
          "type": "array",
          "items": {"$ref": "#/$defs/argumentGuard"}
        }
      }
    },
    "taint_rules": {
      "type": "array",
      "items": {"$ref": "#/$defs/taintRule"}
    },
    "integrity_watch": {
      "type": "array",
      "items": {"$ref": "#/$defs/integrityWatch"}
    },
    "environment": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "allow": {
          "type": "array",
          "uniqueItems": true,
          "items": {"type": "string", "pattern": "^[A-Za-z_][A-Za-z0-9_]*$"}
        }
      }
    },
    "approval": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "channel": {"enum": ["terminal", "webhook", "slack"]},
        "timeout_seconds": {"type": "integer", "minimum": 5, "maximum": 3600},
        "on_timeout": {"enum": ["deny"]}
      }
    }
  },
  "$defs": {
    "sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
    "provenanceClass": {
      "type": "string",
      "pattern": "^(user\\.direct|operator\\.system|skill\\.file|memory\\.persisted|model\\.generated|web\\.fetched|tool\\.response\\.[a-z0-9._-]+)$"
    },
    "effect": {"enum": ["allow", "approve", "deny"]},
    "toolGrant": {
      "type": "object",
      "additionalProperties": false,
      "required": ["name", "effect"],
      "properties": {
        "name": {"type": "string", "pattern": "^([a-zA-Z0-9_]+|\\*)$"},
        "effect": {"$ref": "#/$defs/effect"},
        "conditions": {
          "type": "object",
          "propertyNames": {"pattern": "^args\\.[a-zA-Z0-9_.]+$"},
          "additionalProperties": {
            "type": "object",
            "additionalProperties": false,
            "minProperties": 1,
            "properties": {
              "pattern": {"type": "string"},
              "equals": {},
              "one_of": {"type": "array", "minItems": 1},
              "max_bytes": {"type": "integer", "minimum": 1}
            }
          }
        }
      }
    },
    "argumentGuard": {
      "type": "object",
      "additionalProperties": false,
      "required": ["applies_to"],
      "properties": {
        "applies_to": {"type": "string"},
        "outbound_secret_scan": {"type": "boolean", "default": true},
        "max_outbound_bytes": {"type": "integer", "minimum": 256}
      }
    },
    "taintRule": {
      "type": "object",
      "additionalProperties": false,
      "required": ["when", "then"],
      "properties": {
        "when": {
          "type": "object",
          "additionalProperties": false,
          "minProperties": 1,
          "properties": {
            "tainted_by_any": {
              "type": "array", "minItems": 1,
              "items": {"type": "string"}
            },
            "tainted_by_all": {
              "type": "array", "minItems": 1,
              "items": {"type": "string"}
            }
          }
        },
        "then": {
          "type": "array",
          "minItems": 1,
          "items": {
            "type": "object",
            "additionalProperties": false,
            "required": ["effect"],
            "properties": {
              "tool": {"type": "string"},
              "tools_with": {"enum": ["external_comms", "private_data"]},
              "effect": {"$ref": "#/$defs/effect"}
            },
            "oneOf": [{"required": ["tool"]}, {"required": ["tools_with"]}]
          }
        }
      }
    },
    "integrityWatch": {
      "type": "object",
      "additionalProperties": false,
      "required": ["kind", "on_drift"],
      "properties": {
        "kind": {"enum": ["tool_schema", "binary", "remote_resource"]},
        "url_pattern": {"type": "string"},
        "snapshot_at": {"enum": ["grant", "session_start"]},
        "diff": {"enum": ["hash", "semantic"]},
        "on_drift": {"enum": ["suspend", "deny", "approve"]}
      }
    },
    "manifestStanza": {
      "type": "object",
      "additionalProperties": false,
      "minProperties": 1,
      "properties": {
        "taint_rules": {
          "type": "array",
          "minItems": 1,
          "items": {"$ref": "#/$defs/taintRule"}
        },
        "integrity_watch": {
          "type": "array",
          "minItems": 1,
          "items": {"$ref": "#/$defs/integrityWatch"}
        },
        "argument_guards": {
          "type": "array",
          "minItems": 1,
          "items": {"$ref": "#/$defs/argumentGuard"}
        },
        "approval": {
          "type": "object",
          "additionalProperties": false,
          "properties": {
            "channel": {"enum": ["terminal", "webhook", "slack"]},
            "timeout_seconds": {"type": "integer", "minimum": 5, "maximum": 3600},
            "on_timeout": {"enum": ["deny"]}
          }
        }
      }
    }
  }
}
```

Notes on the schema:

- `taint_rules[].when.tainted_by_any` values may end in `*` for prefix match
  (`tool.response.*`). This is a match expression, not a provenance class, hence the
  looser `string` type versus `$defs/provenanceClass`.
- `on_timeout` admits only `deny`. Fail-open approval is not a supported configuration.
- `instruction_authority` is enforced indirectly in v1: it selects which default taint
  rules the gate synthesizes when a manifest omits `taint_rules` (a component with
  `none` and `untrusted_content: true` gets the standard downgrade set injected).

## 5. Policy semantics

### 5.1 Effect lattice

Effects are totally ordered by permissiveness:

```
allow (2)  >  approve (1)  >  deny (0)
```

All rule combination uses `lattice_min` (least permissive wins). Taint rules and the
trifecta invariant can only lower an effect. Consequence: the base grants in a manifest
are a static upper bound on session capability. `bawbel-gate lint` can therefore answer
"can this deployment ever exfiltrate?" without executing anything.

### 5.2 Grant resolution algorithm

For a call to `{server}__{tool}` with arguments `args`:

1. **Match.** Select the grant whose `name` matches `tool`. Exact match beats `*`.
   Two exact matches for the same name is a manifest validation error (F811 analog).
2. **No match.** Effect is `deny`. (A well-formed manifest ends with `name: "*",
   effect: deny`, but the gate does not rely on it.)
3. **Conditions.** If the matched grant has `conditions`, evaluate each against `args`
   using dotted-path lookup. Any missing path or failed predicate resolves the call to
   `deny`, not to the next grant. Conditions narrow a grant; they do not fall through.
4. **Argument guards.** Apply every guard whose `applies_to` matches. Secret scan hit or
   byte-cap breach resolves to `deny` with the guard identified in the audit record.
5. **Taint rules.** For each rule whose `when` matches current session state, apply
   `lattice_min` for matching `then` entries (`tool` exact name, or `tools_with`
   resolved via the manifest's own `trifecta` flags).
6. **Trifecta invariant.** If `session.private_touched and session.untrusted_seen` and
   the manifest declares `external_comms: true` for this server, then
   `effect = lattice_min(effect, approve)`. This step is not configurable and cannot be
   disabled by any manifest.

Reference implementation sketch:

```python
def resolve(call: ToolCall, manifest: Manifest, session: SessionState) -> Decision:
    grant = manifest.match_grant(call.tool)                    # exact > wildcard > None
    effect = grant.effect if grant else Effect.DENY
    if grant and not grant.conditions_ok(call.args):
        return Decision(Effect.DENY, reason="condition_failed")
    if (violation := manifest.guard_violation(call.tool, call.args)) is not None:
        return Decision(Effect.DENY, reason=f"guard:{violation}")
    for rule in manifest.taint_rules:
        if rule.matches(session):
            effect = lattice_min(effect, rule.effect_for(call.tool, manifest))
    if session.trifecta_third_leg(manifest, call.tool):
        effect = lattice_min(effect, Effect.APPROVE)
    return Decision(effect, reason="resolved")
```

### 5.3 Secret scanning (argument guards)

Outbound argument values are scanned with the same detector set as bawbel-scanner's
secret rules: provider-prefix patterns (AWS `AKIA`, GitLab `glpat-`, JFrog identity
tokens, Vault tokens `hvs.`), PEM blocks, JWT structure, and Shannon entropy >= 4.2
over windows >= 24 chars. Detection is a `deny`, never an `approve`: a human approving
a secret leak under time pressure is not a control.

### 5.4 A grant that matches no tool

A grant whose `name` is not `*` and is the name of no tool that its server offers is never
selected in step 1 of 5.2. The usual cause is a misspelled name: the call that the author meant
to deny is then resolved by the `*` grant. The gate says so on standard error and changes no
decision.

1. **When.** For each server, after the gate has read the answer to `tools/list` (3.3), in
   enforcement mode and in learning mode. A server that is suspended (3.3, 8.1) gets no such
   line, and neither does a server whose answer to `tools/list` was an error: the gate read no
   tool list from it. An answer that lists no tools is a tool list, so each grant other than `*`
   then matches nothing.
2. **What.** For each grant other than `*` whose `name` is not equal to the name of any tool in
   the answer, one line on standard error, in the form of the other startup warnings:
   `bawbel-gate: warning: server "files": rule "delete_allx" matches no tool in the tools/list
   answer`. The comparison is the one of 5.2, step 1: the name is equal, as text, to the tool
   name as the server gave it. The line says nothing about the effect of the grant. Argument
   guards and taint rules are not grants and get no line.
3. **Escaping.** A server name comes from `gate.yaml`, where nothing limits it. A rule name
   comes from a manifest, where the schema limits the characters it may hold (4.2) and does not
   limit its length. A file name comes from the command line. Each one is cut to its
   first 80 characters, then written as a JSON string, with every character outside printable
   ASCII written as an escape, and `...` follows the closing quote of a cut text. A line
   therefore holds no newline and no terminal escape sequence, and each name in it is bounded.
   The line holds no text that the server sent.
4. **How many.** At most 20 rule lines for a server. When more grants match no tool, one more
   line gives the number that are not shown: `bawbel-gate: warning: server "files": more rules
   that match no tool are not shown (7)`.
5. **verify.** `bawbel-gate verify TOOLS_JSON MANIFEST` holds both files. It writes the same
   lines to standard error for the grants of MANIFEST and the tools of TOOLS_JSON, with the
   name of the manifest file in place of the server and the name of the tools file at the end:
   `bawbel-gate: warning: manifest "files.cap.yaml": rule "delete_allx" matches no tool in
   "tools.json"`. Only entries that are objects with a string `name` count as tools for this
   purpose. Its exit status and its standard output do not change. `verify` does not apply the
   schema to MANIFEST. A `grants` member that is not a mapping, a `tools` member that is not a
   list, and a grant that is not an object with a string `name` hold no rule for this purpose:
   they give no line and no error from this check, and the command ends as it ends without it.
6. **No decision changes.** The lines change no effect, no reason, no exit status, no audit
   record and nothing on standard output. 5.2 is unchanged. A process that has no standard
   error (no file descriptor 2) writes no such line, and no other warning, anywhere: a warning
   is never written to standard output.

What a line does not say: that the grant is wrong. The gate compares the grants with the one
`tools/list` answer it read at the start of the session. A tool that a server offers only later,
or in another mode, is not in that answer.

What the implementation PR tests first. None is written here:

- a grant that names no tool gives one line that names the server and the rule, in enforcement
  mode and in learning mode, and the call to the tool it was meant for gets the effect it got
  before;
- a grant that names a tool of the server gives no line, and neither does `*`;
- a suspended server, a server that ended before it answered `tools/list` and an error answer
  give no line about rules;
- a server name with a newline, an escape sequence or non-ASCII text, a rule name of more than
  80 characters, and a file name with a newline in `verify`, are each written as one escaped
  line;
- 25 grants that match nothing give 20 rule lines and one line with the number 5, 20 give 20
  lines and no such line, and 21 give 20 and one with the number 1;
- `verify` writes the same line and keeps its exit status and its standard output;
- `verify` on a manifest whose `grants` is text, a list, a number or null, or whose `tools` is a
  number, `true`, text or a mapping, or holds entries that are not objects, ends as it does
  without the check (exit 0, the same standard output, no line, no traceback), with and without
  `--accept`;
- the audit log holds the same records with and without such a grant.

## 6. Session state machine

### 6.1 Session state

```python
@dataclass
class SessionState:
    session_id: str                       # uuid4, minted at MCP initialize
    manifest_hashes: dict[str, str]       # server -> sha256 of manifest at load
    tainted_by: set[str]                  # provenance classes observed (monotone)
    private_touched: bool = False         # monotone
    untrusted_seen: bool = False          # monotone
    suspended: set[str] = field(default_factory=set)   # servers under suspension (drift, 8.1; a failed upstream, 3.3)
    seq: int = 0                          # audit sequence number
```

`tainted_by`, `private_touched`, `untrusted_seen` are monotone: no event clears them
except `SESSION_CLEAR`, which requires an interactive confirmation outside the agent
loop (`bawbel-gate clear --session <id> --confirm`) and writes an audit record. The
agent cannot trigger it; there is no tool for it.

### 6.2 States and transitions

Session lifecycle:

```
            initialize            all manifests verified
  ┌──────┐ ──────────▶ ┌────────┐ ─────────────────────▶ ┌────────┐
  │ INIT │             │ VERIFY │                        │ ACTIVE │
  └──────┘             └────────┘ ──┐                    └────────┘
                                    │ any integrity drift     │ SESSION_CLEAR (human)
                                    ▼ (on_drift: suspend)     ▼
                              ┌───────────┐             taint reset,
                              │ DEGRADED  │             audit record
                              └───────────┘
```

- `VERIFY`: for each server, re-fetch `tools/list`, canonicalize (sorted keys, LF,
  UTF-8, no insignificant whitespace), hash, compare to `tool_schema_integrity`.
  Match: expose tools. Drift with `on_drift: suspend`: server enters `suspended`,
  its tools are omitted from the merged `tools/list`, and a drift report is written.
- `DEGRADED` is `ACTIVE` with one or more suspended servers. Recovery is out-of-band:
  operator reviews the diff, updates the pin, restarts (`bawbel-gate verify --accept`).

Per-call decision pipeline (within `ACTIVE`/`DEGRADED`):

```
RECEIVED ─▶ MANIFEST_RESOLVED ─▶ GUARDS_APPLIED ─▶ TAINT_APPLIED ─▶ TRIFECTA_CHECKED
                                                                          │
                        ┌────────────────────────┬────────────────────────┤
                        ▼                        ▼                        ▼
                     ALLOWED               PENDING_APPROVAL             DENIED
                        │                   │           │                 │
                        ▼              granted       denied/timeout       │
                    EXECUTED ◀──────────┘               └────────────▶ REJECTED
                        │                                                 │
                        ▼                                                 ▼
                  RESPONSE_TAGGED ────────────────────────────────▶ audit record
```

The last row shows where a call ends. It does not show when its record is written: for a call
that is forwarded, the audit record is written after `ALLOWED`, or after the approval is
granted, and before `EXECUTED` (8.6).

Events, exhaustively:

| Event | Source | Effect on state |
|-------|--------|-----------------|
| `SESSION_START` | MCP `initialize` | mint session, run VERIFY |
| `TOOL_LIST` | host | serve merged, filtered list |
| `CALL_RECEIVED` | host | enter decision pipeline |
| `RESPONSE_RECEIVED` | upstream | tag provenance, update taint + trifecta flags, hash payload |
| `APPROVAL_GRANTED` / `APPROVAL_DENIED` / `APPROVAL_TIMEOUT` | approval channel | resume or reject pending call |
| `DRIFT_DETECTED` | integrity verifier | suspend server per `on_drift` |
| `SESSION_CLEAR` | operator CLI | reset taint, audit |
| `SESSION_END` | transport close, `SIGINT`, `SIGTERM` | final audit record, chain head printed |

These are the events of the state machine. The gate writes five of them as audit records
(8.6): `SESSION_START`, `DRIFT_DETECTED`, `SESSION_CLEAR` and `SESSION_END`, and a
`CALL_DECIDED` record for each `tools/call` (the decision, not a separate event above). The
other names, `TOOL_LIST`, `CALL_RECEIVED`, `RESPONSE_RECEIVED`, `APPROVAL_GRANTED`,
`APPROVAL_DENIED` and `APPROVAL_TIMEOUT`, are defined in `_const.py` and are not written
anywhere.

**How a session ends.** Three things end a session: the host closes standard input, and the gate
receives `SIGINT` or `SIGTERM`. In each, the gate ends its upstream servers (it closes their input
and terminates a server that is still running 2 seconds later), writes `SESSION_END`, writes one
line with the chain head to stderr, and exits with status 0. A signal interrupts the gate wherever
it waits, for the host, for an upstream server or for an approval. A call that is waiting for an
upstream server gets no answer. This holds for `serve` with and without `--learn`.

After the first `SIGTERM` the gate has a limit for the end: 5 seconds, and 2 seconds more for each
upstream server. When the limit has passed, the gate tries for half a second to write one line to
stderr that says so, and exits with status 1, with whatever it had written to the log by then. The
limit is there because the end can wait for ever on something outside the gate, such as a stderr
that is a full pipe that nobody reads. A second `SIGTERM`, or any `SIGTERM` that arrives while the
gate is already ending, does not interrupt the end and does not move the limit.

The gate handles no other signal. `SIGKILL` cannot be handled. On Windows, `Popen.terminate()` and
`os.kill(pid, SIGTERM)` end a process with `TerminateProcess`, which runs no code of that process,
so a gate stopped that way writes no `SESSION_END`. A log that does not end with `SESSION_END`
means that the gate was stopped from outside or failed: nothing in the log says which.

Rejected calls return a JSON-RPC error with a structured, non-negotiable message:
`{"code": -32031, "message": "bawbel-gate: denied", "data": {"reason": "...", "ave": [...]}}`.
The `data.ave` field lists AVE IDs whose mitigation stanza produced the blocking rule,
when applicable (Section 9.1). The model sees why; the model cannot argue with it.

## 7. Taint tracking and the trifecta invariant

### 7.1 Granularity and soundness

Tracking is session-level and class-level. One tainted response taints the session for
that class permanently (until human clear). This over-approximates aggressively and that
is the design: token-level taint through a paraphrasing model is unsound, and unsound
taint tracking is decorative.

### 7.2 Rule-of-two as a runtime invariant

The session accumulates trifecta legs monotonically. Any two legs coexist silently.
The third leg always resolves to at least `approve`, enforced in resolution step 6,
outside manifest control. Manifest taint rules can be stricter (force `deny`); they can
never be looser.

### 7.3 Taint scoping (v1.1)

Long-lived sessions degrade toward approve-everything. Planned mitigation: task-scoped
sub-sessions. The host declares a task boundary (MCP `roots` change or an explicit
gate tool `bawbel__task_begin`, the one gate-provided tool, which itself carries no
authority); taint sets are per-task with inheritance of `private_touched`. Deferred to
v1.1 because scoping rules need field data from learning mode first.

### 7.5 Approval UX budget and learning mode

**Hard requirement, stated as a release gate:** on the benign-workload corpus
(Section 11.4), p95 of sessions produce **zero** approval prompts and p99 produce at
most one. A developer who sees routine prompts routes around the gate; a bypassed
control is worse than none, because it produces false audit confidence.

Mechanisms that keep approvals rare and meaningful:

- Approvals fire only on trifecta third-leg and explicitly `approve`-granted tools.
  Ordinary denies are silent to the human (logged, returned to the model as errors).
- Approval prompts show: tool, full arguments (secret-redacted), which taint classes,
  the reason code for the downgrade, and the AVE IDs behind it. One keystroke. (The prompt
  does not show a rule id: `Decision.rule_ids` exists and nothing fills it. Showing the
  rule is not built.)
- Duplicate-call collapsing: an identical call (same tool, same canonical args) within
  the same task scope reuses the prior grant for `approve`-level effects.

**Without a terminal.** The terminal channel asks only when standard input is a terminal. If it
is not (a pipe, a file, or the stream of messages that an MCP client sends), the gate asks
nobody and reads nothing from standard input as an answer. It denies the call at once, writes
one line to standard error, answers the host with the deny error that carries the reason
`approval_unavailable`, and records `CALL_DECIDED` with `effect: deny` and that reason. Every
other message is answered as it would be. No input that is not a terminal can grant an approval.

When standard input is a terminal, nothing changes for the person at it: the prompt is written to
standard error, `y` or `yes` grants, anything else denies with `approval_denied`, and no answer
within `approval.timeout_seconds` denies with `approval_timeout`. The answer is read from the same
buffer as the messages of the host.

**Learning mode** is the manifest cold-start answer and the primary onboarding path:

```
$ bawbel-gate learn --config gate.yaml --duration 7d
# proxies transparently, enforces NOTHING, records everything
$ bawbel-gate learn report
  github-mcp: 6 of 41 tools used; 3 arg-space observations attached
$ bawbel-gate learn synthesize --out manifests/
  wrote github-mcp.cap.yaml   (4 allow, 2 approve, wildcard deny)
  wrote fs-mcp.cap.yaml       (3 allow, 1 approve, wildcard deny)
  NOTE: synthesized manifests set trifecta flags from server classification DB;
  review before enforcing. `learn synthesize` output is a draft, not a policy.
```

Synthesis rules: everything that was not observed gets the wildcard `deny`. Each observed
tool gets an editable placeholder condition for each string argument, and an effect that
comes from its name and from nothing else:

- `allow` when the name has a read word as a whole part and has no word for a change. The
  read words are `get`, `list`, `read`, `search`, `find`, `fetch`, `view`, `show`,
  `describe` and `count`.
- `approve` for every other tool: a name with no read word, a name that has a read word and
  a word for a change (`get_and_delete`), and a name the rule does not read. The words for a
  change are `add`, `append`, `apply`, `approve`, `assign`, `cancel`, `clear`, `clone`,
  `commit`, `copy`, `create`, `delete`, `deploy`, `destroy`, `disable`, `download`, `drop`,
  `edit`, `enable`, `eval`, `exec`, `execute`, `flush`, `grant`, `insert`, `install`,
  `invoke`, `kill`, `merge`, `modify`, `mount`, `move`, `notify`, `patch`, `post`,
  `publish`, `purge`, `push`, `put`, `reject`, `remove`, `rename`, `replace`, `reset`,
  `restart`, `revoke`, `run`, `save`, `send`, `set`, `submit`, `terminate`, `transfer`,
  `trigger`, `truncate`, `uninstall`, `unmount`, `update`, `upload`, `upsert`, `wipe` and
  `write`.

A name is split into parts on `_`, `-` and `.`, on a change from lower case to upper case
(`getAndDelete`), on the end of a run of capitals (`HTTPGet` is `HTTP` and `Get`) and
between letters and digits (`Delete2`). A part matches a word only as a whole and in any
case: `commits` is not `commit`, so `list_commits` is `allow`, and `settings` is not `set`.
A name that is empty, is not text, or holds a character other than an ASCII letter, a digit,
`_`, `-` and `.` is not read, and its tool is `approve`. The rule does not look at the
trifecta flags of the draft.

Each `approve` grant has a comment on the line above it that says why: the name has no read
word, or it has a word for a change (the word is named), or it holds a character the rule
does not read. The comment is made of fixed words and of words from the two lists above, and
holds no character of the tool name. The banner of the draft states the rule, and the
summary line that `learn synthesize` prints counts the `allow` and the `approve` grants.

The rule reads a name, and a name is a claim by the server: a tool with a read name can
still change things, and a draft is not a policy. A person decides each `allow`. The rule is
turned this way on purpose. An `approve` that should have been `allow` costs a prompt that a
person removes by editing the draft; an `allow` that should have been `approve` is a change
nobody was asked about. A draft written before this rule is not changed by it: check the
`allow` grants of any draft you already use.

The report doubles as
the first-run demo: "everything your agents did last week that no one explicitly
authorized."

**What learning mode records.** For each argument of each call it records the argument path,
the value type and a length bucket, and for a string value a character class. It records no
argument text. A top-level argument name is recorded when it is an identifier and as `<key>`
otherwise, and a name below the top level is recorded as `*`, because those names are data a
caller chose and not names a tool declared. A length bucket is one of `0`, `1-8`, `9-32`,
`33-128`, `129-1024` and `1025+`, counted in characters. A character class is one of `empty`,
`digits`, `alpha`, `alnum`, `path`, `text` and `other`. `learn report` and `learn synthesize`
copy no text from an observations file, including a file written by an earlier version. A
draft manifest is meant to be reviewed and committed, so for each string argument whose path
this version recorded, `learn synthesize` writes a placeholder condition with a comment that
names the observed shape. Only the placeholder text itself matches it, until a person
replaces it with the values the argument may take.

`serve --learn --keep-argument-values` also keeps the first 32 characters of each string
value in the observations file. It prints a warning when learning starts, opens the file
without following a symbolic link, sets mode 0600 on POSIX systems (Windows ignores file
modes) and starts each write with a header record that says the file holds argument text.
The flag changes what the observations file holds and nothing else: the report and the draft
manifest still copy no text.

An observations file written by an earlier version, or with the flag, holds argument text.
`serve --learn`, `learn report` and `learn synthesize` say so on stderr when they find one. The
warning names the exact path of the file and the command that deletes it; the gate does not
delete the file, rewrite its text or change its mode.

#### 7.5.2 Asking the person inside the MCP client

**Draft, specified, not implemented.** Tracked in
[#427](https://github.com/bawbel/gate/issues/427). Points marked **OPEN** list their options and
choose none. This subsection changes nothing else in this section or in the policy engine. It
builds on 7.5.1 (draft [#228](https://github.com/bawbel/gate/pull/228)), which has to merge
first (see "How this meets 7.5.1").

Under an MCP client, standard input is the stream of the host's messages, so the terminal channel
denies every `approve` call with `approval_unavailable` (7.5, "Without a terminal"). An operator
who runs the gate under a client has no way to be asked. MCP has a request for this, elicitation:
a server asks its client for a structured answer, and the client shows the question to the person
it serves. The gate is a server to its host, so it can ask the host.

**The channel.** A new value of `approval.channel`, `client`. It is one channel: the option takes
one value, there is no list of channels, and there is no fallback. With `client` selected, a call
that cannot be asked through the host (the host did not declare the capability, or the bound of
form A is reached) is denied with `approval_unavailable`. The gate does not fall back to the
terminal or to any other channel. The value is added to the enum in `gate.yaml` and in the
manifest schema (4.2), so a gate that does not know it refuses the file at load, as 3.1 says for
the reserved channels. With `client` selected, the gate asks through the host and not at a
terminal. Everything else about an `approve` stays as in 7.5: when it fires, the facts it shows,
`timeout_seconds`, and `on_timeout: deny`. Learning mode asks nobody and does not change. The
gate declares no capabilities to its upstream servers (3.3) and this subsection does not change
that.

**When the gate may ask.** Only when the host declared the capability, in the way the protocol
form in use says, and only for form mode. The gate never sends a question that the host did not
declare support for.

- A call sent after an `initialize` request (up to 2025-11-25): the gate keeps the declaration of
  the `initialize` that it answered. `params.capabilities.elicitation` is an object that is empty
  or has the member `form`. An object with only `url` is not enough. The gate answers
  `initialize` with protocol version 2025-06-18, which has form mode only.
- A call whose `params._meta["io.modelcontextprotocol/protocolVersion"]` is `2026-07-28`: the
  same test on `params._meta["io.modelcontextprotocol/clientCapabilities"].elicitation` of that
  call. The revision has no handshake and a request is not tied to an earlier one, so the gate
  reads the declaration on each call and remembers nothing between calls.
- A host that did not declare it is never asked. The call is denied at once with
  `approval_unavailable`, one line goes to standard error, and nothing is sent to the host.

**The question.** One elicitation request in form mode. The message is made of fixed words and of
facts the gate holds, and the schema has exactly one member:

```json
{"message": "bawbel-gate asks: allow this call?\nserver: files\ntool: delete_file\nwhy: no_grant\ntaint: tool.response.files\nAVE: (none)\narguments (secrets hidden): {\"path\": \"notes.txt\"}",
 "requestedSchema": {"type": "object",
   "properties": {"approve": {"type": "boolean", "title": "Allow this call", "default": false}},
   "required": ["approve"]}}
```

`default` is `false`, so a client that shows a checkbox starts with it empty. The message holds
the facts of the terminal prompt (tool, arguments, taint classes, reason, AVE ids) and the server
name. It never holds text from a tool description that an upstream wrote. The arguments go through
the same secret redaction as the terminal prompt. Each piece of text that is not a fixed word of
the gate (server name, tool name, argument text, taint class names, AVE ids) is written as a JSON
string of printable ASCII: every character outside printable ASCII, and DEL, is a `\uXXXX`
escape, so the message holds no character that starts a terminal sequence or changes the
direction of text. Escaping and cutting do not stop wording that an agent chose to make a person
say yes. The terminal prompt has the same limit.

**The bounds of the message.** The message is at most 4000 characters, and the arguments inside it
at most 2000. The arguments are cut first, at 2000; if the message as a whole is still over 4000,
it is cut at 4000. When anything is cut, the first line of the message says so, in fixed words,
and gives the number of characters that are not shown, counted over all the cuts:

```text
text cut: 1532 characters not shown
bawbel-gate asks: allow this call?
...
```

The first line is counted in the 4000. A message that was not cut has no such line, so a person
never reads a partial message as a whole one.

**The answer.** Only one answer grants: the action `accept`, with `content` an object that has
exactly one member, `approve`, and the value of that member the boolean `true`. Everything else
denies, and a denial is recorded like any other denial:

| Answer | Result |
|---|---|
| `accept` with `approve: true` | granted, after the call is decided again (below) |
| `accept` with `approve: false`, `decline`, or `cancel` | denied, `approval_denied` |
| no answer within `approval.timeout_seconds` | denied, `approval_timeout` |
| host did not declare the capability | denied, `approval_unavailable` |
| an error answer, or an answer that does not fit (no `content`, `{}`, `"true"` as text, another member as well, an action the gate does not know, a result that is not an object) | denied, `approval_answer_invalid` |

`approval_answer_invalid` is a new reason, so that the log tells a person who said no from a client
that sent something unusable. Three more reasons are new on this channel: `approval_stale`, when
the decision of the call changed while the question was out ("Deciding again", point 3);
`call_cancelled`, when the host cancelled the call while it waited (form A, point 5); and
`session_ended`, when the session ended while the call waited (form A, point 6). The reasons are a
closed set (`docs/LANGUAGE.md`), so the implementation adds the four to that set and to the tests
that pin it.

`approval_unavailable` now also means that the channel that was chosen cannot ask, and not only
that standard input is not a terminal. The same reason is used for a call that is over the bound
of form A, point 4 below.

The gate does not rely on the client to keep to the schema. Measured with the official Python SDK
(`mcp==2.3.0`, the version in the `dev` extra): its client sends the answer as the callback gave
it, with no check against `requestedSchema`. An answer with no `content`, with `{}`, with
`{"approve": "true"}` and with `{"approve": true, "x": 1}` each went out as given. The same client
answers a question from a server with error `-32600` when it declared no support.

**Deciding again.** An answer that grants is not the end of the decision, in either form. Other
calls may have changed the session (its taint and its flags) while the question was open. So
after a grant the gate decides the call again, against the session as it is then, by the same
rules as for a new call. The result is one of three:

1. still `approve`, with the same reason and the same taint classes that the question showed:
   granted;
2. a deny: the deny, with its own reason, is the result;
3. `approve` with another reason or other taint classes than the question showed: denied, because
   the person answered a different question. The reason is `approval_stale`.

Only when the result is a grant is `CALL_DECIDED` written with the approval and the call forwarded
(8.6), in that order. The question is never asked a second time for the same call.

**A record when the question is sent.** The gate writes a record when it sends a question, before
it sends it: in form A, before the `elicitation/create` request; in form B, before the
`input_required` result. The record holds what the question showed (server, tool, reason, taint
classes), the channel `client` and the session, and no arguments. Without it a question that no
one answers leaves nothing in the log. The approval events that 6.2 defines are written when an
approval ends and nothing writes them, so this is a new event, `APPROVAL_REQUESTED`. OPEN: its
members, which this text gives as the server, the tool, the reason, the taint classes, the channel
and the session. It changes 8.6, and it is designed together with the
other changes to the record, so that the format changes once.

**Form A: up to 2025-11-25, the server asks.** The gate sends `elicitation/create` to the host,
with an id that it made (a string, unique in the session), while it handles the `tools/call`. It
keeps a table from that id to the waiting call and a deadline of `approval.timeout_seconds`.

1. An answer is a message with no `method`, an `id`, and a `result` or an `error`. It is matched
   by `id`. An answer whose `id` matches no waiting question is dropped with one line on standard
   error, and grants nothing. A second answer to the same id, and an answer after the deadline,
   are dropped the same way. The first answer counts.
2. On a grant answer, the call is decided again (above). On a grant result, the `CALL_DECIDED`
   record is written and then the call is forwarded (8.6). On a denial the waiting call gets the
   deny error.
3. **Other calls go on while one waits.** The gate keeps reading the host's messages and decides,
   forwards and answers them; only the waiting call waits. Today nothing waits like this: one
   thread runs the request path and a terminal approval holds it
   (`docs/scale/HOT-PATH-FACTS.md`). The mechanism is a reader thread and a queue. The reader
   thread puts each host message in the queue, and the request thread takes from the queue with a
   timeout set to the nearest deadline. Decisions stay on one thread, the session state needs no
   lock, and one thread writes to the host. One thread for each waiting call is not used: it
   would need a lock on the session state and one on the host's output. Polling standard input is
   not an option: `select` does not work on pipes on Windows.
4. **Bounded.** At most 4 questions wait at one time. A call that would be the fifth is denied at
   once with `approval_unavailable`, with one line on standard error, and no question is sent for
   it.
5. **A call that the host cancels is never forwarded.** The host can cancel a call that waits with
   `notifications/cancelled`, whose `requestId` is the id of that `tools/call`. The gate drops every
   message with no `id` today, so it drops this one. With the `client` channel it reads a
   `notifications/cancelled` whose `requestId` is the id of a waiting call. For that call:
   - it is never forwarded, whatever answer comes later;
   - the question is withdrawn: the gate sends `notifications/cancelled` to the host with the id of
     the question. The revisions up to 2025-11-25 let either side send it for a request that it
     issued ("Either side can send a cancellation notification", for requests "issued in the same
     direction");
   - the call gets no answer, because those revisions say that a receiver should not send a
     response for a cancelled request;
   - a `CALL_DECIDED` record with `effect: deny` is written, so that the log shows how the call
     ended, with the reason `call_cancelled`;
   - an answer to the withdrawn question that arrives later is dropped as an answer whose `id`
     matches no waiting question (point 1).
   A `notifications/cancelled` whose `requestId` matches no waiting call is dropped as before. The
   pages allow a receiver to ignore a cancellation for a request that is unknown or finished.
6. **End of input and `SIGTERM`.** When the host closes standard input, and when the gate receives
   `SIGINT` or `SIGTERM` (6.2, "How a session ends"), every call that waits for an answer is denied
   and recorded before `SESSION_END`. They are taken in the order their questions were sent; each
   gets a `CALL_DECIDED` record with `effect: deny`, and then `SESSION_END` is written. The
   reason is `session_ended`. The deny error is written to the host when its
   output can still be written, and the questions are withdrawn as in point 5 in the same case. A
   failure to write either does not delay the end. All of it happens inside the limit for the end
   that 6.2 gives, which is 5 seconds and 2 seconds more for each upstream server. At most 4 calls
   wait, so the end writes at most 4 more records. The terminal channel is not changed by this
   point.

**Form B: 2026-07-28, nothing waits in the gate.** The revision has no server request. The first
`tools/call` gets a result with `resultType: "input_required"`, and the client sends the call
again as a new message with its answers.

1. A first call (no `requestState`) that resolves to `approve` on the `client` channel, from a
   host that declared the capability on that call, gets no forward and no `CALL_DECIDED` record
   yet, and the record of the question is written (above). It gets:

   ```json
   {"resultType": "input_required", "requestState": "<token>",
    "inputRequests": {"approve": {"method": "elicitation/create", "params": { }}}}
   ```

   where `params` is the question above. The key of `inputRequests` is the fixed text `approve`.
2. **The token.** `requestState` is text that only the gate makes and only the gate accepts. It
   holds the version of its own format, a hash of the canonical JSON of the server, the tool and
   the arguments, the reason and the taint classes that the question showed, the session id, an
   expiry (the time of the question plus `approval.timeout_seconds`), and a random nonce, followed
   by an HMAC-SHA-256 of that content under a key of 32 random bytes that the gate makes at start,
   keeps in memory and never writes. A token from an earlier process, or from another gate, fails
   its check. The standard library is enough (`hmac`, `hashlib`, `secrets`): no dependency. The
   comparison is constant time. The gate has no authenticated principal on standard input, so the
   session id stands in for the principal check that the specification asks for.
3. **The retry.** Each test below must pass, in this order, and a failure denies the call and
   forwards nothing:
   1. `requestState` is text, its MAC is right, its version is known, it has not expired, and its
      session is this session;
   2. the hash in it equals the hash of the server, tool and arguments of this retry, which is a
      new message with a new id. The call is not the same call if the arguments changed;
   3. its nonce has not been used. The gate keeps the nonces it has used until their expiry, at
      most 1024 of them. When the set is full, the gate grants nothing and forgets no nonce, and
      the retry is denied with `approval_unavailable`;
   4. `inputResponses` is an object with exactly one member, `approve`, and the answer fits;
   5. the call is decided again (above), and the result is a grant.
   Only then is the nonce recorded as used, the `CALL_DECIDED` record written, and the call
   forwarded, in that order.
4. `inputResponses` with no `requestState` grants nothing: the call is handled as a first call.
   A `requestState` that is present and fails a test is a denial, never a first call. The gate
   asks once for a call and never answers a retry with a second `input_required`.
5. A retry that never comes leaves the record of the question and no `CALL_DECIDED`, because the
   gate does not hold the call (the specification says a server must not assume the client
   retries). The bound of 4 in form A does not apply, since nothing waits. OPEN: a bound on the
   questions that are out at one time, since each one writes a record.
6. **Cancellation and the end.** In this revision the client sends `notifications/cancelled`, and
   the page does not let a server send it for any purpose other than ending a subscription. The
   gate holds no waiting call, so there is nothing to cancel and the gate sends no cancellation. A
   `notifications/cancelled` is dropped as before. At end of input or `SIGTERM` nothing waits, so
   the end writes nothing more than it does today.

An example of a retry, as the official client sent it in the measurement, reduced to the members
that matter (the first call and the retry carry different ids and the same `name` and
`arguments`, and the client echoes `requestState`):

```json
{"id": 2, "method": "tools/call", "params": {"name": "danger", "arguments": {"x": 1},
  "inputResponses": {"approve": {"action": "accept", "content": {"approve": true}}},
  "requestState": "state-1"}}
```

**How the grant is recorded.** The record says which channel carried the answer: `client`. It
does not say that a person approved. `CALL_DECIDED` gets a member `channel`, as 13.1 has it for a
console decision (`channel: console`). It is written when an approval channel decided the call, and
its value here is `client`, decided by the maintainer. The Hub's counters and the posture tally read `CALL_DECIDED`, which is
why the member is there and not in another event. The member changes 8.6, and it is designed
together with the other changes to the record, so that the format changes once. OPEN: the value
that a terminal decision writes.

**The limit.** The gate cannot tell who or what answered. It trusts the client to show the
question to a person. A client, an extension or a hook in the client can answer `accept` with
`approve: true` by itself, and the answer looks the same on the wire. An approval on this channel
is the client's answer, not a fact about a person, and that is why the channel is opt-in (7.5.1,
item 3) and why the record says `client`. No text of the gate may say that a person approved.

**How this meets 7.5.1.** The opening of 7.5.1 says that nothing that arrives on the agent-facing
transport is read as an approval answer. An elicitation answer arrives on that transport, so 7.5.1
now says, after the principle: "The one exception is a channel that the operator selected under
item 3." The `client` channel is that channel. Item 3 of 7.5.1 leaves two points open for a
channel of this kind, the name of the option and the record that carries the selection. For this
channel this subsection answers both: the option is `approval.channel: client`, and the record is
`CALL_DECIDED`, with its member `channel`. This subsection does not edit 7.5.1. What 7.5.2 keeps of
the principle: a message that does not answer a question the gate asked (form A) or does not carry
a token the gate made (form B) is never read as an approval.

**What is not known, and is measured before any code**, by hand with the maintainer:

- which clients declare the capability, and which of them show the question to a person;
- what a client shows for a message with new lines and for a boolean member;
- what a client does on decline, on cancel, on closing the question, and when the gate times out;
- whether a client has a setting or a hook that answers without a person;
- whether a client sends other requests while a question is open (form A);
- whether a client sends `notifications/cancelled` for a call it no longer waits for, and what it
  does with a question that the gate withdraws;
- whether a client implements the retry of 2026-07-28, and with how many rounds (the SDK's default is
  10 rounds).

The specification pages for the three revisions say nothing on timeouts of a question, or on
whether a client may answer without a person, and no page read says that it must not. Their pages
on cancellation are quoted above; they say nothing on how cancellation meets an elicitation or
`input_required`. What this subsection measured is one SDK and a stub server that speaks raw
JSON-RPC, not a client that people use.

What the implementation PR tests first, as property tests committed before the code
(CONTRIBUTING.md, "Property test before implementation"). None is written here:

- for any JSON value as an answer, it grants if and only if it is `accept` with exactly
  `{"approve": true}`, and the call then decided again is still `approve` with the same reason
  and taint classes;
- a host that did not declare the capability is never sent a question, in either form, and the
  call is denied with `approval_unavailable`;
- an answer with an unknown id, a second answer, and an answer after the deadline grant nothing
  (form A);
- a token that was changed in any byte, made under another key, expired, used twice, or carried
  to a call with another server, tool or arguments is denied, and the nonce is recorded before the
  forward (form B); with 1024 nonces used and not expired, a retry grants nothing;
- a call that is still `approve` but with another taint or reason than the one shown is not
  granted and is denied with `approval_stale`, in form A and in form B;
- while a question waits, another call is decided and answered, and a timeout still denies; with 4
  questions waiting, the fifth call is denied with `approval_unavailable` and no question is sent
  for it;
- a call that the host cancels while it waits is never forwarded, whatever answer follows; its
  question is withdrawn, it gets no answer, and a `CALL_DECIDED` deny with `call_cancelled` is
  written;
- at end of input and at `SIGTERM`, every waiting call is denied with `session_ended` and recorded
  before `SESSION_END`, inside the limit for the end;
- a record of the question is written before the question is sent, and it holds no arguments;
- text with control characters, a very long argument, and a secret in an argument come out
  escaped, cut and hidden in the message; a message is at most 4000 characters, and a cut message
  starts with the line that says how many characters are not shown;
- learning mode sends no question;
- a message on the host's stream that matches no question and carries no valid token never grants.

**Implementation status.** Not implemented. The implementation is a separate PR after this
subsection merges alone, and it builds first the form that the clients measured above use.

## 8. Integrity pinning and drift detection

### 8.1 Tool schema pinning

`tools/list` is attacker-relevant content: tool descriptions enter the model context
verbatim, which is the tool-poisoning delivery path. Pinning binds grants to the
reviewed schema, not to a server name. Canonicalization: JSON with sorted keys, UTF-8,
LF, arrays order-preserved, then sha256.

### 8.2 Remote resource watch

Not enforced: see 2.2 and #42. This section is the intended design.

`integrity_watch` entries with `kind: remote_resource` generalize the pattern to
server cards and any fetched document a deployment treats as quasi-static. Snapshot at
grant time, re-fetch per policy, diff. `diff: semantic` uses structural JSON diff with
noise suppression (timestamps, ETags); text resources fall back to hash. Drift handling
mirrors tool schema drift. This is AVE-2026-00042's behavioral class made enforceable.

### 8.3 Drift reports

```
$ bawbel-gate verify github-mcp
✗ tool schema drift: create_pull_request
  description: 47-char insertion (diff attached: drift/github-mcp.2026-07-02.patch)
  action: suspended (manifest on_drift: suspend)
  related: AVE-2026-00042
```

### 8.5 SIEM and OTel export

The hash-chained JSONL (Section 8.6) is the forensic source of truth but not an
operational feed. The gate additionally emits:

- **OpenTelemetry**: one span per decision pipeline traversal
  (`bawbel.gate.decision`), attributes: server, tool, effect, reason, taint classes,
  AVE ids, latency. A rule id is not emitted: `Decision.rule_ids` exists and nothing fills
  it. OTLP/gRPC exporter, standard env config
  (`OTEL_EXPORTER_OTLP_ENDPOINT`).
- **Syslog/CEF** (v1.1): mapped subset for SIEMs without OTel ingestion.

Alertable event classes, emitted as structured log events regardless of exporter:

| Event | Default severity | SOC meaning |
|-------|------------------|-------------|
| `gate.drift.detected` | high | supply-chain mutation post-review |
| `gate.trifecta.trip` | medium | injection precondition reached, human gate engaged |
| `gate.deny.burst` (>N/min) | medium | agent probing outside granted surface |
| `gate.secretscan.hit` | high | exfiltration attempt via arguments |
| `gate.approval.timeout` | low | unattended agent hit a human gate |
| `gate.chain.gap` | critical | audit log tamper indicator |

**Posture and the upstream environment.** `bawbel-gate posture` reports, for each server,
the variable names that server was started with (3.4): the names the gate actually passed,
baseline included. It reads them from the audit log, from the `upstream_env` member of the
`SESSION_START` record (8.6), and uses the last such record in the log. `posture` keeps
`--audit-log` as its only input and reads no manifest. It reports names and never values. A
log with no `upstream_env` has nothing to report here. **Implementation status:
implemented.**

### 8.6 Audit log

Append-only JSONL. Each record:

```json
{"seq": 1042, "ts": "2026-07-02T09:14:03.220Z", "session": "6f1c...",
 "event": "CALL_DECIDED", "server": "github", "tool": "create_pull_request",
 "effect": "approve", "reason": "trifecta_third_leg",
 "taint": ["tool.response.github"], "args_sha256": "sha256:ab12...",
 "manifest_sha256": "sha256:77e0...", "ave": ["AVE-2026-00038"],
 "prev": "sha256:e3d1...", "hash": "sha256:90fa..."}
```

```
hash = "sha256:" + lowercase_hex(sha256(canonical_json(record minus hash) || utf8(prev)))
```

- `canonical_json` is `audit/canonical.py`: keys sorted by Unicode code point, no
  insignificant whitespace, non-ASCII written as UTF-8, numbers as Python's `json`
  module writes them. It is not RFC 8785 (JCS). The two differ for non-integer numbers
  (`1.0`, `1e-07`), integers above 2^53, `NaN` and `Infinity`, and the order of keys
  outside the Basic Multilingual Plane.
- `record minus hash` keeps `prev`: the previous hash is inside the hashed content and
  is also concatenated after it.
- `prev` is concatenated as the UTF-8 bytes of its `sha256:<hex>` text (71 bytes), not
  as the raw 32-byte digest. The first record's `prev` is `sha256:` followed by 64
  zeros.

Gate chains are not cross-verifiable with ACS v0.1.0 ContextEntry chains, which use
JCS, drop both hash fields, and concatenate the raw previous digest.
`docs/adr/0001-audit-chain-construction.md` records the decision;
`tests/test_audit_construction.py` pins the construction with golden values.

**Order of the record and the forward.** Implementation status: implemented. Tracked in
[#229](https://github.com/bawbel/gate/issues/229). Decided by the maintainer. This paragraph
adds no event and no member and does not touch the hash chain. It fixes when the
`CALL_DECIDED` record of a call is written: before the call is forwarded.

For a call the gate will forward, that is an `allow`, or an `approve` that was approved, the
existing `CALL_DECIDED` record is written before the gate sends the call to the upstream.
The record keeps the members of the `CALL_DECIDED` record above, and its `taint` is the taint
the decision was made against. The Hub's counters and the posture tally keep working,
because both read `CALL_DECIDED` (`hub/store.py`, `ops/posture.py`). A call the gate denies
is recorded once, as now, and is not forwarded. An approval that is refused or times out is
a denial.

What an `allow` record says changes from "forwarded" to "decided to forward and was about
to". It does not say that the upstream received the call, ran it or succeeded, and the log
holds no record of the outcome.

1. **No record, no forward.** If the write of the `CALL_DECIDED` record fails, the call is
   not forwarded. The host gets a denial with the reason `audit_unavailable`, like any other
   denial, and the gate writes one line to stderr. The denial is not itself recorded,
   because the write has just failed. The rule applies to each call.
2. **Learning mode follows the same rule.** No record, no forward. A call whose record
   cannot be written is denied with `audit_unavailable`, although learning mode enforces
   nothing else.
3. **A denied call whose record cannot be written stays denied.** If the write of the
   `CALL_DECIDED` record of a call the gate denies fails, the denial stands. The host gets
   the denial with its own reason, which is not changed to `audit_unavailable`, because the
   call was not going to be forwarded. Nothing is forwarded, and the gate writes one line to
   stderr. The denial is not itself recorded.
4. **A failed write leaves only complete records.** A write can fail after some of its bytes
   are in the file, and the file can report an error on close after the whole line was
   written. In both cases the record is not written, and the failed write does not use a
   `seq`. Before anything else is appended, the gate removes the bytes that write added, so
   the file holds only complete records. It removes them only if the size of the file shows
   that nothing else was written to it since the write began. If it cannot remove them, or
   cannot confirm that what it removed was its own, the gate writes no further record until
   it is restarted. Every later call it would forward is then denied with
   `audit_unavailable`, every later denial stands with its own reason, and each writes one
   line to stderr. A call is forwarded only when its whole record is in the file.

Later work, out of scope here and not decided by this paragraph:

- **Outcome records.** A second record for a forwarded call when the upstream answers, with
  an outcome class only and no payload, naming the first record's `seq`. `RESPONSE_RECEIVED`
  is defined in `_const.py` and not written anywhere. It adds a member and doubles the
  records for a forwarded call, so it is a format change and needs its own design.
- **Durability.** The writer opens the file, appends one line and closes it, with no
  `fsync`. A record that was appended survives the gate being stopped with `SIGKILL`, and
  may not survive a power loss. Flushing to disk after each write is a separate option.
- **Approval events.** `APPROVAL_GRANTED`, `APPROVAL_DENIED` and `APPROVAL_TIMEOUT` are
  defined and not written, so the time spent waiting for a person is inside the interval
  between the request and the record.
- **A partial last line at start.** If the file the gate resumes ends without a newline,
  for example after the gate was stopped in the middle of a write, what the gate does with
  that line is not decided here.

What the implementation PR tests first, as property tests committed before the code
(CONTRIBUTING.md, "Property test before implementation"). None is written here:

- for every forwarded call, a record with that call's `args_sha256` is on disk before the
  upstream receives the call. The test uses an upstream that reads the audit file when the
  call arrives;
- if the writer raises, the upstream receives nothing, the host gets a denial with the
  reason `audit_unavailable`, one line goes to stderr, and the log holds no record of that
  denial;
- the same in learning mode;
- a denied call writes one record and is not forwarded;
- if the writer raises for a denied call, the host gets that denial with its own reason, the
  upstream receives nothing, one line goes to stderr, and the log holds no record of it;
- a write that fails after some of its bytes reached the file leaves only complete records,
  the call is denied with `audit_unavailable`, and the next call is forwarded and recorded
  with the next `seq`;
- a write whose bytes cannot be removed makes every later call that would be forwarded a
  denial with `audit_unavailable`, and the upstream receives nothing;
- an error on close after the whole line was written is a failed write: the line is removed,
  the call is denied, and `audit verify` accepts the file;
- the Hub's counters and the posture tally for a replayed log are the same as before.

**Two gates on one audit file.** Implementation status: decided, not implemented. Tracked in
[#395](https://github.com/bawbel/gate/issues/395); the three ways that were compared are in
[#396](https://github.com/bawbel/gate/pull/396).

*The problem.* `AuditWriter` reads the chain head once, when the gate starts. A second `serve`
process with the same `audit_log`, or `clear` while a gate is live, then continues from a head
that is no longer the last record, so two records follow one record and `audit verify` fails with
`prev mismatch`. Measured with the demo config and normal calls only, on `develop` at `d6aee21`
(details in #395).

*Decision: a lock between processes.* Not chosen: one file for each gate process, which leaves one
chain for each process and nothing that links them, and refusing to start while another gate holds
the file, which ends the second window.

1. **The lock.** Each append takes an exclusive lock on `<audit_log>.lock`, a file beside the
   resolved log path (mode 0600), reads the last record of the log from the end of the file, writes
   one record and lets go. `clear` takes the same lock. `prev` is that record's hash and `seq` its
   `seq` plus one, whichever gate wrote it. The lock is never held across a call to an upstream or
   an approval, because the record of a call is written before the call is forwarded. It is
   `fcntl.flock` on Linux and macOS and `msvcrt.locking` on Windows, standard library only, on a
   side file because `msvcrt.locking` is mandatory and would stop readers of the log.
2. **The lock file is not a link.** The gate opens it without following a symbolic link. If the
   path is a link, or is not a regular file, no lock is taken and rule 3 applies.
3. **No record, no forward stays.** The gate waits for the lock at most 2 seconds, trying every
   millisecond; the 2 seconds is a constant in `_const.py`, not a setting. If the lock is not free
   then, or the lock call fails, or the lock file cannot be opened, the call is not forwarded: it is
   denied with `audit_unavailable`, one line goes to stderr, the denial is not recorded, and the
   gate is not stopped. The next call tries again. `clear` in the same case exits with an error and
   writes nothing. The gate handles one host message at a time, so it answers nothing else while a
   call waits.
4. **The start and the end of a session.** `SESSION_START` is written after the upstream servers
   have started. If it cannot be written, because the lock is not free within the 2 seconds of
   rule 3, the lock file cannot be opened, or the log ends in a line with no newline (rule 5), the
   gate starts no session: it ends the upstream servers it had started, writes no `SESSION_END`,
   writes one line to stderr that names the reason, and exits with status 1. A `DRIFT_DETECTED`
   record that cannot be written while the servers start ends the start in the same way.
   `SESSION_END` is not retried: if it cannot be written, the gate writes one line to stderr, as
   now, and ends as it would have, with the same exit status. This holds for `serve` with and
   without `--learn`.
5. **A process that dies.** The operating system lets go of the lock when its holder dies, and no
   stale lock is removed. If the holder died in the middle of its one `write`, the log ends in a
   line with no newline. The next writer sees that the last byte is not a newline, does not append,
   denies the call with `audit_unavailable`, writes one line to stderr that names the byte offset,
   and leaves the file as it is. Every gate on that log denies the calls it would forward until a
   person repairs the file. That cost is accepted. The repair is not defined here: #374 proposes
   one for a partial last line at start; with the lock the same test runs at each append.
6. **Removing a partly written record** follows point 4 of "Order of the record and the forward",
   with one addition: the bytes a failed write added are removed only if the file is `size_before`
   plus `k` bytes, `0 < k <= len(line)`, and they are the first `k` bytes of the gate's own line,
   with `size_before` read after the lock was taken. The gate never truncates below `size_before`,
   so it cannot remove another gate's record.
7. **Readers.** The console, `posture`, `audit tail` and `audit verify` read one file, as now. The
   Hub reader (13.2) refuses a log in which two sessions interleave, because the `seq` of one
   session then has gaps (`seq_gap`, measured with the real ingest code). The change to 13.2 is a
   separate DESIGN.md change after 0.2.0 final. Until then a log that two gates share cannot be
   sent to the Hub, and the release notes say so.
8. **Limits.** The log and its lock file must be on a local disk of the machine that runs the
   gates. Network file systems (NFS, SMB, sshfs), folders that a sync client copies between
   machines, and gates on different machines are not supported; nothing was tested on them, and the
   gate does not detect them (`os.statvfs` has no member for the file system type). A mount that
   refuses the lock denies every call; one that accepts it and does not enforce it leaves the chain
   open to the fork. A gate from before the change takes no lock and can still fork the chain next
   to a gate that has it, so every gate on one log must have the new version, and the release notes
   say so. A holder that is suspended and not killed makes the other gates deny calls until it
   runs; not measured.
9. **A log that is already broken this way** is never repaired, rewritten, reordered or split by
   the gate, and `audit verify` keeps failing at the first break. It holds every record as it was
   written: it forks, it is not rewritten. A person stops every gate that writes it, keeps it and a
   copy, and points `audit_log` at a new file.

*Time added to an append,* measured in the CI of #396 with 2,000 appends of each kind on a log of
1,000 records and on one of 182,000 records (100 MB), one run on each system. The last record is
read with 4,097 bytes from the file on both, so the time does not depend on the size of the log.
The maximum is the largest of 2,000 on a shared runner.

| System | Log | Without the lock, p50 / max | With the lock, p50 / max |
|---|---|---|---|
| Linux, Python 3.12.16 | small | 20 us / 54 us | 35 us / 70 us |
| | 100 MB | 21 us / 172 us | 35 us / 89 us |
| macOS, Python 3.12.10 | small | 56 us / 303 us | 122 us / 12,962 us |
| | 100 MB | 59 us / 952 us | 122 us / 952 us |
| Windows, Python 3.12.10 | small | 251 us / 6,641 us | 339 us / 5,187 us |
| | 100 MB | 241 us / 2,351 us | 335 us / 29,828 us |

Chain head is printed at `SESSION_END` and can be anchored externally (git note,
Vault KV, or a transparency log later). `bawbel-gate audit verify <file>` replays the
chain. Argument payloads are hashed and not stored: a record holds `args_sha256` only. A
`--store-args` option for regulated deployments with their own encryption at rest is
specified here and not built: no such option exists.

In a `CALL_DECIDED` record, `taint` is the taint the decision was made against, not the taint
after the call was forwarded and its response tagged.

The records the gate writes are of five event types: `SESSION_START` (with
`manifest_hashes`), `CALL_DECIDED` (the example above), `DRIFT_DETECTED` (`server`,
`stored_hash`, `current_hash`), `SESSION_CLEAR` (the `clear` command) and `SESSION_END`.
The other event names in the events table of section 6 are not written.

**`upstream_env` in `SESSION_START`.** Implementation status: implemented (3.4, tracked in
[#231](https://github.com/bawbel/gate/issues/231)). `SESSION_START` gains
the member `upstream_env`: an object from server name to the list of variable names the gate
actually passed to that upstream, baseline included, each name once, sorted by Unicode code
point. A name that was not set in the gate's environment, and so not passed, is not listed.
The member holds names and never a value. The names go wherever the audit record goes: the
local JSONL and, when the gate is enrolled, the Hub (13.2). A value goes nowhere. The member
is inside `record minus hash` like every other member, so the hash covers it. A record
written before this change has no `upstream_env`.

GATE-90 ([#345](https://github.com/bawbel/gate/issues/345)) adds `gate_version` to the same
`SESSION_START` record. The two members make one record change.

## 9. AVE records: schema 1.3.0

The gate targets AVE records at schema 1.3.0, published by AVE, a separate project, also
maintained by the founder of Bawbel ([aveproject/ave](https://github.com/aveproject/ave),
`schema/ave-record-1.3.0.schema.json`). The gate does not define or extend the AVE schema.
Record content and the schema belong to AVE; this section states what the gate reads and
where gate-specific policy lives. No module under `src/` reads an AVE record today:
`harden --ave` looks an AVE ID up in the gate's own mitigations map (9.1).

### 9.1 What the gate uses

From the AVE record:

- `ave_id`: the identifier cited in deny responses (`data.ave`, Section 6.2) and accepted
  by `harden --ave`.
- `provenance_vector` (optional in 1.3.0): `entry_class`, `payload_surface`, `escalation`.
  AVE defines `entry_class` as layer tokens (`tool_response`, `tool_schema`,
  `server_card`, `skill_file`, `user_input`, and others) and `escalation` as one of
  `data_to_instruction`, `instruction_to_capability`, `capability_to_identity`. These
  tokens are not the gate's provenance classes (Section 7). A mapping from AVE
  `entry_class` tokens to gate provenance classes is not specified yet (open question,
  Section 12); until it is, the gate does not consume `provenance_vector` at runtime.
- `trifecta_profile` (optional in 1.3.0): `requires` and `amplifies`, each a list of
  `private_data`, `untrusted_content`, `external_comms`. A deployment-applicability
  filter (9.3); the gate does not consume it at runtime.
- `status` (required): `active`, `deprecated`, `merged`, `rejected`, or `draft`. AVE
  requires a consumer to treat any status other than `active` as not active, and not to
  assume the list of values is complete. `harden --ave` does not read AVE records, so it
  does not check `status`. Both entries in the mitigations map name active records
  (2026-11-17). Whether `harden --ave` should refuse an AVE ID whose record is not active
  is not specified yet (open question, Section 12).

Mitigation stanzas are not part of AVE. The gate keeps them in its own mitigations map,
`mitigations/ave-mitigations.json`, validated by `schemas/bawbel-ave-mitigations-v1.json`
and keyed by AVE ID. Each entry carries:

- `manifest_stanza`: a fragment that validates against the `manifestStanza` definition in
  the capability-manifest schema (`#/$defs/manifestStanza`, Section 4.2) and neutralizes
  the class when merged into a deployment's manifests. A stanza contains only mergeable
  keys (`taint_rules`, `integrity_watch`, `approval`); it is not a complete manifest and
  must not be validated against the root schema.
- `review_status` (`unreviewed`, `llm_drafted`, `reviewed`), `reviewed_by`,
  `reviewed_at`, and `rule_ids` (one stable gate rule ID per rule in the stanza, required
  when `reviewed`). Section 11 covers `--allow-unreviewed`.

`bawbel-gate harden --ave AVE-2026-000XX` merges the stanza for that ID. This is the
executable link: the scanner detects the class, the mitigations map supplies the policy,
the gate enforces it, and denials cite the AVE ID back (Section 6.2).

### 9.2 Superseded: the v1.2 migration plan

Earlier revisions of this section specified an AVE schema 1.2 that added
`provenance_vector`, `trifecta_profile`, and `capability_mitigation` to AVE records, a
migration of the 51 records then published, and a PiranhaDB `?schema=` switch. AVE took a
different path. Its schemas from 1.1.0 on carry `provenance_vector` and `trifecta_profile`
as optional fields, and `capability_mitigation` is in none of them. On 2026-11-17 all 89
records in AVE's `dist/ave-records-latest.json` (85 `active`, 4 `rejected`) are schema
1.3.0: 89 carry `provenance_vector`, 77 carry `trifecta_profile`, and none carries
`capability_mitigation`. Relative to 1.1.0, schema 1.3.0 adds `merged_into`,
`rejection_reason`, and the `merged` and `rejected` status values, and changes neither the
`provenance_vector` nor the `trifecta_profile` definition. PiranhaDB is offline.

AVE does publish a schema numbered 1.2.0. It is not the 1.2 this section used to specify.
The gate's vendored `schemas/ave-1.2.json` is a different, smaller schema that shares the
number: its `$id` is `https://schemas.bawbel.io/ave/1.2.json`, and it is the gate's own
earlier draft, not an AVE publication. That file, `SCHEMA_AVE_VERSION_SUPPORTED = "1.2"`
in `_const.py`, `scripts/migrate_ave_v1_2.py`, and the 1.2-shaped test corpus predate this
section and are brought in line by implementation work (#75).

### 9.3 Scoring interaction

`trifecta_profile` does not alter AIVSS v0.8 scores. It is a deployment-applicability
filter, orthogonal to severity. A future AIVSS revision may consume it as an
environmental modifier; out of scope here.

## 10. Limitations

Stated plainly; these go in public docs, not only here.

1. **No user/model path visibility in v1.** `user.direct` provenance is assumed, not
   attested. Full pillar-1 attestation requires LLM-API interposition (v2, Section 12).
2. **Session taint over-approximates.** One web fetch taints the session for
   `web.fetched` until human clear. Taint scoping (7.3) reduces but will not remove this.
3. **The gate trusts the host's routing.** A host that calls upstream servers directly
   bypasses everything. Deployment guidance: upstream server credentials live only in
   the gate's environment, so direct connection fails auth. Each upstream receives the
   baseline and the names its manifest lists in `environment.allow` (3.4), and nothing else.
4. **Approval quality is human quality.** The gate makes the decision point explicit
   and informed; it cannot make it wise.
5. **Covert channels below guard thresholds remain.** Byte caps and secret scanning
   raise attacker cost; they are not information-flow proofs.
6. **Semantic drift diffing has false negatives.** A payload crafted to survive noise
   suppression is conceivable; `diff: hash` mode exists for zero-tolerance resources.
7. **A new session starts without the taint of the last one.** Session state is made when
   the gate starts and is not carried over (11.1). The taint set, `private_touched` and
   `untrusted_seen` live in the memory of one gate process, and the only thing the gate
   reads from the audit log at start is the chain head (8.6). The log keeps the records of
   the earlier session, and no later session reads taint back from them. Something that a
   tool response stored in one session, such as a file, a note or a memory entry, is
   therefore not tainted when a later session starts, and a later session gains taint only
   from what it receives itself. An attack that stores something in one session and uses it
   in the next gets no help from session taint at the start of the second.
   `tests/replay/test_session_starts_clean.py` records this. Whether a workspace should keep
   its taint across sessions is a later design question and is not decided here.

## 11. Deployment and operations

### 11.1 Runtime footprint

Single process, Python >= 3.11, no daemon dependencies. State is per-session and
in-memory; the audit log is the only persistent artifact. Crash recovery: sessions die
with the process; the host reconnects and a new session starts in `VERIFY`. Nothing to
replicate, no HA story required for v1 (stdio deployments are per-workstation;
HTTP deployments run one gate per agent runtime pod).

### 11.2 Latency budget

Decision pipeline is pure computation plus one optional approval wait. Budget:
p95 <= 5 ms added per tool call excluding approval waits, measured by the OTel span.
Secret scanning is the dominant cost; entropy windows run only on outbound string
arguments over 24 chars.

### 11.3 Environment promotion

Manifests are environment-specific files in git:

```
manifests/
  dev/github-mcp.cap.yaml        # wider allow set, approve on writes
  staging/github-mcp.cap.yaml
  prod/github-mcp.cap.yaml       # narrow, integrity-pinned, approve/deny heavy
```

CI gates (GitLab):

```yaml
manifest-lint:
  script:
    - bawbel-gate lint manifests/ --schema capability-manifest/v1
    - bawbel-gate lint manifests/prod --forbid-effect allow --tools-with external_comms
```

The second invocation is the static analyzability payoff from Section 5.1: prod
manifests provably cannot silently egress.

### 11.4 Benign-workload corpus

The approval budget (7.5) is measured against a recorded corpus of ordinary agent
sessions (learning-mode captures, scrubbed). The corpus ships in-repo under
`tests/corpus/` and runs in CI: a policy change that pushes p95 approvals above zero
fails the pipeline. Treat approval regressions like performance regressions.

### 11.5 Operator CLI surface

```
bawbel-gate serve --config gate.yaml
bawbel-gate learn [--duration 7d] | learn report | learn synthesize --out DIR
bawbel-gate verify [SERVER] [--accept]
bawbel-gate lint MANIFEST_DIR [--forbid-effect E --tools-with CAP]
bawbel-gate harden --ave AVE-ID [--manifest FILE] [--allow-unreviewed]
bawbel-gate audit verify FILE | audit tail [--follow]
bawbel-gate clear --session ID --confirm
```

`harden --ave` refuses to merge a stanza whose `review_status` is not `reviewed`; the
operator must pass `--allow-unreviewed` explicitly to proceed with an `llm_drafted` or
`unreviewed` stanza. Merging an unreviewed stanza into a live manifest without human
review is the failure the gate exists to prevent; the default is refusal, not a warning.
The concrete stanza source and `review_status` semantics are in
`BAWBEL_GATE_MITIGATIONS_SPEC.md` Section 3.

`lint` reports a warning with code `W-UNENFORCED` for each declaration of a field the gate
does not enforce (2.2): `subject.binary_integrity`, or an `integrity_watch` entry whose
`kind` is `binary` or `remote_resource`. There is one warning per declaration, and it names
the field and #42. A warning does not change the exit code. A manifest with no such
declaration gets no warning. The warning is removed when the field is enforced.

## 12. Roadmap and open questions

- **v1.1:** taint scoping (7.3), CEF/syslog export (8.5), approve-grant memoization
  across restarts (signed grant cache), Windows service packaging.
- **v1.2:** embedded console and Console API (Section 13); fleet ingest client behind
  a feature flag.
- **hub 1.0:** the team tier (Section 14): multi-gate ingest, fleet console, first
  paid product.
- **v1.3:** bawbel-hub team tier (Section 14): self-hosted fleet collector and console
  for 5-50 gates; first commercial product.
- **v2:** LLM-API interposition for attested `user.direct` / `model.generated`
  provenance; manifest compilation to Cedar for a formally verified evaluator;
  transparency-log anchoring of audit chain heads.
- **Open:** multi-agent delegation (does a subagent inherit the parent's taint set, or
  fork it? current position: inherit, monotone); manifest signing identity for
  manifests that live only in an org's own repository (sigstore keyless vs org PKI);
  whether `learn synthesize` should emit `trifecta` flags at all or always defer to a
  curated server classification DB; how AVE 1.3.0 `provenance_vector.entry_class` tokens
  map to gate provenance classes (Section 9.1); whether `harden --ave` should refuse an AVE
  ID whose record is not `active` (Section 9.1).
- **Proposed:** manifest signing identity for manifests distributed through
  bawbel-registry (bawbel-registry `docs/adr/0002-signing-identity.md`). The registry
  signs one index with sigstore keyless signing from a gated GitHub Actions workflow;
  each entry pins a manifest by SHA-256, so a listed manifest is covered by the index
  signature. Self-hosted and air-gapped registries use a pinned public key instead. How
  gate consumes the index is not yet specified.

## 13. Telemetry and Console API

The console is a projection of state the gate already maintains. No new state stores,
no polling loops against the audit file from a second process, no sync protocol to
invent: the hash-chained audit log is the transport, and everything else is a
serializer over in-memory structures.

Two modes, shipped in this order:

1. **Local (v1.2).** The gate serves the console itself:
   `bawbel-gate serve --console 127.0.0.1:7317`. Browser gets a state snapshot plus a
   live event stream. Zero infrastructure, zero sync.
2. **Fleet (platform, unscheduled).** Each gate pushes audit records to a Bawbel
   ingest endpoint; the platform rebuilds fleet state by replaying them. Event
   sourcing, with integrity properties inherited from the chain.

### 13.1 Console API endpoint contract (local mode)

All endpoints are read-only except approvals. The console can never issue tool calls,
edit manifests, or clear taint; those remain CLI-only (Sections 6.1, 11.5).

**Authentication and binding.** On startup with `--console`, the gate mints a random
bearer token and prints it once, as one line on standard error
(`console: http://127.0.0.1:7317/?t=...`). The line is not written to standard output,
which the host reads as JSON-RPC (Section 3.3). Default
bind is loopback. Binding a non-loopback address without `--console-tls` and a
configured token file is a startup error, not a warning.

**`GET /v1/state`** -> `200 application/json`. Full snapshot for initial render:

```json
{
  "gate": {"version": "1.2.0", "config_sha256": "sha256:...", "started_at": "..."},
  "sessions": [{
    "session_id": "6f1c92e4", "host": "claude-code", "servers": ["github", "fs"],
    "tainted_by": ["tool.response.github", "tool.response.fs"],
    "private_touched": true, "untrusted_seen": true,
    "suspended_servers": [], "started_at": "...", "last_seq": 41205
  }],
  "approvals": [{
    "approval_id": "ap_01H...", "session_id": "6f1c92e4",
    "server": "github", "tool": "create_pull_request",
    "cause": "trifecta_third_leg", "rule_origin_ave": ["AVE-2026-00038"],
    "expires_at": "2026-07-02T09:15:27Z"
  }],
  "servers": [{
    "name": "github", "manifest_sha256": "sha256:77e0...",
    "pin_status": "drift", "trifecta": {"private_data": true,
    "untrusted_content": true, "external_comms": true},
    "grant_counts": {"allow": 6, "approve": 2, "deny_wildcard": true}
  }],
  "audit": {"head_hash": "sha256:90fa...", "records": 41208, "last_verify": "..."}
}
```

**`GET /v1/events?after_seq=N`** -> `text/event-stream`. SSE, one event per audit
record as it is written, `id:` set to `seq`, comment heartbeat every 15 s. SSE over
WebSocket deliberately: records are strictly ordered by `seq`, so reconnection is
`after_seq = last seen id` (browsers do this natively via `Last-Event-ID`), there is
no bidirectional state, and it traverses ordinary proxies. Semantics:

- `after_seq` older than the oldest retained record -> `410 Gone` with body
  `{"earliest_seq": N}`; client re-snapshots via `/v1/state` and resumes.
- `after_seq` at head -> stream stays open and waits. No error.

**`GET /v1/approvals/{id}/args`** -> full argument payload with secret-scan redaction
applied. Local mode only; in fleet mode this endpoint is never relayed centrally
unless the deployment sets an explicit `console.relay_args: true` (default false),
because centralizing argument payloads recreates the sensitive-data copy the
`args_sha256` design avoids.

**`POST /v1/approvals/{id}`** with `{"decision": "grant" | "deny", "note": "..."}`:

- `200` -> decision applied; audit record written with `channel: console`.
- `404` -> unknown or expired (timeout already resolved it to deny).
- `409` -> already decided (terminal and console raced; first writer wins).

This endpoint is the console-channel implementation of the approval gate (7.5); it
replaces nothing and bypasses nothing, it is one more `approval.channel`.

### 13.2 Fleet ingest protocol

Push-only, gate to platform. **No inbound connections to gates, ever.** This is a
hard property, not a default: gates in bank networks must not require listening
sockets reachable from outside the host.

**Transport.** `POST /v1/gates/{gate_id}/records`, mTLS with a per-gate client
certificate, `Content-Type: application/x-ndjson`, body is a batch of audit records
in ascending `seq` per `(gate_id, session_id)`. Batching: flush at 200 records or
2 s, whichever first.

**Cursor and durability.** Records are durable in the local JSONL before any send
(the JSONL is the outbound buffer; there is no second queue). The gate keeps
`~/.bawbel/ingest.cursor` mapping `session_id -> last acked seq`, updated only on
ack. Crash at any point re-sends from the cursor; the dedup key
`(gate_id, session_id, seq)` makes replays harmless.

**Responses.**

| Status | Body | Gate behavior |
|---|---|---|
| `200` | `{"acked": {"6f1c92e4": 41205, ...}}` | advance cursors |
| `409` | `{"error": "chain_mismatch", "reason": "seq_gap", "session": "...", "expected_prev": "sha256:...", "expected_seq": 41206}` | re-send from indicated position; if local chain disagrees, raise `gate.chain.gap` locally and stop shipping that session |
| `422` | `{"error": "schema", "index": 3, "reason": "seq"}` | the batch was refused whole. Quarantine the record, alert, and stop shipping that session (OPEN, see below) |
| `429` | `Retry-After: n` | back off; JSONL keeps buffering, nothing is lost |
| `400` | `{"error": "bad_content_length"}` or `{"error": "incomplete_body"}` | fix the request |
| `408` | `{"error": "request_timeout"}` | resend the batch |
| `411` | `{"error": "length_required"}` | send a `Content-Length`. A chunked body is not accepted |
| `413` | `{"error": "too_large", "max_bytes": 1048576}` | split the batch |

**Chain verification on ingest.** The platform verifies `hash` and `prev` linkage per
session on arrival. A gap or mismatch is not treated as a sync bug: it raises
`gate.chain.gap` (critical, DESIGN.md 8.5) and quarantines the batch. The sync
integrity check and the tamper-evidence control are the same code path by
construction.

**What the Hub accepts.** A batch is accepted whole or refused whole: nothing is stored from a
batch that has one record the Hub cannot place. A record is accepted only as one of these:

| Kind | Condition |
|---|---|
| replay | the Hub already holds that `(gate_id, session, seq)` and the record is identical to the held one. Nothing is stored and no counter moves |
| next | the session is held, `seq` is the held head's `seq` plus one, `prev` is the held head's `hash`, and `hash` recomputes |
| first | the session is not held, `seq` is 1, `prev` is the genesis value, and `hash` recomputes |
| restart | the session is not held, the record is a `SESSION_START`, its `prev` is the `hash` of a record the Hub holds for the same `gate_id` that no held record already follows, its `seq` is that record's `seq` plus one, and `hash` recomputes |

A gate resumes the chain from its audit log on each run, so a second run continues the chain and
the `seq` under a new session id. That is the restart, and the only legitimate way for a `seq` to
jump. A `409` carries one `reason`: `prev` (does not link), `hash` (does not recompute),
`seq_gap` (`seq` is not the next one), `rewrite` (the Hub holds that `seq` with other content) or
`fork` (a restart from a record that is already followed). `acked` is the highest `seq` in the
batch that was verified, either stored now or already held identically. It is not the Hub's head,
so a gate that resends an old prefix is told about that prefix only. A `422` means a record is not
shaped like an audit record: not an object, a `session` that is not a non-empty string, a `seq`
that is not an integer from 1 to 2^63-1, or a `hash` or `prev` that is missing or empty. Nothing
from the record is echoed in the answer.

**The restart rule, in full.** A record is a restart only if every one of these holds, and
otherwise the batch is refused:

1. The Hub does not hold the record's session. A record of a held session is a replay or a
   `next` record, never a restart.
2. The record's event is `SESSION_START`.
3. Its `prev` is the `hash` of a record the Hub holds for the same `gate_id`, in any session of
   that gate, or of a record accepted earlier in the same batch. A record of another gate never
   counts. A `prev` that names no such record is refused with `prev`.
4. That record is not followed: no held record of the gate, and no record accepted earlier in
   the batch, has it as `prev`. A second restart from the same record is refused with `fork`.
5. Its `seq` is that record's `seq` plus one. Any other `seq` is refused with `seq_gap`.
6. Its `hash` recomputes with that `prev`.

When a batch holds several sessions, they are checked in the order of their first record's
`seq`, so a restart is explained by the records before it in the same batch whatever order the
batch lists the sessions in. A first record with the genesis `prev` and a `seq` of 1 is a
`first` record, not a restart: that is how a rotated log starts a new chain. Any other first
record is refused, with `seq_gap` if its `prev` is the genesis value and `prev` otherwise.

`acked` is the highest `seq`, per session, in the batch that was verified. A record that was
stored now and a record the Hub already held identically both count. It is never the Hub's
head: a gate that resends records 1 to 3 of a session the Hub holds to 6 is acked to 3, so its
cursor cannot move past records it did not send.

**Migration.** None is provided for rows that earlier ingest code stored without verifying them
(a record with a `hash` and no `prev`). No such database is known, and nothing repairs one.

**Request limits.** The Hub reads a body only up to a configured size (default 1 MiB, about ten
times a full batch of 200 decision records) and answers a larger `Content-Length` with `413`
before reading any of it. A body has a total deadline (default 10 s). The server runs one thread
per connection, so a client that stalls holds its own thread. Not yet bounded: the time a client
may take to send its headers, the number of threads, and the rate per credential (HUB-R12).

**OPEN.** (1) Whether a refused batch is kept in a quarantine table, which 13.2 above still says
and which nothing implements. (2) What a gate does after a `422`: skipping the bad record would
leave a gap, so the draft says stop shipping that session. (3) Answered: the maintainer accepted the
restart rule as implemented on 2026-11-26, so a restart may name any unfollowed record of the
gate. (4) Whether the default limits are right.

**Retention interaction.** Local JSONL rotation is permitted only past the acked
cursor in fleet mode; in local-only mode, rotation policy is operator-defined and
`/v1/events` signals rotated-away history via `410`.

### 13.3 Manifest synchronization

Opposite direction, and simpler: git is the source of truth (11.3). The platform
either reads the manifest repo directly, or, with no repo access, cross-checks the
manifest digests in the audit records against expected values: `manifest_hashes` on
`SESSION_START` and `manifest_sha256` on `CALL_DECIDED` (4). A `null` `manifest_sha256`
names no manifest, so there is nothing to compare. A gate running a manifest hash that
matches no reviewed commit is flagged as config drift.
No push channel exists for manifests: the platform can observe policy, never change
it. Policy changes travel through MRs like any other change (11.3 CI gates apply).

### 13.4 Non-goals

The Console API does not execute tool calls, does not proxy MCP traffic, does not
mutate manifests or taint state, and does not expose raw secrets (redaction is
applied before any payload leaves the gate process). The fleet platform is an
observer with exactly one write path: none. Approval decisions in fleet mode remain
local to each gate's own console/terminal/webhook channels in v1.2; centralized
approval routing is a platform-era question and is explicitly deferred.

## 14. bawbel-hub: the team tier

The hub is the fleet view for a team of gates: 5 to 50 developers, one console. It is
the first paid tier, and it is deliberately small: the ingest protocol (13.2), the
console views (13.1), and the audit chain already define almost all of it. The hub is
assembly plus identity, not new invention.

### 14.1 Positioning

- **Buyer:** a team lead or security engineer who already runs gates per workstation
  and wants one place to see sessions, denies, drift, and trifecta state across the
  team.
- **Shape:** sensor/console, like EDR, with one deliberate inversion: the hub has NO
  command channel. Gates push evidence up; nothing pushes down. An EDR-style central
  write path into developer machines would itself be a lethal-trifecta component and
  a single point of compromise; the hub's write path into gates is none (13.4 holds).
- **Commercial boundary, stated plainly:** bawbel-gate is and stays Apache-2.0,
  fully functional standalone, including its embedded console. The hub (multi-gate
  ingest, fleet state, team console, posture report) is the paid product. The
  boundary is drawn at "more than one gate", which is honest and easy to explain.

### 14.2 Architecture

```
 10 x bawbel-gate (workstations)          bawbel-hub (one container)
 ┌─────────┐  audit records,   ┌───────────────────────────────────┐
 │ gate #1 │  NDJSON batches   │ ingest (13.2) ─▶ chain verify     │
 │  ...    │ ────mTLS push───▶ │      │                            │
 │ gate #10│                   │      ▼                            │
 └─────────┘                   │ replay ─▶ fleet state (Postgres   │
     ▲                         │            or SQLite)             │
     │ manifests, pins         │      │                            │
 ┌───────────┐                 │      ▼                            │
 │ git repo  │────read-only───▶│ fleet console (console views +    │
 │ manifests/│                 │ per-developer + aggregate)        │
 └───────────┘                 └───────────────────────────────────┘
```

One process, one container, on-prem first: the buyer profile (banks, fintech) will
not ship audit telemetry to a SaaS in v1, and the protocol was designed push-only and
self-hostable for exactly this reason. A hosted hub is a later packaging decision,
not an architectural one.

### 14.3 Identity and enrollment

- Each gate enrolls once: `bawbel-gate enroll --hub https://hub.internal:8443 --token <one-time>`.
  The hub issues a per-gate mTLS client certificate; the certificate CN is the
  `gate_id`. Enrollment tokens are single-use, minted by the hub CLI.
- Attribution is structural: every audit record arrives on an authenticated channel
  bound to one `gate_id`, and chains are verified per `(gate_id, session)`. There is
  no self-reported identity anywhere in the pipeline.
- Developer display names map to `gate_id` in hub config; the hub never needs
  workstation credentials, directory integration, or agents beyond the gate itself.
  (SSO for console viewers is a v1.1 hub concern, not a gate concern.)

**Implementation status: specified, not implemented.** The credential model above (the
per-gate mTLS client certificate here and in the 13.2 transport) is not built. In the
current code, ingest authenticates with the hub's shared admin token, `gate_id` is taken
from the request path, and `hub serve` listens on plain HTTP. Until the per-gate
credential ships, attribution is not structural. Single-use enrollment tokens are
implemented. Tracked in [#49](https://github.com/bawbel/gate/issues/49).

### 14.4 Fleet state and console

Fleet state is a pure replay of verified chains: sessions, taint, trifecta flags,
suspensions, deny/approve/allow counts, drift events, per gate and aggregated. The
console is the existing two views plus a fleet dimension:

- **Fleet posture:** the four posture stats summed, plus per-gate rows (gate, active
  sessions, trifecta-locked sessions, denies last 24 h, drift, manifest hash).
- **Per-developer view:** exactly the embedded console's Console view, filtered to
  one `gate_id`.
- **Posture report:** the one-page CISO artifact (M5) generated fleet-wide.

Approvals remain local to each gate's own channels. The hub displays pending
approvals read-only; it cannot decide them. Centralized approval routing stays
deferred (13.4) because it is a command channel by another name.

### 14.5 Policy consistency

The manifest git repo is the fleet policy source. The hub cross-checks the manifest
digests carried in the audit records (`manifest_hashes` on `SESSION_START`,
`manifest_sha256` on `CALL_DECIDED`, see 4) against the repo's reviewed commits and
flags mismatches as config drift per gate. CI lint invariants (11.3) therefore
hold fleet-wide by construction: if the repo passes
`--forbid-effect allow --tools-with external_comms`, every enrolled gate provably
runs egress-safe policy or shows up flagged.

### 14.6 Non-goals (hub)

No command channel. No approval decisions. No argument payload storage (records carry
`args_sha256`; the hub inherits this). No inbound connections to gates. No agent
deployment/update mechanism: gates are installed and updated by the team's own
tooling, and the hub merely reports version skew.

### 14.7 Sizing and operations

10 developers at realistic agent usage is on the order of 10^4-10^5 audit records per
day: trivial for SQLite, comfortable for years in Postgres. Chain verification is
sequential per session and cheap. The hub is stateless above its database; backup is
`pg_dump` or copying one file. Ships as a single OCI image plus a compose file.

## Appendix A. Compliance mapping

Mapping of gate controls to frameworks in scope for regulated deployments. Wording is
indicative; formal control narratives belong in the deployment's own compliance docs.

| Gate control | PCI DSS v4.0 | ISO/IEC 27001:2022 | NIST |
|---|---|---|---|
| Default-deny capability manifests | 7.2 (least privilege, access by job function) | A.8.2, A.8.3 (privileged access, restriction) | AC-6 (least privilege); AI RMF GOVERN 1.x |
| Trifecta invariant / human approval | 7.2.4 (review of access), 6.4 (change approval analog) | A.8.2 | AC-6(1), IA-x for NHI actions; AI RMF MANAGE 2.x |
| Tool schema / remote resource pinning | 6.3.2 (inventory of bespoke and third-party components), 11.5 (change detection) | A.8.9 (configuration mgmt), A.8.32 (change mgmt) | CM-3, SI-7 (software integrity); SSDF PW.4 |
| Hash-chained audit log | 10.2, 10.3 (audit trail, integrity) | A.8.15 (logging), A.8.16 (monitoring) | AU-2, AU-9 (audit protection) |
| Secret scanning on outbound args | 3.x (protect stored/transmitted account data, supporting) | A.8.24 (crypto key handling, supporting) | SC-8 supporting; SSDF PS.1 |
| SIEM/OTel alert classes | 10.4 (review), 12.10 (incident response inputs) | A.5.25, A.8.16 | IR-4, SI-4 |
| Learning-mode inventory report | 12.5 (inventory of system components, scoping) | A.5.9 (inventory of assets) | CM-8; AI RMF MAP 1.x |

Framework notes: SOC 2 maps through CC6 (logical access) and CC7 (system operations,
change detection) via the same rows; not tabulated separately. The AI RMF references
are to the NIST AI Risk Management Framework function/category level; agent-specific
procurement requirements emerging in 2026 map onto the manifest + signing rows.
