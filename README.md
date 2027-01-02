# bawbel-gate

Runtime enforcement for MCP agents. A deterministic proxy between the agent host and its
MCP servers that enforces capability manifests, session taint, and a non-configurable
rule-of-two trifecta invariant, with a hash-chained audit log.

![Demo of bawbel-gate: an agent and its sub-agent make five tool calls. The gate allows two, denies three, and records each decision in a hash-chained log.](https://raw.githubusercontent.com/bawbel/gate/main/docs/images/gate-demo.gif)

The gate does not read the model's prompts or replies. Every decision is made on structured
JSON-RPC messages: the tool name, the argument values, the manifest, and the session taint.

The gate enforces on the traffic routed through it. It does not confine an agent that has
another route to the same actions: a shell, direct network access, or another MCP
configuration.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/bawbel/gate/blob/main/LICENSE)
[![PyPI](https://img.shields.io/pypi/v/bawbel-gate)](https://pypi.org/project/bawbel-gate/)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://github.com/bawbel/gate/blob/main/pyproject.toml)
[![Status](https://img.shields.io/badge/status-pre--release%20(0.2.0)-orange)](https://github.com/bawbel/gate#status-020-pre-release)
[![CI](https://github.com/bawbel/gate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/bawbel/gate/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/bawbel/gate/badge)](https://scorecard.dev/viewer/?uri=github.com/bawbel/gate)
[![Security Policy](https://img.shields.io/badge/security-policy-blue)](https://github.com/bawbel/gate/blob/main/SECURITY.md)

[Design](https://github.com/bawbel/gate/blob/main/DESIGN.md) · [Architecture](https://github.com/bawbel/gate/blob/main/ARCHITECTURE.md) · [Security](https://github.com/bawbel/gate/blob/main/SECURITY.md) · [Contributing](https://github.com/bawbel/gate/blob/main/CONTRIBUTING.md)

```bash
pipx install bawbel-gate
pipx install bawbel-gate==0.2.0      # exactly this version
uv tool install bawbel-gate          # an alternative to pipx
pip install bawbel-gate              # inside a virtualenv

bawbel-gate serve --config gate.yaml --learn         # observe, enforce nothing
bawbel-gate learn synthesize --out manifests/draft/  # draft manifests
bawbel-gate serve --config gate.yaml                 # enforce
```

`serve` is launched by your MCP client, not run by hand, and the client config must call the
`bawbel-gate` that is on `PATH`: pipx puts it there. Before the first `serve`, write
`gate.yaml` and one manifest per server. [Usage](https://github.com/bawbel/gate#usage) walks through each step and lists
what is not supported yet; [Commands](https://github.com/bawbel/gate#commands) lists every command and option.

If you try it on your own setup, the [first-run report](https://github.com/bawbel/gate/issues/new?template=first-run-report.yml)
form asks which step you reached and how long it took. Nothing is collected beyond what you type into it.

## Status: 0.2.0 (pre-release)

The enforcement core (policy engine, taint tracking, trifecta invariant, audit chain),
integrity pinning, learning mode, and the embedded console are implemented. The bawbel-hub
server is experimental ([docs/HUB.md](https://github.com/bawbel/gate/blob/main/docs/HUB.md)).
Gaps are listed under
[Not yet supported](https://github.com/bawbel/gate#not-yet-supported). Releases are
published to PyPI as `bawbel-gate`. Pre-1.0: interfaces may change between minor versions.

## How it works

```text
                   Agent host: JSON-RPC tools/call
                                 |
                                 v
              +--------------------------------------+
              | Capability manifest                  |  no grant, failed condition
              | DESIGN.md 5.2 steps 1-4: grant       |------ or guard hit ------+
              | match, conditions, argument guards   |                          |
              +--------------------------------------+                          |
                                 |                                              |
                                 v                                              |
              +--------------------------------------+                          |
              | Session taint                        |                          |
              | 5.2 step 5: taint rules, lattice_min |                          |
              +--------------------------------------+                          |
                                 |                                              |
                                 v                                              |
              +--------------------------------------+                          |
              | Trifecta invariant                   |                          |
              | 5.2 step 6: the third leg forces at  |                          |
              | least approve. Not configurable.     |                          |
              +--------------------------------------+                          |
                    |            |             |                                |
                    v            v             v                                v
         +--------------+  +-----------+  +--------------------------------------------+
         | Allow        | y| Approve   |n | Deny                                       |
         | the call     |<-| a person  |->| JSON-RPC error -32031 with the deny reason |
         | reaches the  |  | answers   |  +--------------------------------------------+
         | MCP server   |  +-----------+
         +--------------+
                |
                v
           MCP servers

   Approve: "yes" (y) goes to Allow; "no" or no answer before the timeout (n) goes to Deny.
   Every decision (allow, approve, deny) is appended to the hash-chained audit log.
```

Every `tools/call` passes three checks, in order. The capability manifest check covers
DESIGN.md 5.2 steps 1 to 4: absence of a grant is a deny, and a failed condition or an
argument guard hit is a deny, never a fallthrough to the next grant. Taint rules and the
trifecta invariant can only move an effect down the lattice (`allow` to `approve` to
`deny`), never up, so the manifest's base grants are a static ceiling on what a session
can do. The trifecta step is not configurable: no manifest field, environment variable,
or flag disables it. Every decision is appended to the hash-chained audit log, and no decision uses the model's prompts or replies, only structured JSON-RPC messages.

## The problem

Agent hosts grant flat trust to everything in context. A tool response, a skill
file, and a user message carry equal instruction authority inside the model, because
the model processes one token sequence with no privilege boundary. That is not
fixable at the model layer. bawbel-gate fixes the consequence layer instead: a
deterministic proxy between the agent host and its MCP servers that enforces
per-component capability grants, session taint, and the trifecta invariant on the calls routed through it, regardless of what the model
decides to do.

## Usage

The gate is a stdio MCP server. Your MCP client launches `bawbel-gate serve`; the gate
spawns each upstream MCP server as a stdio subprocess and proxies between them. The
upstream servers' tools reach the client as `{server}__{tool}`.

### Install

From [PyPI](https://pypi.org/project/bawbel-gate/) (Python 3.10 or later). `bawbel-gate` is a command line tool, so
install it with pipx or uv, which keep it in a virtual environment of its own:

```bash
pipx install bawbel-gate
uv tool install bawbel-gate    # an alternative to pipx
pip install bawbel-gate        # inside a virtualenv
bawbel-gate --version
```

`pip install` outside a virtualenv stops with `externally-managed-environment` (PEP 668) on a Python that is marked as
externally managed, such as the system Python of Ubuntu 24.04.

To install exactly this version, use `pipx install bawbel-gate==0.2.0`.

The MCP client config in step 2 starts `bawbel-gate` by name, so the client needs `bawbel-gate` on its `PATH`. pipx and
uv put it in a bin directory of their own; if the tool says that directory is not on `PATH`, run `pipx ensurepath` or
`uv tool update-shell`.

If pipx says `File exists at ~/.local/bin/bawbel-gate`, an earlier `pip install --user` left a launcher there and pipx did not
replace it, so the old command still runs. Remove that file, or run `pip uninstall bawbel-gate`, and then run
`pipx install --force bawbel-gate`.

To check where a release came from before you rely on it, see
[docs/VERIFYING-RELEASES.md](https://github.com/bawbel/gate/blob/main/docs/VERIFYING-RELEASES.md).

The pinning example in step 5 uses `jq`. Install it with your package manager.

The `ops` extra installs the OpenTelemetry exporter:

```bash
pipx install "bawbel-gate[ops]"
export OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4317
```

In this version `serve` does not start the exporter, so installing the extra and setting the
variable sends nothing (see Network behavior). In a measured run with a listener at that
endpoint, `serve` and `serve --learn` opened 0 connections.

Unreleased changes on the `develop` branch:

```bash
pipx install "git+https://github.com/bawbel/gate.git@develop"
```

### Install (development)

```bash
git clone https://github.com/bawbel/gate.git
cd gate
git checkout develop
pip install -e ".[dev]" --break-system-packages
pytest                        # full suite
pre-commit run --all-files    # lint gate
```

### Supported platforms

The [`ci` workflow](https://github.com/bawbel/gate/blob/develop/.github/workflows/ci.yml) runs the Linux test jobs on every pull request, and the macOS and Windows jobs on every push to `develop` and `main` and on a pull request that has the label `full-matrix`. A platform is listed as supported only while its job in that workflow passes. "Supported" here means the test suite passes there in CI.

| Platform | Python | CI job | Status |
|---|---|---|---|
| Linux | 3.10 | `test (py3.10, ubuntu-latest)` | supported |
| Linux | 3.11 | `test (py3.11, ubuntu-latest)` | supported |
| Linux | 3.12 | `test (py3.12, ubuntu-latest)` | supported |
| macOS | 3.12 | `test (py3.12, macos-latest)` | supported |
| Windows | 3.12 | `test (py3.12, windows-latest)` | supported (the test suite passes in CI on every run). Not yet tried under an MCP client on Windows; a [first-run report](https://github.com/bawbel/gate/issues/new?template=first-run-report.yml) helps |

Combinations that are not in the table (macOS and Windows on 3.10 and 3.11) are not tested. To compare the
table with a run:

```bash
gh run view <run-id> --repo bawbel/gate --json jobs --jq '.jobs[] | [.name, .conclusion] | @tsv'
```

### 1. Write gate.yaml

```yaml
schema: bawbel/gate-config/v1    # exact string, required
# absolute path; the directory must already exist
audit_log: /home/you/.bawbel/gate.audit.jsonl
approval:
  channel: terminal          # see "Approvals" in step 6
  timeout_seconds: 120       # 5 to 3600
  on_timeout: deny           # the only accepted value
servers:
  - name: github             # tools reach the client as github__<tool>
    command: github-mcp
    args: []
    manifest: manifests/github-mcp.cap.yaml
  - name: filesystem
    command: fs-mcp
    args: ["--root", "/work"]
    manifest: manifests/fs-mcp.cap.yaml
```

- `manifest` paths resolve relative to the directory that contains `gate.yaml`. Every
  server needs a manifest file, in learning mode too (step 3).
- `audit_log` resolves relative to the gate process's working directory, which the MCP
  client chooses. Use an absolute path. Default: `gate.audit.jsonl`.
- Server names must be unique. At least one server is required.
- Upstream servers do not inherit the gate's environment. Each one starts with a short
  baseline (`PATH`, `HOME`, `LANG`, `LC_ALL` and `TMPDIR` on POSIX; `PATH`, `PATHEXT`,
  `SYSTEMROOT`, `COMSPEC`, `TEMP`, `TMP`, `APPDATA`, `LOCALAPPDATA`, `USERPROFILE`,
  `HOMEDRIVE`, `HOMEPATH`, `SYSTEMDRIVE`, `PROCESSOR_ARCHITECTURE` and `USERNAME` on
  Windows) plus the variables its manifest names under `environment.allow`. Put the
  credentials in the gate's environment (the `env` block of the gate's client entry, step 2),
  remove them from the upstream entries, and list in each manifest only the names that
  upstream needs:

  ```yaml
  environment:
    allow: [GITHUB_TOKEN]
  ```

  A name that is not set in the gate's environment is not passed, and the gate writes one
  stderr line for it that names the server and the variable. It never prints a value. The
  manifest holds names and no value, there is no wildcard, and there is no option to inherit
  everything. An `environment` member that is not an object whose only member is `allow`, a
  list of variable names, is refused when the manifest loads: the message names the field,
  `environment` or `environment.allow`, and the expected type, never the value, and `serve`
  exits 1.
  **Upgrading from a version that passed the whole environment:** add `environment.allow` to
  each manifest. Until you do, the upstream starts without its credentials and may fail its
  handshake or exit, in which case the gate suspends it. When an upstream that was started, and
  whose manifest has no `environment` member, fails its handshake or ends before it has
  answered `tools/list`, the gate writes one stderr line that says it
  started with the baseline only and names `environment.allow`. There is no setting that
  restores the old behaviour. The names each upstream was started with are written to the
  `SESSION_START` record as `upstream_env`, and `bawbel-gate posture` reports them. No value
  is written to the audit log, to stderr or to the posture report.

  Proxy and certificate variables (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`,
  and `NODE_EXTRA_CA_CERTS`) are not in the baseline. An upstream that needs a company proxy or
  a private certificate authority therefore starts and completes its handshake, then fails on
  its first network call; the stderr line pointing to `environment.allow` is written only when
  a handshake fails, so it does not appear. List the names that upstream needs under
  `environment.allow`.

### 2. Point your MCP client at the gate

Replace the upstream server entries in the client config with one entry for the gate:

```json
{
  "mcpServers": {
    "bawbel-gate": {
      "command": "bawbel-gate",
      "args": ["serve", "--config", "/home/you/.bawbel/gate.yaml"],
      "env": {"GITHUB_TOKEN": "<token>"}
    }
  }
}
```

Remove the direct entries for the upstream servers. A host that can reach a server
directly bypasses the gate (DESIGN.md 10, item 3).

### 3. Learn: record what the agent does

Learning mode forwards every call, enforces nothing, and still writes the audit chain.

It loads each server's manifest at startup. For a server that has no manifest yet, point
`gate.yaml` at a deny-all placeholder. Learning mode does not enforce it, but it builds the
upstream's environment from it as enforcement does (step 1), so list the variables the server
needs under `environment.allow`:

```yaml
schema: bawbel/capability-manifest/v1
subject: {kind: mcp-server, name: github-mcp}
provenance_class: tool.response.github
instruction_authority: none
trifecta: {private_data: true, untrusted_content: true, external_comms: true}
grants:
  tools:
    - name: "*"
      effect: deny
environment:
  allow: [GITHUB_TOKEN]
```

Observations are appended to `learn.observations.jsonl` in the gate process's working
directory when the session ends. `serve` has no option to move that file, so start the
gate from a known directory (`serve -c` is short for `serve --config`):

```json
{
  "mcpServers": {
    "bawbel-gate": {
      "command": "sh",
      "args": [
        "-c",
        "cd /home/you/.bawbel && exec bawbel-gate serve -c gate.yaml --learn"
      ]
    }
  }
}
```

The observations file holds, for each argument, its path, its type, a length bucket and a
character class, and no argument text. A name below the top level is recorded as `*`, and a
top-level name that is not an identifier as `<key>`. `serve --learn --keep-argument-values`
also keeps the first 32 characters of each string value, in clear text: it prints a warning,
opens the file without following a symbolic link, sets mode 0600 on POSIX systems (Windows
ignores it) and writes a header record that says the file holds argument text. Treat a file
written with that flag as sensitive and delete it after synthesis. A file written by an
earlier version still holds argument text: `serve --learn`, `learn report` and `learn
synthesize` name the file by its exact path and the command that deletes it. They never
rewrite or delete it, and `serve --learn` only appends to it. Run that command to remove the
text.

### 4. Review and synthesize draft manifests

```bash
cd /home/you/.bawbel
bawbel-gate learn report                             # tools and argument shapes
bawbel-gate learn synthesize --out manifests/draft/  # a draft per server
```

`synthesize` overwrites an existing `<server>.cap.yaml` in the output directory. Write to a
separate directory, review each draft, then copy it to the path `gate.yaml` names. Note that `lint` also checks `manifests/draft/`
when you run it on `manifests/`: it reports the drafts that do not pass.

What a draft contains, and what to review:

| Draft content | Review |
|---|---|
| `allow` for a tool whose name has a read word (`get`, `list`, `read`, `search`, `find`, `fetch`, `view`, `show`, `describe`, `count`) and no word for a change; `approve` for every other tool, with a comment above the grant that says why (DESIGN.md 7.5) | Check each `allow`: the rule reads the name, and a tool with a read name can still change things. Remove grants the agent should not have |
| A `pattern` of `EDIT-ME-NO-VALUE-MATCHES` for each string argument, with a comment that names the observed shape | Replace each placeholder with the values the argument may take. Only the placeholder text itself matches it |
| Wildcard `"*": deny` as the last grant | Keep it |
| No `environment` member. A draft never has one, and the banner and the notes say so | Copy `environment.allow` from the manifest the draft replaces. Without it the server starts with the baseline only (step 1) |
| All three `trifecta` flags `true` | Set each flag to what the server actually does |
| Taint rule: once this server has responded, its tools need `approve` while `external_comms` is true | Keep or tighten; no rule can loosen step 6 |
| Argument guard: outbound secret scan, 64 KiB byte cap | Keep |
| `integrity_watch: tool_schema, on_drift: suspend` | Pin the schema in step 5 |

Minimal hand-written manifest (DESIGN.md 4.1 has the annotated version):

```yaml
schema: bawbel/capability-manifest/v1
subject:
  kind: mcp-server
  name: github-mcp
provenance_class: tool.response.github
instruction_authority: none
trifecta:
  private_data: true
  untrusted_content: true
  external_comms: true
grants:
  tools:
    - name: get_issue
      effect: allow
    - name: create_pull_request
      effect: allow
      conditions:
        args.base_repo: {pattern: "myorg/*"}
    - name: "*"
      effect: deny
```

### 5. Lint, pin, and harden

Lint is a static check. It runs in CI without starting any server:

```bash
bawbel-gate lint manifests/
bawbel-gate lint manifests/prod \
  --forbid-effect allow --tools-with external_comms
```

The second command fails if any manifest that declares `external_comms: true` contains an
`allow` grant, so no tool on an egress-capable server can run without an approval. `lint`
reads `*.yaml` files recursively; other extensions are skipped.

Pin each server's tool schema after reviewing its tool descriptions. `verify` takes the
`result.tools` array of the server's `tools/list` response:

```bash
{
  jq -nc '{jsonrpc: "2.0", id: 1, method: "initialize",
           params: {protocolVersion: "2025-06-18", capabilities: {},
                    clientInfo: {name: "pin", version: "0"}}}'
  jq -nc '{jsonrpc: "2.0", method: "notifications/initialized"}'
  jq -nc '{jsonrpc: "2.0", id: 2, method: "tools/list"}'
} | github-mcp \
  | jq -c 'select(.id == 2) | .result.tools' > github-tools.json

# compare with the stored pin
bawbel-gate verify github-tools.json manifests/github-mcp.cap.yaml
# write the pin
bawbel-gate verify github-tools.json manifests/github-mcp.cap.yaml --accept
```

`--accept` stores the hash in the manifest's `subject.tool_schema_integrity` field and rewrites the
YAML file. Comments are not preserved. In enforcement mode, a pinned server whose live
`tools/list` hashes differently is suspended at session start: its tools are withheld and
calls to it are denied with `drift:suspended`.

Tool schemas are hashed at review time (`bawbel-gate verify`). On each session
start the gate re-hashes and compares. Any mutation (a poisoned description, an
injected tool, a rug-pull) is detected as drift. The server is suspended and all its
tools withheld until the operator reviews the changed tool definitions and runs
`bawbel-gate verify --accept`, which stores the new hash. `verify` reports the stored
and current hashes; it does not produce a diff.

A grant other than `*` whose name is the name of no tool gets one line on standard error,
from `verify` for the tools file it is given and from `serve` after `tools/list` (with or
without `--learn`), for example:

```text
bawbel-gate: warning: manifest "github-mcp.cap.yaml": rule "delete_issue_typo" matches no tool in "github-tools.json"
```

A misspelled name is the usual cause: the call that the rule was meant for is decided by the
`*` grant. The line changes no decision, no audit record, no standard output and no exit status
of `verify`. It is written for at most 20 rules of a server, and then one line gives the number
that are not shown. The gate compares the grants with the one `tools/list` answer that it read;
a server that gave no tool list, or is suspended, gets no such line.

Merge an AVE record's mitigation stanza into a manifest:

```bash
# print the diff only
bawbel-gate harden --ave AVE-2026-00041 \
  --manifest manifests/github-mcp.cap.yaml
# apply it
bawbel-gate harden --ave AVE-2026-00041 \
  --manifest manifests/github-mcp.cap.yaml --write
```

`harden` reads the mitigations file that is packaged with `bawbel-gate`, from any directory.
`--mitigations PATH` reads another file. Stanzas whose `review_status` is not `reviewed` are
refused unless `--allow-unreviewed` is passed.

### 6. Enforce

Remove `--learn` from the client args. In each session:

1. Each pinned server's `tools/list` is hashed and compared to its pin. Drift suspends the
   server.
2. `tools/list` returns `{server}__{tool}` names, without tools whose grant resolves to
   `deny`.
3. Each `tools/call` runs the pipeline in [How it works](https://github.com/bawbel/gate#how-it-works). An allowed call is
   forwarded. A denied call is not forwarded and returns:

   ```json
   {
     "jsonrpc": "2.0",
     "id": 7,
     "error": {
       "code": -32031,
       "message": "bawbel-gate: denied",
       "data": {"reason": "condition_failed", "ave": []}
     }
   }
   ```

   `data.reason` is one of the [deny reasons](https://github.com/bawbel/gate#deny-reasons), except that a deny produced
   by a `deny` grant or a taint rule currently carries `resolved`. `data.ave` is always
   empty in the current code.
4. Every decision is appended to `audit_log`. The chain head is printed on stderr when the
   session ends.

An upstream that fails does not end the gate, and the other servers keep working. A server
whose command cannot be found, that exits, that closes one of its pipes, that writes output that
is not text, that writes a message nested too deeply or with a number with too many digits to
read, or whose `tools/list` result has no list of tools is suspended, and the gate writes one
stderr line that names the server and what happened. A call to it is denied with the reason
`upstream_unavailable`. If the server fails while the gate waits for the answer to a call, the host
gets an error for that call with the same reason and the message `bawbel-gate: upstream
unavailable; the call may have reached the server`. The record of that call stays as it was
written, and no second record is written. The gate does not start a failed server again: restart
the gate. The `tools/list` the host received at the start does not change during the session. A lone surrogate
(`\ud800`) in a string of an answer is valid JSON and is not text: the gate passes it to the host
as the escape it was and does not suspend the server, except in a `tools/list` that it has to hash
for a pin, where the server is suspended.

#### Approvals

The terminal channel asks only when stdin is a terminal. It then writes the approval prompt (tool,
arguments, reason, taint classes, timeout) to stderr and reads the answer from stdin: `y` or `yes`
grants, anything else denies (`approval_denied`), and no answer within `approval.timeout_seconds`
denies (`approval_timeout`). A string argument that the secret scan
flags is shown as `<redacted:secret>`. Every other value is shown in full: a short password,
a hexadecimal token, numbers and dictionary keys (the secret scan does not look at numbers
or keys). When an MCP client
launches the gate, stdin is the client's JSON-RPC stream and not a terminal. The gate then asks
nobody and reads nothing from stdin as an answer: it writes one line to stderr, denies the call at
once, answers the client with the deny error whose reason is `approval_unavailable`, and records
that reason in the audit log. The client's other messages are answered as usual. In a
client-launched deployment, every `approve` effect resolves to `deny`. `serve` refuses the `webhook` and `slack` channels when it loads `gate.yaml`: it writes
`bawbel-gate: config error: approval.channel 'slack' is not implemented; 'terminal' is the
only channel available` to stderr and exits 1. A `webhook_url` with the terminal channel is
not used, and `serve` warns on stderr. The console approval endpoint is not connected to the
proxy.

### 7. Audit and operate

```bash
bawbel-gate audit verify /home/you/.bawbel/gate.audit.jsonl
bawbel-gate audit tail /home/you/.bawbel/gate.audit.jsonl -n 50 --follow
bawbel-gate posture --audit-log /home/you/.bawbel/gate.audit.jsonl
```

`audit verify` exits 0 with `ok: N records, chain intact`, or exits 1 with the first broken
link on stderr. `posture` and `clear` default to `bawbel-audit.jsonl`, not to the gate's
`audit_log`; pass `--audit-log`.

Append-only JSONL. Every record carries `hash = sha256(canonical(record) || prev)`.
The chain is verified on demand (`bawbel-gate audit verify`). In the audit log, argument payloads are hashed and not stored (`args_sha256` is the SHA-256
of the canonical JSON of the arguments, with no salt, so a guess at the arguments can be
confirmed by hashing it). The forensic record is local and
tamper-evident against changes to single records. Catching removed final records or a full
rewrite needs a head recorded elsewhere: see
[Verifying a log you did not write](https://github.com/bawbel/gate#verifying-a-log-you-did-not-write).
`serve` does not start the OTel exporter in this version, so it sends no span.

#### Verifying a log you did not write

`audit verify` needs the chain file and nothing else: no gate config, no manifests, and no
access to the host that wrote the log. Anyone with a copy can replay it. From the file alone
it detects an edited, deleted, inserted, or reordered record, and a record cut off mid-line.
It does not detect records removed from the end of the file, or a log rewritten from any
record onward with every later hash recomputed, because the chain uses no key. Both change
the head, which is the `hash` of the last record. An emptied log also passes: a file with
zero bytes, or only blank lines, prints `ok: 0 records, chain intact`. A path that does not
exist is an error from the command, not a pass. Record the head somewhere the party who can
write the log cannot rewrite, and compare against it. Record the record count with it, since
an emptied log is shown only by the head or the count. [SECURITY.md](https://github.com/bawbel/gate/blob/main/SECURITY.md#limits-of-the-audit-chain)
lists what the chain does not show.

[`tests/fixtures/audit-tamper`](https://github.com/bawbel/gate/tree/main/tests/fixtures/audit-tamper)
holds a valid log and seven altered copies, with the result `audit verify` gives for each.
It reports three of the seven and passes four: records cut off the end, an emptied file, a
rewritten log, and an older copy put back.

`audit verify` prints the record count and the file name, not the head. Read the head from
the log with `audit tail`:

```bash
bawbel-gate audit tail gate.audit.jsonl -n 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["hash"])'
```

The gate also prints the head on stderr when a session ends. Either of these keeps a copy
outside the log:

- A git note in a repository the gate host cannot rewrite:
  `git notes --ref=gate-audit add -m "gate.audit.jsonl <head>" HEAD`, then
  `git push origin refs/notes/gate-audit`. Protect that ref against force pushes.
- A daily commit of `<date> <head>` to a file in a separate repository, with force pushes
  disabled on its branch.

To check a log later, verify it, then confirm the anchored head is still one of its records.
The log may have grown since, so the anchored head need not be the last record:

```bash
bawbel-gate audit verify gate.audit.jsonl
grep -Fc '"hash":"<head>"' gate.audit.jsonl    # 1 if the anchored record is present
```

A count of 0 means the file was cut before that record or rewritten.
[`tests/test_audit_third_party_verify.py`](https://github.com/bawbel/gate/blob/main/tests/test_audit_third_party_verify.py)
runs each of these steps.

A count of 1 covers only the log up to that record. Records written after the anchored one
can be rewritten with every later hash recomputed, and `audit verify` still passes and the
older head still matches. Only a head recorded after those records covers them, so record
the head again as the log grows. Compare the count that `audit verify` prints with the one
you recorded.

`bawbel-gate clear --session ID --confirm --audit-log FILE` appends a `SESSION_CLEAR`
record. It does not signal a running gate. Taint lives in the gate process and ends with
the session, which ends when the client disconnects.

`serve --console 127.0.0.1:7317` starts the read-only console on loopback (see
[Embedded console](https://github.com/bawbel/gate#8-embedded-console)).

### 8. Embedded console

`bawbel-gate serve --console 127.0.0.1:7317` starts a loopback HTTP server. A
random bearer token is printed once at startup, as one line on standard error:
`console: http://127.0.0.1:7317/?t=<token>`. The line is not written to standard output,
which carries the JSON-RPC messages to the host. Endpoints:

| Endpoint | Method | Description |
|---|---|---|
| `/v1/state` | GET | Full snapshot: sessions, servers, pending approvals, audit head |
| `/v1/events` | GET | SSE stream of audit records as they are written |
| `/v1/approvals/{id}` | POST | Console approval channel (the first answer to arrive wins). Not yet connected to the proxy; see [Approvals](https://github.com/bawbel/gate#approvals) |
| `/` | GET | Embedded UI bundle |

The console is read-only except for the approval endpoint. No endpoint can issue
tool calls, edit manifests, or clear taint; those remain CLI-only.

`/v1/state` reflects live session taint and per-server manifest state as the gate
runs:

![bawbel-gate serve --console startup and a live /v1/state snapshot showing session taint, server trifecta flags, and audit head](https://raw.githubusercontent.com/bawbel/gate/main/docs/images/console.png)

### Known limits

What the gate does today. Each item was checked by a command or a test, listed in the pull
request that added this section.

- The gate enforces on the traffic routed through it. It does not confine an agent that has
  another route to the same actions: a shell, direct network access, or another MCP
  configuration.
- The audit record of a call is written before the call is forwarded, and a call whose record
  cannot be written is denied with `audit_unavailable`. The record of an allowed call says the
  gate decided to forward it. It does not say that the server received the call or that the
  call succeeded, because the log holds no record of the outcome. The writer does not call
  `fsync`. A write that fails halfway is removed, so the file holds only complete records. If it
  cannot be removed, the gate writes no further record until it is restarted, and every call it
  would forward is denied. A file that ends in a partial line when the gate starts is not
  repaired and is not appended to: the gate starts no session and exits with status 1. A gate
  that is running when another process leaves a partial line denies every call it would forward,
  until a person cuts the incomplete bytes off.
- Two gates, or a gate and `bawbel-gate clear`, can write one `audit_log`. Each append takes an
  exclusive lock on `<audit_log>.lock`, waits for it for at most 2 seconds, reads the last record
  of the log again and writes after it. If the lock is not free in time, the call is denied with
  `audit_unavailable` and the gate goes on; at the start, the gate starts no session and exits with
  status 1. The log and its lock file must be on a local disk of the machine that runs the gates:
  network file systems, folders that a sync client copies and gates on different machines are not
  supported, and the gate does not detect them. Every gate that writes one log must be this
  version: a gate from before takes no lock and can still fork the chain. A log that two gates
  share cannot be sent to the Hub yet, because the Hub reader refuses the gaps in `seq` that two
  sessions in one log leave.
- A log that does not end with `SESSION_END` means that the gate was stopped from outside or
  failed: nothing in the log says which. The end of input, `SIGINT` and `SIGTERM` write
  `SESSION_END` and exit with status 0. `SIGKILL` and `SIGHUP` end the gate without it, and so does
  `terminate()` on Windows, which runs no code of the process. After the first `SIGTERM` the gate
  has 5 seconds, and 2 more for each upstream server, to finish, and then exits with status 1.
- The gate sets no time limit on an upstream. A server that reads a call and never answers holds
  the gate: in a check with a stand-in server that sleeps, a call to another server sent after it
  was not answered after 8 seconds.
- `audit verify` accepts a gap in `seq`: records numbered 1, 2 and 8 verify as an intact chain.
- A new session starts without the taint of the last one. Taint lives in the memory of one gate
  process, and at start the gate reads only the chain head from the audit log. Something that a
  tool response stored in one session (a file, a note, a memory entry) is not tainted when a later
  session starts. `tests/replay/test_session_starts_clean.py` records this (DESIGN.md 10).
- A tool description that changes during a session is not re-checked. The gate takes each
  server's `tools/list` once, at session start, answers every later `tools/list` from that
  list, and writes no `DRIFT_DETECTED` record for a change during a session.
- Event types the gate writes: `SESSION_START`, `CALL_DECIDED`, `DRIFT_DETECTED`,
  `SESSION_END`, `SESSION_CLEAR`.
- Event types named in the code and never written: `TOOL_LIST`, `CALL_RECEIVED`,
  `RESPONSE_RECEIVED`, `APPROVAL_GRANTED`, `APPROVAL_DENIED`, `APPROVAL_TIMEOUT`.
- `posture` shows 0 for approval timeouts and chain gaps whatever the log holds, because it
  counts them from event types the gate does not write. A call that times out is a
  `CALL_DECIDED` record with the reason `approval_timeout`, which `posture` does not count. A call
  denied with `approval_unavailable` is counted: `posture` shows it as `approval unavailable`. A
  denied or timed-out approval is recorded as a deny, so it is not counted as a trifecta trip.
- On a terminal, the first line typed after an approval has timed out is lost: the gate does not
  answer it. In a check on a pseudo-terminal, three requests sent after the timeout got two
  answers.
- An upstream server receives the baseline and the names its manifest lists under
  `environment.allow`, and no other variable of the gate's environment (step 1).
- The gate does not sandbox the servers it starts: each runs as a child process with the gate's files and
  network. Only its environment is limited (step 1).
- The gate governs tool calls. A server's startup code runs with the user's rights and is not
  sandboxed: scan and review a server before you add it to `gate.yaml`, or run it isolated.
- The gate advertises MCP 2025-06-18 and reads and writes newline-delimited JSON-RPC on standard
  input and output, and no other framing. A client whose first line is the HTTP/2 connection
  preface (`PRI * HTTP/2.0`) gets exit status 1, and the last stderr line says it needs MCP over
  HTTP/2. A server that answers `initialize` with `-32022` is suspended with a line that names
  the versions it lists: the gate does not retry with another version.
- Argument text: the audit log holds the unsalted hash only, the approval prompt shows values
  (see Approvals), and `serve` starts no OTel exporter.

### Not yet supported

- MCP methods other than `initialize`, `tools/list`, and `tools/call`. They return
  `-32601`, and the gate advertises only the `tools` capability, so resources and prompts
  are not reachable through the gate (DESIGN.md 3.3).
- Transports other than stdio, on either side of the gate.
- Error responses for malformed JSON-RPC from the client. A line that is not JSON is
  dropped with a stderr warning: no response, no audit record.
- Fleet ingest from gates to bawbel-hub. Gates do not send records yet, and the hub has
  no per-gate identity or TLS. See [docs/HUB.md](https://github.com/bawbel/gate/blob/main/docs/HUB.md).
- bawbel-hub (fleet manager) is experimental, gates do not push to it yet, and it has no per-gate identity or TLS: see [docs/HUB.md](https://github.com/bawbel/gate/blob/main/docs/HUB.md).

## Commands

Every command takes `--help`. `bawbel-gate --version` prints the installed version.

| Command | What it does | Arguments and options | Notes |
|---|---|---|---|
| `serve` | Runs the proxy on stdio. Launched by the MCP client | `--config`, `-c PATH` (required); `--learn`; `--keep-argument-values` (with `--learn`); `--console HOST:PORT` (env `BAWBEL_CONSOLE_ADDR`) | Enforces unless `--learn`. `--console HOST` without a port uses 7317. Exits when the client closes stdin |
| `learn report` | Prints tools called per server, call counts, and the type, length bucket and character class of each argument | `--obs PATH` (default `learn.observations.jsonl`) | Reads the file learning mode wrote |
| `learn synthesize` | Writes one draft manifest per observed server | `--out DIR` (required); `--obs PATH` (default `learn.observations.jsonl`) | Overwrites `<server>.cap.yaml` in `DIR`. Output is a draft, not policy |
| `lint MANIFEST_DIR` | Validates every `*.yaml` under `MANIFEST_DIR` against the capability manifest schema | `--forbid-effect EFFECT`; `--tools-with FLAG`; `--schema` (accepted, no effect) | `--forbid-effect` fails on any `EFFECT` grant; `--tools-with` limits that to manifests whose `trifecta.FLAG` is true. Exit 1 on any failure. Also prints a `W-UNENFORCED` warning for each `subject.binary_integrity` and each `integrity_watch` entry of kind `binary` or `remote_resource`: the schema accepts them and the gate does not enforce them (#42). A warning does not change the exit code |
| `verify TOOLS_JSON MANIFEST` | Compares a `tools/list` result against the manifest's `subject.tool_schema_integrity` pin | `--accept` | No pin: prints the hash, exit 0. Drift: exit 1 unless `--accept`. A top-level pin: exit 1, and `--accept` moves it under `subject`. `--accept` rewrites the manifest without comments |
| `harden` | Merges an AVE record's `capability_mitigation` stanza into a manifest | `--ave AVE_ID` (required); `--manifest FILE`; `--write`; `--allow-unreviewed`; `--mitigations PATH` (default: the file packaged with `bawbel-gate`) | Prints the diff. Writes only with `--write`. Refuses unreviewed stanzas by default |
| `audit verify FILE` | Replays the hash chain | none | Exit 0: `ok: N records, chain intact`. Exit 1: first broken link on stderr |
| `audit tail FILE` | Prints the last audit records as JSONL | `-n`, `--lines N` (default 20); `-f`, `--follow` | |
| `posture` | Prints an agent risk posture report from an audit log | `--audit-log PATH` (default `bawbel-audit.jsonl`, env `BAWBEL_AUDIT_LOG`); `--json` | |
| `clear` | Appends a `SESSION_CLEAR` audit record for a session | `--session ID` (required); `--confirm` (required); `--audit-log PATH` (default `bawbel-audit.jsonl`) | Does not reach a running gate |
| `enroll` | Redeems a single-use enrollment token at a bawbel-hub | `--hub URL` (required); `--token TOKEN` (required) | Prints the assigned `gate_id`. The gate stores nothing, and the hub does not check that id on ingest |
| `hub serve` | Runs the bawbel-hub ingest service and fleet console | `--db PATH` (default `bawbel-hub.db`, env `BAWBEL_HUB_DB`); `--host` (default `127.0.0.1`, env `BAWBEL_HUB_HOST`); `--port` (default 8443, env `BAWBEL_HUB_PORT`) | Prints the admin token at startup |
| `hub token new` | Mints a single-use enrollment token | `--db PATH` (default `bawbel-hub.db`, env `BAWBEL_HUB_DB`) | Pass the token to `enroll --token` |

## Deny reasons

The reasons the code sets in `data.reason` on a deny. Each deny carries exactly one:

| Reason | Cause |
|---|---|
| `no_grant` | No grant matched the tool name, or the name is not `{server}__{tool}` |
| `resolved` | The matched grant's effect is `deny` (including the `"*"` wildcard), or a taint rule lowered the effect to `deny` |
| `condition_failed` | A matched grant's condition was not satisfied |
| `guard:secret_scan` | An argument contained a secret pattern |
| `guard:byte_cap` | An argument exceeded the outbound byte cap |
| `approval_denied` | The operator answered at a terminal and did not grant |
| `approval_timeout` | No approval answer at a terminal within `approval.timeout_seconds` |
| `approval_unavailable` | The call needs an approval and stdin is not a terminal (a pipe, a file, or the messages of an MCP client). Nobody was asked and nothing was read from stdin (see [Approvals](https://github.com/bawbel/gate#approvals)) |
| `drift:suspended` | The server is suspended after tool-schema drift, or the `{server}` prefix names no configured server |
| `upstream_unavailable` | The server is suspended because it failed: its command was not found, it exited, it closed a pipe, it wrote output that is not text, or it wrote a message too deeply nested or with a number too long to read. The call that was in flight when it failed gets this reason with a message that says the call may have reached the server |
| `audit_unavailable` | The gate could not write the audit record of a call it would have forwarded, so it did not forward it. Learning mode does the same. After a failed write that could not be removed, every such call gets it until the gate is restarted |
| `invalid_params` | A `tools/call` the gate cannot decide: its `params` are not an object, its `name` is not a string, its `arguments` are present and not an object, a string in the name or the arguments is not text (a lone surrogate), or, in enforcement, the arguments are nested too deeply for the argument guard to walk. The host gets the code `-32602`, not `-32031`. Nothing is forwarded, and the denial is recorded. Learning mode answers the same way. A `tools/call` with no `id` cannot be answered: it is dropped with a stderr warning and recorded with this reason |

If the audit record of a call that the gate denies cannot be written, the denial keeps its own
reason, nothing is forwarded, and the gate writes one line to stderr. That denial is not
recorded.

`trifecta_third_leg` is the reason on an `approve` decision, not on a deny. If that
approval is denied, times out or cannot be asked, the deny carries `approval_denied`,
`approval_timeout` or `approval_unavailable`. A request line that is not valid JSON is dropped with a stderr
warning naming `parse_error`; no deny is sent. So is a line that is not UTF-8, is nested too
deeply to read or holds a number with too many digits, and a message that is not a JSON object:
each is dropped with a stderr warning that says which, and the session goes on.

## Alertable events

DESIGN.md 8.5 defines six event classes. The gate sends an event as an OTel span only
when an OTel tracer is configured (`ops` extra); otherwise sending is a no-op. `serve` configures no tracer in this version, so it sends no
event. The audit log records the underlying decisions either way.

| Event | Default severity | Meaning | Emitted today |
|---|---|---|---|
| `gate.drift.detected` | high | Supply-chain mutation post-review | `DRIFT_DETECTED` in the audit log at session start; no span |
| `gate.trifecta.trip` | medium | Injection precondition reached | no |
| `gate.deny.burst` | medium | Agent probing outside granted surface | no |
| `gate.secretscan.hit` | high | Exfiltration attempt via arguments | no |
| `gate.approval.timeout` | low | Unattended agent hit a human gate | no |
| `gate.chain.gap` | critical | Audit log tamper indicator | no; the hub returns HTTP 409 |

## Network behavior

This is what the gate's own code does on the network at this version. It is read from
`src/` and held in place by `tests/test_network_surface.py`, which fails when a module that
can reach the network appears and this section does not change with it. It covers the gate's
code, not its dependencies, and not the upstream MCP servers.

| Command | Network use |
|---|---|
| `bawbel-gate enroll --hub URL --token TOKEN` | One outbound HTTP POST to `URL/v1/enroll`, carrying the single-use token, with a 10 second timeout. The URL is the one you pass. This is the only outbound connection the gate's code makes. |
| `bawbel-gate serve --console HOST:PORT` (or `BAWBEL_CONSOLE_ADDR`) | Opt-in. Listens for HTTP on HOST:PORT. The default address is `127.0.0.1:7317`. Without it, `serve` listens on nothing. |
| `bawbel-gate hub serve` | Listens for HTTP. The default address is `127.0.0.1:8443`. One thread per connection. It reads a request body only up to `--max-body-bytes` (default 1 MiB) and within `--request-timeout` (default 10 seconds). It makes no outbound connection. |
| every other command | No network use by the gate itself. |

- **No telemetry.** The gate has no code that sends usage data, analytics, or crash reports.
- **Upstream MCP servers.** The gate starts the servers listed in `gate.yaml` as
  subprocesses and talks to them over stdio. What those upstream MCP servers do on the
  network is whatever you configured them to do. The gate does not restrict it.
- **OpenTelemetry (optional).** The `ops` extra installs an OTLP/gRPC span exporter
  (`ops/otel.py`). It sends to the endpoint in `OTEL_EXPORTER_OTLP_ENDPOINT` once
  `setup_otel()` has run. Nothing under `src/` calls `setup_otel()` in this version, so
  installing the extra and setting the variable does not by itself send spans. If a later
  change calls it, that is a second outbound connection and this section changes in the same
  pull request.
- **Fleet ingest.** `ingest/client.py` builds batches from the local audit log and sends
  nothing. Nothing under `src/` calls it yet.

How CI holds this: the test suite runs with a guard (`tests/_netguard.py`) that raises on any
connection or name lookup to a non-loopback address, and fails the whole session if one was
attempted, even when the code under test catches the error. The guard sees Python's `socket`
module in the test process. It does not see child processes, code the tests do not run, or
gRPC, which opens its own sockets. That is why `tests/test_network_surface.py` also checks the
list above against the imports in `src/`.

## Non-goals

- Not a prompt filter. Every enforcement decision reads structured JSON-RPC messages only; the gate does not see
the model's prompts or replies.
- No mode in which an allow is the default: a tool with no grant, a failed condition and an
  approval timeout are denies. No configurable trifecta bypass, no "trust this server fully"
  toggle. A call whose audit record cannot be written is denied (see Known limits).
- No inbound connections to gates, ever, in any deployment shape.
- No argument payloads in the audit log. Records carry `args_sha256`. Learning-mode
  observations are a separate file (Usage, step 3).

## Documentation

- [DESIGN.md](https://github.com/bawbel/gate/blob/main/DESIGN.md) - normative specification.
- [ARCHITECTURE.md](https://github.com/bawbel/gate/blob/main/ARCHITECTURE.md) - ecosystem map.
- [docs/LANGUAGE.md](https://github.com/bawbel/gate/blob/main/docs/LANGUAGE.md) - canonical terminology.
- [CHANGELOG.md](https://github.com/bawbel/gate/blob/main/CHANGELOG.md) - notable changes in each release.

## Related projects

- [AVE](https://aveproject.org): AVE is an open classification of agent attack behavior. It was
  started by the founder of Bawbel, who
  [still maintains it](https://github.com/aveproject/ave/blob/main/GOVERNANCE.md). It has its own
  repository and rules, and any tool can use it. bawbel-gate enforces against it
  (`bawbel-gate harden --ave`). The repository is
  [aveproject/ave](https://github.com/aveproject/ave).
- [bawbel-scanner](https://pypi.org/project/bawbel-scanner/) - static detection
  for agent codebases, MCP configs, and server cards.
- PiranhaDB - the queryable AVE corpus API. No public endpoint yet.

## Security

See [SECURITY.md](https://github.com/bawbel/gate/blob/main/SECURITY.md) for the disclosure policy. Do not open a public
issue for a vulnerability.

## License

Apache-2.0. The gate is fully standalone and open.

## Contributing

See [CONTRIBUTING.md](https://github.com/bawbel/gate/blob/main/CONTRIBUTING.md). Read DESIGN.md before opening a PR that
touches `policy/`, `taint/`, `audit/`, or `integrity/`: behavior that diverges from
the spec needs a DESIGN.md change first, not a larger diff. Commits must carry a
DCO sign-off (`git commit -s`); see [GOVERNANCE.md](https://github.com/bawbel/gate/blob/main/GOVERNANCE.md) for who
decides what, and [CODE_OF_CONDUCT.md](https://github.com/bawbel/gate/blob/main/CODE_OF_CONDUCT.md) for how we treat
each other while doing it.
