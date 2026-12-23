# Which published MCP servers start under the environment baseline

Report, 2026-12-24, for [#366](https://github.com/bawbel/gate/issues/366). It follows
[#244](https://github.com/bawbel/gate/issues/244) and its report,
[UPSTREAM-ENV-BASELINE.md](UPSTREAM-ENV-BASELINE.md) ([#245](https://github.com/bawbel/gate/pull/245)),
which ran no published server because the registries were not allowed. Report only: no code, no test, no
change to the baseline, and nothing decided.

Every claim carries a tag. **VERIFIED**: run on 2026-12-23 (UTC), with the case named. **SOURCED**: read
from a file or a registry. **UNVERIFIED**: stated without either, and said so.

## What was run

One official MCP server for each way a user launches one, through the gate on `develop` at 9596835
(the code of DESIGN.md 3.4 as merged in [#233](https://github.com/bawbel/gate/pull/233)), with the baseline
and no declared name:

| Launcher | Server and pinned version | Command in `gate.yaml` |
|---|---|---|
| `npx` | `@modelcontextprotocol/server-everything` 2026.8.31 | `npx -y @modelcontextprotocol/server-everything@2026.8.31` |
| `uvx` | `mcp-server-time` 2026.12.18 | `uvx mcp-server-time==2026.12.18` |
| `node` on an installed package | `@modelcontextprotocol/server-memory` 2026.8.31 | `node <install dir>/node_modules/@modelcontextprotocol/server-memory/dist/index.js` |
| `python` in a virtualenv | `mcp-server-git` 2026.12.18 | `<venv>/bin/python -m mcp_server_git --repository <scratch repository>` |

The package of the first row, 2.5.0, was also run, on its own, because it is the latest (see below).

Host, VERIFIED: Linux, Python 3.12, `uv` 0.13.16, npm 10.8.2, Node 20.20.2 first on `PATH` and a system Node
18.19.1 in `/usr/bin`. No Node 24.

**Method.** Each case ran `serve` as its own process with an exact environment. The gate's environment was
`PATH`, `HOME` (a scratch directory for each server, empty before its first run), `LANG` and `LC_ALL` (both
`C.UTF-8`) and `TMPDIR` (a scratch directory), so all five baseline names were set and could be passed. It
also held three names that no manifest declares: `GATE30B_NOT_DECLARED`, and `PYTHONPATH` and
`PYTHONDONTWRITEBYTECODE`, which the gate needs to run from a checkout. The manifest of each case has no
`environment` member. It allows the tool of the call, and denies `*`, except for `server-everything`,
where it allows `*` so that the server's own `get-env` tool can be called. All trifecta flags are false. A
scripted host sent `initialize`, `notifications/initialized`, `tools/list` and one `tools/call`, with
nothing in the arguments from a real account. The scratch repository has one commit of a file that says
`scratch`. No credential was used and none was set.

A case **starts** when the gate returns the `initialize` result, **answers `tools/list`** when the gate
returns the tools its manifest allows, and **completes one call** when the `tools/call` result is not an
error. The gate hides the tools that its manifest denies, so a case with one granted tool lists one tool.
A baseline name is **needed** when removing it from the gate's environment makes a case fail. `HOME` was
not unset. It was set to a path that does not exist, because with `HOME` unset npm and `uv` fall back to
the account's home directory, and the caches would have been written there. The harness is a scratch
script and is not in the repository. It prints names and never values.

## Known vulnerabilities, checked before anything ran

VERIFIED, with queries to GitHub's advisory database (`affects=<package>@<version>`) and, for the npm trees,
`npm audit` on a lockfile that `npm install --package-lock-only --ignore-scripts` wrote. Nothing was
installed or run for these checks. Each package's repository is `github.com/modelcontextprotocol/servers`,
from the npm and PyPI metadata (SOURCED).

| Package and version | Advisories | Resolved packages | `npm audit` or advisories of the tree | Install scripts |
|---|---|---|---|---|
| `server-everything` 2026.8.31 | 0 | 108 | 0 vulnerabilities | none |
| `server-memory` 2026.8.31 | 0 | 96 | 0 vulnerabilities | none |
| `server-everything` 2.5.0, with `server-filesystem` 2.5.0 and `server-memory` 2.2.4 | 0, 0 and 0 | 90 together | 0 vulnerabilities | none |
| `mcp-server-time` 2026.12.18 | 0 | 31 | 0 advisories for each pinned package | not applicable, wheels only |
| `mcp-server-git` 2026.12.18 | 0 | 32 | 0 advisories for each pinned package | not applicable, wheels only |
| `server-filesystem` 2026.8.31 | 0 | 104 | **3 moderate** | none |

- The two Python trees have 35 distinct pinned packages together, and the advisory database returned 0 for
  each. They were resolved with `uv pip compile --only-binary :all:`, so no source distribution was built.
- The 3 moderate advisories of `server-filesystem` 2026.8.31 are in its dependencies:
  [GHSA-qxr8-q827-836c](https://github.com/advisories/GHSA-qxr8-q827-836c) (`glob`, the `ignore` patterns
  lack a limit),
  [GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249) (`minimatch`, a denial of service
  through `globparts`) and
  [GHSA-c859-jr93-m5j4](https://github.com/advisories/GHSA-c859-jr93-m5j4) (`minimatch`, `escape()`).
  **I did not run that server**, and ran `server-memory` as the `node` case instead. `server-filesystem`
  2.5.0 has a clean tree, but it needs Node 24.
- The query works: for `server-filesystem` 2025.3.28 it returns 2 high advisories (path validation), and for
  `gitpython` 3.1.30 it returns advisories.
- Every release in this report is days or months old. The latest were published on 2026-12-18, so an empty
  list says little about them. The databases hold the advisories that someone has published, and that is
  all they hold.

Why these versions. Every 2.x release of the three npm servers declares `node >=24` (SOURCED: `npm view`),
and the host has Node 20. The 2026.8.31 releases declare no engine and are the newest that do not. npm marks
`server-everything` 2026.8.31 deprecated: "Date-based versions are no longer published. This package has resumed semantic versioning
at 1.0.0: install the latest version." (VERIFIED: it is on the stderr of the first case.)

## Results with the baseline and nothing declared

| Case | Starts | `tools/list` | One call | Names the gate passed |
|---|---|---|---|---|
| `npx`, `server-everything` 2026.8.31 | yes | 13 tools | `echo` returned `Echo: hello` | `HOME`, `LANG`, `LC_ALL`, `PATH`, `TMPDIR` |
| `npx`, `server-everything` 2.5.0, on Node 20 | yes, with an `EBADENGINE` warning | 16 tools | `echo` returned `Echo: hello` | the same five |
| `uvx`, `mcp-server-time` | yes | 1 tool, `get_current_time` | returned the time in `UTC` as JSON | the same five |
| `node`, `server-memory` | yes | 1 tool, `read_graph` | returned `{"entities": [], "relations": []}` | the same five |
| `python`, `mcp-server-git` | yes | 1 tool, `git_status` | returned `On branch master`, `nothing to commit, working tree clean` | the same five |

VERIFIED, all rows. The names are those in the `upstream_env` member of the `SESSION_START` record. The gate
exited 0 each time. A case took between 0.4 and 7.6 seconds, with the `npx` and `uvx` packages fetched in
the first run of their scratch home. No name had to be declared in any case, and the baseline was not
changed to make one pass.

**What the server saw.** `server-everything` has a `get-env` tool, which lists the names in its own
environment. Under the baseline it listed the five baseline names, `GATE30B_NOT_DECLARED` was absent and so
was `PYTHONPATH`, and nothing else came from the gate. It also listed names that `npm` sets for the process
it starts (`COLOR`, `EDITOR`, `INIT_CWD`, `NODE`, `PWD` and 18 `npm_*` names): they come from `npx`, not
from the gate. As a control for the method, a run that declared `GATE30B_DECLARED` in the manifest and set
it in the gate's environment passed it, and the server listed it.

## Which baseline names each case needed

One name removed at a time from the gate's environment (`HOME` made unusable), the other four set.
"ok" means that the case started, listed its tools and completed the call.

| Removed | `npx`, everything | `uvx`, time | `node`, memory | `python`, git |
|---|---|---|---|---|
| `LANG` | ok | ok | ok | ok |
| `LC_ALL` | ok | ok | ok | ok |
| `TMPDIR` | ok | ok | ok | ok |
| `PATH` | **fails** | **fails** | ok, see below | ok, see below |
| `HOME` (`/nonexistent`) | **fails** | **fails** | ok | ok |

VERIFIED, all cells. What the failures say:

- `npx` without `PATH`: `sh: 1: mcp-server-everything: not found`. `npx` was found through the default search
  path of the process (`/bin:/usr/bin`, a system `npx`), and the package's command was not.
- `npx` with `HOME=/nonexistent`: `npm error code EACCES`, `mkdir '/nonexistent'`. npm writes its cache
  and its logs under `HOME`.
- `uvx` without `PATH`: the gate could not start the command, `FileNotFoundError: ... 'uvx'`. `uvx` is not in
  the default search path.
- `uvx` with `HOME=/nonexistent`: `error: Failed to initialize cache at /nonexistent/.cache/uv`.
- `node` and `python` without `PATH`: the commands were found through the default search path. For `node`
  that is the system Node 18.19.1, not the Node 20 of the other runs, and `server-memory` ran on it. For
  `python`, the interpreter was given by its full path, and `git`, which `mcp-server-git` runs, was found
  in `/usr/bin`. On a machine where `node` or `git` is only in a directory that `PATH` names, these two
  would fail as the `npx` case did. That is a prediction, and I did not test it.
- `node` and `python` with `HOME=/nonexistent` ran, for the calls made: `read_graph`, which reads a file in
  the server's own directory, and `git_status`, which reads the repository.

So under the baseline, a launcher that fetches and caches a package (`npx`, `uvx`) needs `PATH` and a
writable `HOME`, and both are in the baseline. A server that is already installed needed neither one for
these calls. None needed `LANG`, `LC_ALL` or `TMPDIR`.

## Found on the way: an upstream that cannot start or that exits is not suspended

The README says of an upstream that starts without its credentials that it "may fail its handshake, in which
case the gate suspends it". Three ways of failing, each run against `develop` at 9596835, do not end that way:

| The upstream | What the gate did |
|---|---|
| exits after it read `initialize` (`npx` with `HOME=/nonexistent`, `uvx` with `HOME=/nonexistent`, `npx` without `PATH`) | a Python traceback that ends `StopIteration`, from `next(incoming)` in `_send_and_recv` (`mux/proxy.py` line 265), exit 1 |
| exits at once (`command: /usr/bin/false`) | the line `bawbel-gate: enforcement mode active` and nothing else, exit 1 |
| cannot be started (`uvx` without `PATH`, `command: /nonexistent/server`) | a traceback that ends `FileNotFoundError: [Errno 2] No such file or directory`, from `spawn_server` (`mux/transport.py` line 57), exit 1 |

For contrast, an upstream that answers `initialize` with a JSON-RPC error is suspended: the gate writes
`upstream memory: initialize failed, server suspended` and, because that manifest has no `environment`
member, the line about the baseline, and exits 0 at the end of the session. In the three failures above the
gate itself ends, so the other servers of the same `gate.yaml` are not served either. This report changes
nothing in the code. It is for the maintainers to decide whether the README sentence or the code should change.

## Names a user may need to declare

SOURCED, from the server's own documentation, and **not run**. They are candidates for a manifest and not for
the baseline.

| Server | Names its documentation mentions |
|---|---|
| `server-everything` | `NODE_EXTRA_CA_CERTS`, `PORT`, `HOST`, `MCP_AUTH_TOKENS`, `GZIP_ALLOWED_DOMAINS`, `GZIP_ALLOW_PRIVATE_IPS`, `GZIP_MAX_FETCH_SIZE`, `GZIP_MAX_FETCH_TIME_MILLIS`, `EVENTS_WEBHOOK_ALLOWED_ORIGINS`, `SESSION_IDLE_TIMEOUT_MILLIS`; `OPENAI_API_KEY` is named as an example of a name its `get-env` tool masks |
| `server-memory` | `MEMORY_FILE_PATH` (default: `memory.jsonl` in the server's directory), `MEMORY_MAX_ENTITIES`, `MEMORY_MAX_RELATIONS`, `MEMORY_MAX_FILE_BYTES` |
| `mcp-server-time` | `LOCAL_TIMEZONE`, which the Docker image reads because it cannot see the host's time zone |
| `mcp-server-git` | `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_NAME`, `GIT_COMMITTER_EMAIL`, `GIT_AUTHOR_DATE`, `GIT_COMMITTER_DATE`, `GIT_CONFIG_COUNT` |

A proxy setting, a certificate bundle and an XDG directory are not in these lists and were not tested. A
server that reaches the network through a proxy needs its names declared, as the report in #245 said.

## What was not run, and why

- **`server-filesystem` 2026.8.31**: it has 3 known moderate advisories in its tree, above. 2.5.0 has none and
  needs Node 24, which the host does not have, and I did not install another Node.
- **The 2.x `server-memory` and the other 2.x servers**: they need Node 24, the same reason. Only
  `server-everything` 2.5.0 ran, and it ran on Node 20 with an `EBADENGINE` warning, which says that the
  package does not support that Node. It started and answered, and that is all this report shows about it.
- **`mcp-server-fetch`**: not chosen. Its tool fetches a URL, so a call needs a site to fetch from.
- **Windows and macOS**: not run. The Windows baseline is untested here too.
- **A server that needs a credential**: none ran, and no real credential was used. This report does not show
  how a server behaves when a declared name is set to a real token.
- **One call for each server**, and one `tools/list`. A server may need a name for a different tool.
- **`HOME` unset**: not tested, for the reason in the method.
- **The update check** that the report in #245 saw on a `serve` line did not appear.

## What this does and does not show

It shows that four official servers, started the four ways a user starts one, start, list their tools through
the gate and complete a call under the baseline with nothing declared, on this machine, with versions that no
advisory database lists a vulnerability for. It shows that `PATH` and a writable `HOME` are what a launcher
that fetches a package needs, and that the baseline passes both. It does not show that a server needs no
declared name for every tool, that a server with a credential starts, or how a different operating system
behaves. It also shows a gap between the README and the gate when an upstream exits before it answers.
