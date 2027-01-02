# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows
[Semantic Versioning](https://semver.org/).

0.1.0 is the first release. The M0-M7 build (project scaffold through policy
engine, integrity pinning, operations layer, embedded console, and bawbel-hub)
is described in docs/IMPLEMENTATION_STATUS.md rather than
itemized here; this file picks up from that baseline.

## [Unreleased]

### Fixed

- **Behaviour change:** a grant in a capability manifest may name a tool with a hyphen or a dot
  (#431, DESIGN.md 4.2). The pattern for a grant name is `^([a-zA-Z0-9_.-]+|\*)$`. Before, a
  manifest with a grant named `list-files` was refused at load. The grant name is compared with
  the tool name as text: `.` and `-` are plain characters, and only a lone `*` is the wildcard.
  `learn synthesize` wrote a grant for such a tool, and the manifest it wrote could not be
  loaded. It now writes one that loads. A tool whose name cannot be a grant name (a space, a
  non-ASCII letter, an empty name) gets no grant and one line on standard error, where before it
  got an `approve` grant that made the draft unloadable. `*` covers it. The closing line of a
  draft counts the tools left without a grant.
  `learn synthesize` also writes a draft only if the manifest loader accepts it. A server whose
  draft would not load (a server name that `subject.name` refuses, two records for one tool)
  gets no file and one line on standard error, and the other servers are still written.
- **Behaviour change:** a gate that is stopped with `SIGTERM` ends its session as it does on
  `SIGINT` (#417, DESIGN.md 6.2). It ends the upstream servers, writes `SESSION_END`, prints the
  chain head to stderr and exits with status 0, with and without `--learn`. Before, it was killed
  by the signal: status -15 on Linux, and no `SESSION_END`, so a log of a stopped gate looked like
  the log of one that failed. After the first `SIGTERM` the gate has 5 seconds, and 2 more for each
  upstream server, to finish. When that has passed it writes one line to stderr and exits with
  status 1. A `SIGTERM` during the end does not interrupt it. No other signal is handled: `SIGHUP`
  and `SIGKILL` still end the gate without `SESSION_END`.
### Changed

- **Behaviour change:** `serve --console` writes the console URL line to standard error, where
  0.2.0 wrote it to standard output (#421, DESIGN.md 13.1). With `--console`, in enforce and in
  learn mode, every line on standard output of a tested session is a JSON-RPC message. The URL,
  the token, the port and the bind address are the same. Migration: a script that read the
  `console: http://...` line from standard output reads it from standard error.

## [0.2.0] - 2026-12-31

0.2.0 is the first release of the 0.2 series that is not a release candidate. It is still
pre-release software: interfaces may change between minor versions. This section lists what
changed since 0.2.0rc2. The sections of 0.2.0rc1 and 0.2.0rc2 below list the rest, and someone who
comes from 0.1.0 needs all three: read the entries marked **Behaviour change** in them before you
upgrade. A server that needs a credential now needs `environment.allow` in its manifest, and a
`gate.yaml` or a manifest that names the `webhook` or `slack` approval channel is refused.

**What you get compared with 0.2.0rc2.**

- Two gates, or a gate and `bawbel-gate clear`, can write one audit log, and `audit verify`
  accepts it (#395). Read the limits at the end of this introduction before you rely on it.
- A line from the host that the gate cannot use no longer ends `serve` and every server with it
  (#389). The gate drops it with one line on stderr, or answers `-32602`, and goes on.
- A host that speaks HTTP/2 on standard input, and a server that answers `initialize` with
  `-32022`, get a message that says so (#378).
- Learning mode no longer forwards a call to a server that refused its handshake (#390).
- `learn synthesize` writes `allow` only for a tool whose name says it reads, and `approve` for
  every other tool (#393). It does not change a draft that you wrote before. Read each `allow` in
  the drafts you use.
- The README and DESIGN.md say that a new session starts without the taint of the last one
  (#401). Nothing changes in the code.
- A call that needs approval is denied at once, with the new reason `approval_unavailable`, when
  standard input is not a terminal, which is the case under an MCP client (#408). Every other
  message is answered. Before, the answer was read from the client's own stream: the client's next
  message was taken as the answer, and the messages that had already arrived behind the call were
  lost with it.

**Approvals.** The only approval channel is `terminal`. It asks only when standard input is a
terminal: it writes the prompt to standard error, `y` or `yes` grants, anything else denies with
`approval_denied`, and no answer within `approval.timeout_seconds` (120 seconds unless you set it)
denies with `approval_timeout`. On a terminal, the first line typed after an approval has timed out is
lost: the gate does not answer it. Under an MCP client standard input is the client's message stream
and not a terminal, so nobody can answer the prompt. The gate then asks nobody and reads nothing
as an answer: it denies the call at once with `approval_unavailable`, and answers every other
message as usual. So under an MCP client every `approve` acts as `deny`: plan for it, and expect
denials where you expected prompts. The `webhook` and `slack` channels are refused when the gate
loads its configuration, and the console approval endpoint is not connected to the proxy.

**Servers.** The gate speaks stdio and nothing else, on both sides. It starts each upstream
server itself, as a local process, from the `command` and `args` of its entry in `gate.yaml`. An
entry with a `url` and no `command` is refused with `config error: server entry missing required
field: 'command'`. Only local (stdio) servers can be put behind the gate. It does not sandbox
the servers it starts.

**A denied approval does not say why it was asked.** When a call needs approval and is denied, the
audit record carries the reason of the denial and not the reason that asked for the approval (for
example `trifecta_third_leg`), and `posture` shows 0 trifecta trips for it, because it counts a trip
only on a call that was approved. So the log does not say which rule asked for the approval (issue
#158). This is not fixed in 0.2.0.

**A log that two gates share: three limits.**

1. The Hub cannot take such a log yet. The Hub reader refuses records whose `seq` has gaps, and
   the sessions of two gates interleave in one log.
2. Every gate that writes one log needs this version. A gate from before takes no lock and can
   still fork the chain: `audit verify` fails with `prev mismatch` on a log that 0.2.0 and
   0.2.0rc2 wrote together.
3. The log and its lock file must be on a local disk of the machine that runs the gates. Network
   file systems, folders that a sync client copies, and gates on different machines are not
   supported, and the gate does not detect them.

### Changed

- **Behaviour change:** two gates, or a gate and `bawbel-gate clear`, can write one `audit_log`
  without breaking its hash chain (#395, DESIGN.md 8.6). Each append takes an exclusive lock on
  `<audit_log>.lock`, reads the last record of the log again from the end of the file, writes one
  record after it and lets go, so `audit verify` accepts a log that several processes wrote. A gate
  used to read the chain head once, when it started, and `audit verify` failed with `prev mismatch`
  on the log of a second gate or of a `clear` that ran in between. The lock is `fcntl.flock` on
  Linux and macOS and `msvcrt.locking` on Windows, standard library only. A gate waits for it for
  at most 2 seconds, a constant and not a setting; then the call is denied with `audit_unavailable`,
  one line goes to stderr and the gate goes on. `clear` in the same case exits with an error and
  writes nothing. The lock file is not followed through a symbolic link.
  If `SESSION_START` cannot be written, because the lock is not free in 2 seconds, the lock file
  cannot be used, or the log ends in a line with no newline, `serve` starts no session: it ends
  the servers it had started, writes one line to stderr that names the reason, and exits with
  status 1. A `SESSION_END` that cannot be written gives one line on stderr and no change of exit
  status. A log that ends in an incomplete line, or whose last line is not a record, is not appended
  to and not repaired: the line names the byte at which that line starts, and every gate on that
  log denies the calls it would forward until a person cuts the file there. A gate used to append
  to an incomplete last line when it started.
  Three limits go with it. A log that two gates share cannot be sent to the Hub yet: the Hub reader
  refuses records whose `seq` has gaps, and the sessions of two gates interleave in one log. Every
  gate that writes one log must have this version: a gate from before takes no lock and can still
  fork the chain. The log and its lock file must be on a local disk of the machine that runs the
  gates; network file systems, folders that a sync client copies, and gates on different machines
  are not supported, and the gate does not detect them.
- **Behaviour change:** a line from the host that the gate cannot use no longer ends `serve`
  (#389, DESIGN.md 3.3). A line that is not UTF-8, that is nested too deeply to read or that holds
  a number with too many digits is dropped with one stderr line that says which, and so is a
  message that is not a JSON object (an array, a batch, a string, a number, `null`, `true`). A
  `tools/call` whose `params` are not an object, whose `name` is not a string, whose `arguments`
  are present and not an object, that holds a string that is not text (a lone surrogate) or, in
  enforcement, whose arguments are nested too deeply for the argument guard to walk, is answered
  with `-32602` and the reason `invalid_params`, recorded as a denial and not forwarded; learning
  mode answers the same way. Each of these ended `serve` with a traceback, and every server with it.
  A `tools/call` with no `id` cannot be answered: it is dropped with one stderr line and recorded as
  the same denial, in both modes. It used to be dropped without a word and without a record.
  `arguments` that are `null`, a list, a string, a number or `true` used to be forwarded to the
  server as they were when the manifest had no condition on them. The gate now reads the host as
  bytes, splits lines at a newline and nowhere else, so a lone carriage return does not end a line
  on any platform, and decodes each line as UTF-8; a line of only U+00A0, U+0085, a vertical tab, a
  form feed or a file separator is a line that is not JSON and gets a `parse_error` warning, where
  it was skipped without a word. Standard output and the pipes to a server are UTF-8 whatever the
  locale or the code page of the process.
- A host that speaks HTTP/2 on the gate's standard input, and a server that answers `initialize`
  with `-32022`, now get a message (#378, DESIGN.md 3.3). If the first line that is not blank on
  standard input is `PRI * HTTP/2.0`, the first line of the HTTP/2 connection preface, `serve`
  writes nothing to stdout and exits with status 1. Its last stderr line says the client needs MCP
  over HTTP/2, which this version does not support; the line that names the mode and the `session
  end` line come before it. The first line is checked as bytes, before it is decoded, so the
  `SETTINGS` frame that follows the preface does not hide it where standard
  input decodes strictly (for example `en_US.UTF-8`), and only the first line counts. Before, the
  gate printed a `parse_error` warning for each line and waited, or, with a strict standard
  input, ended with a `UnicodeDecodeError` traceback. A server that answers `initialize` with error
  `-32022` is suspended with one stderr line that names the versions it lists in
  `error.data.supported` (only entries of the form `YYYY-MM-DD`, at most eight, and nothing else it
  wrote), and without the `environment.allow` line. Before, the line said only `initialize
  failed`, and for a manifest with no `environment` member the environment line followed, which was
  not the cause. The gate does not retry with another version.
- `learn synthesize` now writes `allow` only for a tool whose name has a read word (`get`, `list`,
  `read`, `search`, `find`, `fetch`, `view`, `show`, `describe` or `count`) as a whole part and no
  word for a change, and `approve` for every other tool (#393, DESIGN.md 7.5). Each `approve` grant
  has a comment above it that says why. Before, a tool got `approve` only when its name held one of
  twelve words (`create`, `delete` and ten more) anywhere inside it, so `run_command`,
  `execute_sql`, `drop_table`, `remove_user`, `transfer_funds`, `revoke_access`, `deploy_release`
  and every name the rule did not know were drafted as `allow`. A name is split on `_`, `-` and
  `.`, on a change from lower to upper case, on the end of a run of capitals and between letters
  and digits, and a part matches a word only as a whole: `get_and_delete` and `getAndDelete` are
  `approve`, `list_commits` is now `allow` (it was `approve`), and a name with a character other
  than an ASCII letter, a digit, `_`, `-` and `.` is `approve`. The banner of the draft states the
  rule, and the summary line that the command prints is now `(N allow, M approve, wildcard deny)`.
  Check the drafts you already use: this change does not touch a draft that was written before
  it, and an `allow` in such a draft may be for a tool that changes things. Read each `allow`
  grant, or run `learn synthesize` again into a new directory and compare the two. The rule reads
  a name and nothing else, so a tool with a read name can still change things.
- The README ("Known limits") and DESIGN.md section 10 say that a new session starts without the
  taint of the last one: session taint lives in the memory of one gate process. This is what the
  gate already does, and `tests/replay/test_session_starts_clean.py` records it (#401). No
  behaviour changes. `docs/TRY-IT.md` no longer says that Windows is not supported yet: it says
  what the README says, that the test suite passes on Windows in CI and that nothing on that page
  was run there.

### Fixed

- Learning mode no longer forwards a call to a server whose `initialize` was answered with an
  error (#390, DESIGN.md 3.3). It answered the call with the server's result, recorded it as
  allowed and wrote an observation of it, while enforcement denied it. Learning mode now answers
  `-32031` with the reason `drift:suspended`, records the denial, and sends the server nothing
  after its `initialize`: not the call, and no observation of it.
- **Behaviour change:** a call that needs approval is denied at once, with the new reason
  `approval_unavailable`, when standard input is not a terminal (#408, DESIGN.md 7.5). The gate
  asks nobody, reads nothing from standard input as an answer and writes one line to stderr. Under
  an MCP client standard input is the client's stream of messages, and the answer used to be read
  from it: the client's next message was read as the answer, and when the client sent several
  messages in one write, the ones that had already arrived behind the call were lost too. Every
  message is answered now. On a terminal the prompt and the answers are as before, and the answer
  is read from the same buffer as the messages. `posture` counts the new reason. The commands in
  `docs/MANUAL-TEST.md` and `scripts/manual_test.sh` that piped `y` to the gate use a pseudo-terminal.

## [0.2.0rc2] - 2026-12-26

Two behaviour changes for anyone upgrading from 0.2.0rc1: an upstream server no longer
inherits the gate's environment, and a call whose audit record cannot be written is denied.
Both are described below, with the manifest change the first one needs. A third is that an
upstream that fails no longer ends the gate.

### Changed

- **Behaviour change:** an upstream that fails no longer ends the gate (#375, DESIGN.md 3.3). A
  server whose command cannot be found, that exits, that closes one of its pipes, that writes
  output that is not text, or whose `tools/list` result has no list of tools is suspended, and the
  other servers keep working. The gate writes one stderr line that names the server and the
  reason, and nothing the server wrote. When the server was started and its manifest has no
  `environment` member, the `environment.allow` line follows. A call to a suspended server is
  denied with the new reason `upstream_unavailable`, and recorded as a denial. If the server fails
  while the gate waits for the answer to a call, the host gets an error for that call (code
  `-32031`, reason `upstream_unavailable`, message `bawbel-gate: upstream unavailable; the call may
  have reached the server`), and the `CALL_DECIDED` record of the call stays as written. The gate
  does not restart a failed server. Learning mode follows the same rules. Before, each of these
  ended `serve` with a traceback, or with no message for a closed pipe. There is no time limit on an
  upstream: one that stays up and never answers still holds the gate.
- An upstream answer that is nested too deeply to read, holds a number with too many digits, or
  holds a lone surrogate no longer ends the gate (#382, DESIGN.md 3.3). Found in the review of
  #379. JSON nested about 200,000 levels deep in an `initialize`, `tools/list` or `tools/call`
  answer, and a lone surrogate (`"\ud800"`) in a `tools/list` or `tools/call` answer, ended
  `serve` with `RecursionError` or `UnicodeEncodeError`, and every other server with it. Nesting
  and a number of more than 4,300 digits are now a failure of that server, with a stderr line
  that says `wrote JSON nested too deeply to read` or `wrote a number with too many digits to
  read` (a number of 5,000 digits was reported as `closed its output`). A lone surrogate is valid
  JSON and is not text: the gate passes it to the host as the escape it was and does not suspend
  the server. It writes a message that its output cannot encode with every non-ASCII character
  escaped, and any other message as before. A `tools/list` that has to be hashed for a pin and
  cannot be, because of a lone surrogate or nesting, suspends that server at start with `wrote
  output that is not text` or `wrote JSON nested too deeply to read`.
- A manifest that `serve`, `lint`, `verify` or `harden` refuses no longer has a value from the manifest
  repeated in the error (#347). A schema error names the file, the field path and what the schema
  expects, and shows a member name that the manifest chose as `<name>`. A YAML syntax error names the
  file, the line, the column and the kind of error. A file that is not UTF-8 is refused without a
  byte of it. `verify` and `harden` print a message and exit 1 for a manifest that is not valid YAML,
  where they printed a traceback. The wording of `lint` schema errors changes with it: for example
  `expected one of "allow", "approve", "deny"` replaces `'maybe' is not one of [...]`.
- `bawbel-gate harden` reads the mitigations file that is packaged with `bawbel-gate` by default, so it
  works after `pip install` from any directory (#369). In 0.2.0rc1 the file is not in the wheel and the
  default is a path in the current directory, so `harden` ends with `mitigations file not found:
  mitigations/ave-mitigations.json` outside a clone. `--mitigations PATH` still overrides the default.
  A project that keeps its own `mitigations/ave-mitigations.json` in the working directory and relies on
  the old default now has to pass that path with `--mitigations`.
- CI runs macOS and Windows on every push to `develop` and `main`, and on a pull request only with the label
  `full-matrix` (#333).
- Windows (Python 3.12) is supported: its CI job passed on every run for two weeks (two runs were
  cancelled by a newer push), and a failure there now fails the workflow.
- The README installs `bawbel-gate` with `pipx`, then `uv tool`, then `pip` inside a virtualenv, because `pip install`
  stops with `externally-managed-environment` on a Python that the operating system manages. It says that the MCP client needs
  `bawbel-gate` on its `PATH`, and that the gate does not sandbox the servers it starts.
- The README says that a server behind a company proxy or a private certificate authority may also need
  `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`, `SSL_CERT_FILE` or `NODE_EXTRA_CA_CERTS`, which are not in the baseline,
  and that without them the server can start and then fail on its first network call (#360, #362).
- **Behaviour change:** an upstream server no longer inherits the gate's environment (#231).
  It starts with a short baseline plus the names its manifest lists under the new
  `environment.allow`, and nothing else. The baseline is `PATH`, `HOME`, `LANG`, `LC_ALL` and
  `TMPDIR` on POSIX, and `PATH`, `PATHEXT`, `SYSTEMROOT`, `COMSPEC`, `TEMP`, `TMP`,
  `APPDATA`, `LOCALAPPDATA`, `USERPROFILE`, `HOMEDRIVE`, `HOMEPATH`, `SYSTEMDRIVE`,
  `PROCESSOR_ARCHITECTURE` and `USERNAME` on Windows. The manifest holds names and no value, and there is no wildcard and no option to
  inherit everything. A declared name that is not set in the gate's environment is not passed,
  and the gate writes one stderr line for it that names the server and the variable. An
  `environment` member that is not an object whose only member is `allow`, a list of unique
  names (a mapping `{NAME: value}` and `NAME=value` included), is refused when the manifest
  loads: `serve` writes one stderr line that names the field, `environment` or
  `environment.allow`, and the expected type, never the value, and exits 1. `SESSION_START` records gain `upstream_env`, which maps each
  server to the sorted names passed to it, baseline included and no value, and `bawbel-gate
  posture` reports those names from the audit log. `spawn_server` now requires an `env`
  argument. Migration: add `environment.allow` to each manifest with the variables that
  upstream needs, for example `[GITHUB_TOKEN]`. Until then the upstream starts without them
  and may fail its handshake, which suspends it. When an upstream whose manifest has no
  `environment` member fails its handshake, the gate writes one stderr line that says it
  started with the baseline only and names `environment.allow`. There is no setting that
  restores the old behaviour.
- **Behaviour change:** the `CALL_DECIDED` record of a call is written before the call is
  forwarded, not after (#229, DESIGN.md 8.6). If the record cannot be written, whatever the
  error, the call is not forwarded: the host gets a denial with the reason `audit_unavailable`,
  and the gate writes one line to stderr that holds no argument and no error text. The denial
  is not itself recorded and adds no taint. Learning mode follows the same rule. If the record
  of a call the gate denies cannot be written, the denial stands with its own reason and the
  gate writes one line to stderr. A record with the effect `allow` now says the gate decided to
  forward the call. It does not say that the server received it or that it succeeded, and the
  log holds no record of the outcome. A record written by this version can therefore exist for
  a call that never reached the server. `audit verify`, the Hub's counters and `posture` are
  unchanged: they read the same record.

### Fixed

- `scripts/manual_test.sh`, step A-01, accepts a pre-release build and honours `PYTHON` (#335, #336).
- A write to the audit log that fails halfway no longer leaves a partial line (#229, DESIGN.md 8.6).
  The gate removes the bytes it added, if the size of the file shows they are the only ones added,
  and a line that was fully written when the file reported an error on close is removed too. If the
  bytes cannot be removed or cannot be confirmed as its own, the gate writes no further record until
  it is restarted, and every call it would forward is denied with `audit_unavailable`. Before this,
  the next record was glued to the partial line, a call was forwarded with no readable record, and
  `audit verify` failed at that line. A session whose writer has stopped now ends with one stderr
  line, not a traceback. A file that already ends in a partial line when the gate starts is not
  repaired.
- A write to the audit log that fails no longer uses up a `seq`. `AuditWriter.append` used to
  raise the chain's `seq` before it wrote the line, so the next record that was written skipped
  a number.
- Learning mode answers `-32601` to a `tools/call` for a server that is not configured. It used
  to raise `KeyError` and end the gate.
- A `CALL_DECIDED` record, and the decision span, carry the taint the decision was made against
  (#242). `taint` used to be read after the call was forwarded, which had already added the called
  server's provenance class, so a first allowed call to a `tool.response.files` server was decided
  against an empty set and recorded with `["tool.response.files"]`. A record written by this
  version can therefore differ from one written before it for the same call. `audit verify` is
  unaffected: it checks the links and not the content.
- `mitigations/ave-mitigations.json`, the file that `bawbel-gate harden` reads and that the wheel
  packages (#369), now validates against its schema, `schemas/bawbel-ave-mitigations-v1.json`
  (#376, #377). It lacked the top-level `generated_against_ave_schema` and, in each of its two
  entries (`AVE-2026-00041` and `AVE-2026-00042`), `derives_from`. The schema requires both, so the
  file failed it with 5 errors, and no test checked it. `generated_against_ave_schema` is `1.3.0`,
  the AVE schema version that DESIGN.md section 9 names. `harden` prints the same output as before
  for both IDs. Tests now validate the file in the repository and the copy inside the built wheel.

## [0.2.0rc1] - 2026-12-17

0.1.1 was prepared but never tagged or published; its changes first ship here.

### Added

- `bawbel-gate lint` prints a `W-UNENFORCED` warning for each `subject.binary_integrity`
  and each `integrity_watch` entry of kind `binary` or `remote_resource`. The schema
  accepts them and the gate does not enforce them (DESIGN.md 2.2, #42). A warning does not
  change the exit code.
- `Changelog` project URL in package metadata.
- `docs/ACS_CONFORMANCE.md`, `docs/ACS_GATE_MAPPING.md`, and
  `docs/THREAT_MODEL.md` (#45).

### Changed

- Learning mode keeps no argument text (#291). For each argument it records the path, the type, a
  length bucket and a character class. A name below the top level is recorded as `*`, and a
  top-level name that is not an identifier as `<key>`. `learn report` and `learn synthesize` copy
  no text from an observations file, including a file written by an earlier version, and `learn
  synthesize` writes a placeholder `pattern` and a comment for each string argument. `serve
  --learn --keep-argument-values` keeps the first 32 characters of each string value in the
  observations file: it prints a warning, opens the file without following a symbolic link, sets
  mode 0600 on POSIX systems and writes a header record, and the report and the draft manifest
  still copy no text. Earlier versions kept the first 32 characters of every argument value in
  clear text in `learn.observations.jsonl`, in the directory the gate was started from, and wrote
  the common prefix of the values into the `pattern:` lines of drafts. That file is not changed by
  this version: `serve --learn`, `learn report` and `learn synthesize` warn when they find
  argument text in it, name the file by its exact path and the command that deletes it, and do not
  delete or rewrite it. Run that command, and check the `pattern:` lines of drafts that `learn
  synthesize` wrote.

### Fixed

- `serve --console` and `hub serve` no longer wait for a reverse DNS lookup of the bind address
  at startup (#331).
- **Behaviour change:** `approval.channel: webhook` and `slack` are refused at config load, and
  `serve` stops with `bawbel-gate: config error: approval.channel 'slack' is not implemented;
  'terminal' is the only channel available` and exit 1 (#239). They used to load with no error and
  no warning, and nothing read them, so approvals were handled as if `terminal` had been set. The
  names stay in the DESIGN.md enum and the manifest schema, so they remain reserved. A non-null
  `webhook_url` with the terminal channel still loads and now writes a warning to stderr that never
  contains the URL. Migration: set `channel: terminal`, or drop the `approval.channel` key, in each
  `gate.yaml` that names `webhook` or `slack`.
- **Behaviour change:** a capability manifest whose `approval.channel` is `webhook` or `slack` is
  refused when the gate loads it (#306). `serve` and `serve --learn` write one stderr line that
  names `approval.channel` and exit 1, and `lint` prints `W-UNENFORCED approval.channel` and keeps
  its exit code. They used to load the manifest with no message, and nothing read the member. A
  manifest that does not load for any reason now gives that one line and exit 1 in both modes,
  where it used to print a traceback. The message for an unknown approval channel no longer offers
  `webhook` and `slack`. Migration: set `channel: terminal`, or drop the `approval` member, in each
  manifest that names `webhook` or `slack`.
- The tool-schema pin is read from `subject.tool_schema_integrity`, where DESIGN.md 4.1 and the
  manifest schema put it. A manifest that stores its pin there enforces it: a server whose
  `tools/list` no longer matches is suspended at the start of the session. `verify --accept`
  writes the pin under `subject`, moves a pin found at the top level under `subject`, and stores
  the current hash when the top-level field is null; `verify` without `--accept` exits 1 for a pin
  at the top level. `serve` writes the mode banner to stderr, and with `--console` the console URL
  line stays on stdout (#28).
- The gate completes the MCP handshake with each upstream server (#27). `initialize`
  carries `protocolVersion`, `capabilities` and `clientInfo`, and
  `notifications/initialized` follows the response. A server that answers `initialize`
  with an error is suspended: its tools are not listed and calls to it are denied. A
  server built on the official MCP Python SDK now lists its tools through the gate
  (tested with mcp 1.30.0 and 2.3.0).
- The Hub refuses what it cannot place (#219). A record without a `prev`, or with a `seq` or
  `session` of the wrong type, gets 422 and is no longer stored. A record that rewrites a held
  `(gate, session, seq)`, skips a `seq`, or does not link to the held chain gets 409 with a
  `reason` and the `expected_seq`, and nothing from the batch is stored. A `SESSION_START` that
  continues the chain of a held record of the same gate is accepted as a restart. A body over
  `--max-body-bytes` (default 1 MiB) gets 413, a malformed `Content-Length` gets 400, and a
  client that stalls is cut off after `--request-timeout` (default 10 s) without blocking other
  clients. Migration: a gate that shipped a rewritten history, or a record the Hub stored
  without a `prev`, now gets an error where it used to get 200. Rows already stored are not
  changed.
- README links, the console image, and in-page anchors were relative, so none
  of them resolved on the PyPI project page, which renders README.md. They are
  now absolute GitHub URLs, and the #27 and #28 references are links.
- README statements the code does not back (#46): CEF/syslog export, alert
  events emitted without OTel, gate-side push to the hub, Postgres, hub
  quarantine and `gate.chain.gap`, the deny reasons table, and "feature-complete"
  and "public API is stable" in Status.
- SECURITY.md supported-versions table. README and docs/TESTING.md no longer
  hard-code a test count.
- Removed the `sandboxing` package keyword: the gate is not a sandbox.

### Security

- In 0.1.0 the tool-schema pin under `subject` was not enforced
  ([GHSA-mwjv-hwhv-jqhj](https://github.com/bawbel/gate/security/advisories/GHSA-mwjv-hwhv-jqhj)).

## [0.1.0] - 2026-10-11

First release on PyPI: `pip install bawbel-gate`.

### Added

- MCP multiplexer request loop (`mux/proxy.py`): `bawbel-gate serve` and
  `serve --console` previously did nothing: the enforce/learn loop was a
  stub. Now spawns upstream servers, merges/namespaces `tools/list`, routes
  every `tools/call` through the policy engine, forwards on allow/approve,
  denies without touching upstream, and writes the hash-chained audit trail.
- Real console dashboard (sessions/servers tables, pending-approvals panel,
  live audit feed via SSE), replacing a bare JSON dump.
- Minimal browser UI for `bawbel-hub` (`/` route, `?t=` query-token auth),
  per DESIGN.md 14.4.
- `GOVERNANCE.md` and `CODE_OF_CONDUCT.md`.
- Full PyPI packaging: complete metadata, trusted-publishing workflow
  (auto to TestPyPI, manual-approval gate to production PyPI).
- CI security pipeline on every PR and push to `develop`/`main`: CodeQL
  (code-scan.yml), Dependency Review + pip-audit (dependency-scan.yml),
  Gitleaks (secret-scan.yml). Repo-level secret scanning, push protection,
  and Dependabot security updates enabled.
- OpenSSF Scorecard workflow and badge.
- Issue forms, PR template, and CODEOWNERS; CONTRIBUTING.md requires an issue
  before a PR and a property test committed before the implementation (#17).

### Fixed

- The proxy returned whatever message an upstream wrote next as the response
  to a `tools/call`. An upstream notification or server-to-client request
  written first replaced the result and shifted every later result from that
  server. Responses are now matched by `id`; upstream notifications are
  dropped and server-to-client requests refused with `-32601` (#21).
- `bawbel-hub`'s `/v1/enroll` required the admin bearer token an unenrolled
  gate doesn't have yet: the single-use enrollment token is itself the
  credential (DESIGN.md 14.3). The documented enroll flow was unreachable.
- `ConsoleServer` used a plain `http.server.HTTPServer` (one request at a
  time), so a single open `/v1/events` SSE connection starved every other
  request, including the page itself. Switched to `ThreadingHTTPServer`.
- `_schemas.py` located `schemas/` via a repo-root-relative path that only
  resolves inside an editable/source checkout. A real `pip install
  bawbel-gate` wheel would have raised `FileNotFoundError` on every
  schema-dependent command. Schemas are now bundled into the wheel and
  `_schemas.py` prefers the packaged copy.
- sdist `include` only adds to hatchling's default "everything not
  gitignored" file set rather than replacing it, so untracked working-tree
  files (`.agents/`, ~150K of unrelated content) were leaking into every
  build. Switched to `only-include`, a strict allowlist.

### Security

- Documented (`SECURITY.md`, `.gitleaks.toml`) and enforced (branch
  ruleset: required signed commits, required PR review) hygiene that was
  previously either aspirational or entirely absent.

[Unreleased]: https://github.com/bawbel/gate/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/bawbel/gate/compare/v0.2.0rc2...v0.2.0
[0.2.0rc2]: https://github.com/bawbel/gate/compare/v0.2.0rc1...v0.2.0rc2
[0.2.0rc1]: https://github.com/bawbel/gate/compare/v0.1.0...v0.2.0rc1
[0.1.0]: https://github.com/bawbel/gate/releases/tag/v0.1.0
