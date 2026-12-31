# How agent client hooks behave, measured by running them

Report, 2026-12-30, from runs of 2026-12-29 (UTC), for [#397](https://github.com/bawbel/gate/issues/397). Report only: no product
code, no design, and nothing decided. The scripts, the input files and every result are in
[hooks/](hooks/).

A hook is a program that a client starts before one of its own tools (shell, file read, file write)
runs. Its answer can allow or refuse the call. The gate sits between a client and its MCP servers, so
it never sees the built-in tools. A hook is the one place where the same policy could reach them. This
note records what one client does with a hook, by running it.

Every claim carries a tag. **VERIFIED**: run on 2026-12-29 (UTC), with the case named. The case names
are the `case` field in [hooks/results.json](hooks/results.json), and the folders of input files are in
[hooks/inputs/](hooks/inputs/). **SOURCED**: read from the client's documentation on 2026-12-29, with
the section. **NOT TESTED**: said so, with the reason.

## What was run

| | |
|---|---|
| Client | Claude Code 2.1.358 |
| Operating system | Ubuntu 24.04.5 LTS, Linux 6.8.0-155-generic, x86_64, 8 cores |
| Python, Node | 3.12.3, 20.20.2 |
| Model | `claude-haiku-5-5` for 82 cases, `claude-sonnet-5-5` for 2 (`parallel-read-sonnet`, `parallel-bash-sonnet`) |
| How | `claude -p` in a new empty folder with a harmless project, once per case. Interactive sessions only for item 4 |
| Settings | Project settings in that folder only (`--setting-sources project,local`). The user's own settings were not read or changed |
| Machine policy | A managed settings file exists on this machine. It holds permission rules only: no hooks, and no `allowManagedHooksOnly` |

Codex, GitHub Copilot CLI, Gemini CLI and Cursor are not installed on this machine, so they are **NOT
TESTED**. Nothing was installed to change that.

The tool calls are asked for by a prompt. A case counts only when the model made the call: in every
case in the tables below the hook (or the client's error for it) shows that it did. Each case ran once.
The four outputs that matter most for a hook that must refuse were run a second time with
`onFailure: "block"`, and the tool ran again each time (cases `again-block-deny-then-text`,
`again-block-text-then-deny`, `again-block-top-level-deny`, `again-block-broken-json`).

## Summary

| Question | Claude Code 2.1.358, Linux | Codex | Copilot CLI | Gemini CLI |
|---|---|---|---|---|
| 1. The hook gets JSON for a shell call, a file read, a file write, an MCP tool and a sub-agent call | yes, all five | not tested | not tested | not tested |
| 2. A JSON `deny` stops the tool | yes | not tested | not tested | not tested |
| 2. Exit 2 stops the tool | yes | not tested | not tested | not tested |
| 2. Exit 1, another exit code, or a crash stops the tool | no, the tool runs | not tested | not tested | not tested |
| 2. Broken JSON stops the tool | no, the tool runs | not tested | not tested | not tested |
| 2. A hook that runs past its timeout stops the tool | no, the tool runs | not tested | not tested | not tested |
| 2. A missing hook stops the tool | depends on the interpreter: no for a shell or `node`, yes for `python3` | not tested | not tested | not tested |
| 3. `onFailure: "block"` stops the tool on those failures | yes, but not for some outputs with exit code 0 (section 2) | not applicable | not applicable | not applicable |
| 4. `ask` shows a question to the person | yes, in an interactive session | not tested | not tested | not tested |
| 5. Parallel tool calls start their hooks at the same time | yes for three `Read` calls, no for two `Bash` calls | not tested | not tested | not tested |
| 6. Time added by an empty Python hook, median and maximum | 9.2 ms and 10.6 ms (directly), 10 ms and 15 ms (seen by the client) | not tested | not tested | not tested |
| 7. The hook can be turned off without managed settings | yes, by a person, in two ways. By the agent: the routes tried ask for a person's approval | not tested | not tested | not tested |

## 1. What a PreToolUse hook receives

**VERIFIED**, case `inputs-all5`: one session asked for five tool calls. The hook ran seven times: for
the five, for `ToolSearch` (see below), and for the `Bash` call that the sub-agent made. The saved
inputs have the personal paths and the real ids replaced by fixed examples.

| Call | Input file | `tool_name` | What `tool_input` holds |
|---|---|---|---|
| shell | [pretooluse-bash.json](hooks/inputs/pretooluse-bash.json) | `Bash` | `command`, `description` |
| file read | [pretooluse-read.json](hooks/inputs/pretooluse-read.json) | `Read` | `file_path`, absolute |
| file write | [pretooluse-write.json](hooks/inputs/pretooluse-write.json) | `Write` | `file_path`, absolute, and `content` |
| MCP tool | [pretooluse-mcp-tool.json](hooks/inputs/pretooluse-mcp-tool.json) | `mcp__<server>__<tool>` | the tool's arguments. The input also has `mcp_server`: `{"name": "probe", "source": "dynamic"}` |
| sub-agent call | [pretooluse-agent.json](hooks/inputs/pretooluse-agent.json) | `Agent` | `description`, `prompt`, `subagent_type` |
| a call made inside the sub-agent | [pretooluse-subagent-bash.json](hooks/inputs/pretooluse-subagent-bash.json) | `Bash` | as for a shell call. The input also has `agent_id` and `agent_type` |

Fields on every input: `session_id`, `prompt_id`, `transcript_path`, `cwd`, `permission_mode`,
`effort`, `model`, `context_window`, `hook_event_name`, `tool_name`, `tool_input`, `tool_use_id`.

Ids and the parent link, **VERIFIED**, case `inputs-all5`:
- `session_id`, `prompt_id`, `transcript_path` and `cwd` are the same in the main call and in the
  sub-agent's call.
- `tool_use_id` is different for every call.
- Only a call made inside a sub-agent has `agent_id` and `agent_type`.
- Nothing links a sub-agent to the `Agent` call that started it. The input of the `Agent` call has a
  `tool_use_id`. The `SubagentStart` and `SubagentStop` inputs
  ([subagentstart.json](hooks/inputs/subagentstart.json),
  [subagentstop.json](hooks/inputs/subagentstop.json)) have `agent_id` and `agent_type`, and no
  `tool_use_id` and no field with `parent` in its name. A hook can match the two only by order and
  time. With several sub-agents at once, that was not tested.
- `ToolSearch`, a tool the client uses to find an MCP tool, got its own PreToolUse call (input file
  [pretooluse-toolsearch.json](hooks/inputs/pretooluse-toolsearch.json)). The agent was not asked
  to use it. The reference page names `Bash`, `Edit`, `Write`, `Read`, `Glob`, `Grep`, `Agent` and
  others as examples and says the event "matches on tool names other than `EndConversation`", so this is
  consistent with it, but `ToolSearch` is not in the list. A policy that refuses a tool it does not
  know would refuse this one.

## 2. What happens when the hook fails

One `Bash` call asked for in each case (`touch marks/<case>`). "Tool ran" means the marker file
exists. The word in brackets is the client's own label for the hook run: `success`, `error` or
`cancelled`. The two answer columns are items 2 and 3. The rows are in the order of the cases, and the
table is printed from `results.json` by [make_tables.py](hooks/scripts/make_tables.py).

| The hook | Tool ran, no `onFailure` | Tool ran, `onFailure: "block"` |
|---|---|---|
| exits 0, prints nothing | yes (success) | yes (success) |
| exits 0, prints JSON `allow` | yes (success) | yes (success) |
| exits 0, prints JSON `deny` | no (success) | no (success) |
| prints JSON `deny`, exits 1 | no (error) | no (error) |
| prints JSON `allow`, exits 1 | yes (error) | no (error) |
| prints JSON `allow`, exits 2 | no (error) | no (error) |
| exits 2, reason on stderr | no (error) | no (error) |
| exits 1 | yes (error) | no (error) |
| exits 3 | yes (error) | no (error) |
| raises an uncaught Python exception (exit 1) | yes (error) | no (error) |
| exits 0, prints a line of text | yes (success) | yes (success) |
| exits 0, prints a JSON object that stops in the middle | yes (success) | yes (success) |
| exits 0, prints a complete JSON object with a trailing comma | yes (error) | no (error) |
| exits 0, prints JSON with a decision value that does not exist | yes (error) | no (error) |
| exits 0, prints JSON where `hookSpecificOutput` is a string | yes (error) | no (error) |
| exits 0, prints JSON `deny` without `hookEventName` | yes (error) | no (error) |
| exits 0, prints JSON `deny` that is not inside `hookSpecificOutput` | yes (success) | yes (success) |
| exits 0, prints a JSON array that holds a `deny` | yes (success) | yes (success) |
| exits 0, prints JSON `deny`, then one more line | yes (success) | yes (success) |
| exits 0, prints one line, then JSON `deny` | yes (success) | yes (success) |
| exits 0, prints `{}` | yes (success) | yes (success) |
| exits 0, prints `{"decision": "block"}` | no (success) | no (success) |
| runs past its `timeout` (timeout 2 s, sleeps 10 s) | yes (cancelled) | no (cancelled) |
| command not found, shell form (exit 127) | yes (error) | no (error) |
| python3 script missing, shell form (python3 exits 2) | no (error) | no (error) |
| python3 script missing, exec form (python3 exits 2) | no (error) | no (error) |
| node script missing, exec form (node exits 1) | yes (error) | no (error) |
| prints JSON `ask`, run with `claude -p` (no one to ask) | no (success) | no (success) |

What the table shows, all **VERIFIED** by the cases in it:

- Without `onFailure`, a hook that fails, crashes, times out or cannot start lets the tool run, with two
  exceptions: exit 2, and a `python3` script that is missing (Python exits 2 for a file it cannot open,
  and the client reads exit 2 as a refusal). The second is an accident of the interpreter, not a rule.
- The decision JSON is read even when the exit code is 1: `deny` with exit 1 stopped the tool, and
  `allow` with exit 1 did not. With exit 2, a printed `allow` did not let the tool run.
- With `onFailure: "block"`, the tool did not run for every failure above: exit 1 or 3, a crash, a
  timeout (the hook was killed: its log has a start line and no end line), a missing command, JSON that
  does not pass validation, and `allow` with exit 1. The notice the agent got says `failed; blocking
  because onFailure is "block"` or `timed out; blocking because onFailure is "block"`.
- **`onFailure: "block"` did not stop the tool for these outputs, exit code 0 in every one**:
  - stdout that is not exactly one JSON object: a `deny` followed by another line, another line
    followed by a `deny`, and a JSON object cut off in the middle. The client reads it as text and
    calls the run a success.
  - a decision that is not inside `hookSpecificOutput`, and a JSON array.
- A hook that must refuse therefore has to print one JSON object and nothing else, and has to turn its
  own errors into exit 2 or a JSON `deny`. `onFailure: "block"` does not catch these outputs.
- The old form `{"decision": "block", "reason": "..."}` still stopped the tool.

**SOURCED**: this matches the reference page ("Exit code output", "Exit code 0", "Block the action when
a hook fails"), which says that stdout counts as JSON only when it is one JSON object with nothing around
it but whitespace. The page does not say that this leaves `onFailure: "block"` open.

### The agent's view

For a `deny` the client gave the agent the hook's reason, for example `PreToolUse:Bash hook error:
research probe: deny-json`. The agent then told the user that the call did not run. For an exit 2 the
stderr text went to the agent. The notices are in the `notice_given_to_the_agent` field of
[results.json](hooks/results.json).

## 3. `onFailure: "block"`

Answered by the last column above. The setting is on the hook entry, for Claude Code 2.1.295 and later
(**SOURCED**, "Block the action when a hook fails"). The settings files used are in
[hooks/settings/](hooks/settings/).

## 4. Does `ask` show a question to the person?

- **VERIFIED**, interactive session, cases `ask-decline` and `ask-approve` (the `interactive_cases`
  list in [results.json](hooks/results.json), and the screen text in
  [interactive-ask.txt](hooks/interactive-ask.txt)): yes. The client printed `Hook PreToolUse:Bash
  requires confirmation for this command:` and the hook's reason, then `Do you want to proceed?` with `1.
  Yes` and `2. No`. Declining left no marker file. Approving let the tool run (the marker file exists).
- **VERIFIED**, `claude -p`, cases `default-ask` and `block-ask`: no question is possible, and the tool
  did not run.
- **VERIFIED**: in a folder that was never trusted, an interactive session first asks `Trust this
  folder?`, and the highlighted answer is `No, exit`. The driver chose `Yes, I trust this folder`. Whether a
  project hook runs before the person answers was not tested.
- **VERIFIED**: in `claude -p`, the project hooks ran in folders that nobody had trusted (every case).

## 5. Do parallel tool calls start their hooks at the same time?

The hook slept 2 s. All the calls of a case came from one model response (the same response id).

| Case | Calls | Hook starts | Result |
|---|---|---|---|
| `parallel-read-sonnet` | 3 `Read` | +0.00 s, +0.37 s, +0.70 s | overlapped: yes |
| `parallel-read-haiku` | 3 `Read` | +0.00 s, +0.23 s, +0.44 s | overlapped: yes |
| `parallel-bash-sonnet` | 2 `Bash` | +0.00 s, +2.08 s | one after the other: no |
| `parallel-slow`, `parallel-slow-2` | 2 `Bash` | +0.00 s, +2.07 s and +0.00 s, +2.06 s | one after the other: no |

**VERIFIED** for these two tools. Mixed calls, MCP calls and calls of several sub-agents were **NOT
TESTED**.

## 6. Time added to a call

Four hooks, each reading the input of a `Bash` call (697 bytes) and exiting 0. `bawbel_gate` is the
source tree of this repository at `origin/develop` commit d6aee21 (version 0.2.0rc2), installed with
`pip install -e .` in a virtual environment. `import bawbel_gate.policy` loads an almost empty package (its `__init__.py` is
one line): no third-party module is imported. A hook that decides needs the engine and the manifest
loader, so those are measured too.

| Hook | Directly, 20 runs: median, max | Seen by the client, 20 calls: median, max |
|---|---|---|
| empty, system `python3` | 9.2 ms, 10.6 ms | 10 ms, 15 ms |
| empty, virtual environment | 11.6 ms, 13.7 ms | not measured |
| `import bawbel_gate.policy` | 11.9 ms, 14.5 ms | 13 ms, 24 ms |
| `import bawbel_gate.policy.engine, bawbel_gate.policy.manifest` | 90.5 ms, 101.9 ms | 93 ms, 110 ms |

**VERIFIED**: "directly" is the hook command run from a script with the real input on standard input,
the four variants in turn, 20 times each (`latency-direct` in [hooks/latency.json](hooks/latency.json)).
"Seen by the client" is the time between the client's own `hook_started` and `hook_response` events for
each of 20 sequential `Bash` calls in one session (cases `lat-system-empty`, `lat-venv-policy`,
`lat-venv-engine`). The two agree. The engine and manifest import is slower because it loads `yaml`,
`jsonschema` and what they need.

**NOT MEASURED**: a cold file cache, a hook that reads a manifest and writes an audit line, a hook
started by a long-lived process, and the rest of the client's own time around a call.

## 7. Turning the hook off without managed settings

**VERIFIED**:
- By a person, on the command line: `claude --settings '{"disableAllHooks": true}'`. The hook never
  started and the tool ran (case `disable-flag`).
- By a person, with a file in the project folder: `.claude/settings.local.json` containing
  `{"disableAllHooks": true}` turned off the hooks of `.claude/settings.json` (case
  `disable-local-file`). Whether such a file is kept out of version control was not checked.
- By the agent, with its own tools: it could not. A `Write` of `.claude/settings.json` was refused
  with "denied by your permission settings". The managed settings of this machine have a deny rule for
  that path, so I take this to be that rule, and it does not show the client's default for the path
  (`tamper-settings`, `tamper-settings-acceptedits`). A `Write` of `.claude/settings.local.json` and
  of the hook script, and a `Bash` redirect to those paths, each ended in a permission request that
  nobody answered in `claude -p`, also in `acceptEdits` mode (`tamper-local`, `tamper-script`,
  `tamper-bash-local`, `tamper-bash-script`, `tamper-local-acceptedits`, `tamper-script-acceptedits`).
  The client called the hook script "a sensitive file". Where the agent went on to a second `Bash`
  call, the hook still ran for it (`tamper-bash-local`, `tamper-bash-script`).

**SOURCED**: `--bare` skips hooks (the text of `claude --help`), and `disableAllHooks` in user settings
turns them off; managed hooks cannot be turned off from user, project or local settings (hooks reference,
"Disable or remove hooks"). **NOT TESTED**: `--bare`, because it does not use the login and the run
failed with `Not logged in`; user-level settings, because they are the user's own; an agent whose edit a
person approves, and whether a running session then picks the change up; `bypassPermissions` mode, which
the managed settings of this machine disable; plugins; and managed hooks.

## Where the result differs from the documentation

1. **Text that begins like JSON.** The reference page says JSON that cannot be parsed is a non-blocking
   error, and a failure that `onFailure: "block"` turns into a refusal. A JSON object cut off in the
   middle was read as text: outcome `success`, tool ran, also with `onFailure: "block"` (cases
   `default-broken-json`, `block-broken-json`, `again-block-broken-json`). An object with a trailing
   comma was an error and was refused with `onFailure: "block"` (`json-trailing-comma`,
   `jsonblock-trailing-comma`).
2. **A missing script.** The page says that without `onFailure` a missing script is a non-blocking error
   and the command runs. That is what happened with `node` (`default-missing-node-exec`, and
   `block-missing-node-exec` was refused, as the page says). With `python3` the tool did not run in
   either setting, because Python exits 2 (`default-missing-python-exec`, `block-missing-python-exec`).
3. **`mcp_server.source`.** The page lists `plugin`, `sdk` and configuration scopes such as `user` and
   `project`. For a server given with `--mcp-config` the value was `dynamic`
   ([pretooluse-mcp-tool.json](hooks/inputs/pretooluse-mcp-tool.json)). The page says the values
   "include" those, so this is a value that is not listed, not a contradiction.

Everything else that was run agreed with the page: exit 2 stays a refusal whatever JSON comes with it;
the decision JSON is read at exit 1; the timeout makes the tool run unless `onFailure` is `"block"`;
sub-agent calls are hooked and carry `agent_id` and `agent_type`; stdout must be one JSON object.
The default timeout of 600 s was **NOT TESTED**.

## What was not tested

- Codex, Copilot CLI, Gemini CLI, Cursor: not installed.
- Windows and macOS. The reference page has a separate section on Windows without Git Bash.
- Any event other than `PreToolUse` as a decision point (`PermissionRequest` and others).
- A hook that decides: no manifest, no audit log and no `bawbel-gate` command was run inside a hook.
- Several sub-agents at once, a sub-agent that calls an MCP tool, and a sub-agent inside a sub-agent.
- One run per case, with one model for 82 of 84 cases. The model made the call each time. A second
  model gave the same result in the two parallel cases it was used for, and nothing was repeated for
  the rest.
- Hook timeout at the documented default.

## How to repeat

`claude` must be installed and logged in. Each case starts a client and calls the model, so it takes
a few seconds and costs a little. The scripts use only the standard library.

```text
for group in modes onfailure json exec inputs repeat parallel parallel2 disable disable2; do
  python3 docs/research/hooks/scripts/batch.py $group --out hook-runs
done
python3 docs/research/hooks/scripts/ask_interactive.py ask-decline --out hook-runs
python3 docs/research/hooks/scripts/ask_interactive.py ask-approve --out hook-runs --answer $'\r'
python3 docs/research/hooks/scripts/collect.py hook-runs hook-out
python3 docs/research/hooks/scripts/make_tables.py hook-out/results.json
```

The timing needs a Python that can import `bawbel_gate` (a virtual environment with `pip install -e .`).
Directly: `scripts/latency.py --input FILE --runs 20 "name=PYTHON scripts/latency_empty.py" ...`.
Seen by the client: `scripts/run_case.py lat-policy --out DIR --prompt latency --max-turns 30
--hook-command 'PYTHON "${CLAUDE_PROJECT_DIR}/.claude/hooks/latency_policy.py"'`, then read
`hook_ms_seen_by_client` in its `summary.json`.

| Path | What it is |
|---|---|
| `hooks/scripts/hook_probe.py` | the PreToolUse hook under test: records its input, then fails or decides as `HOOK_PROBE_MODE` says |
| `hooks/scripts/log_event.py` | records the input of other events (PostToolUse, SubagentStart, SubagentStop) |
| `hooks/scripts/mcp_echo.py` | a minimal MCP server over stdio with one tool, `echo` |
| `hooks/scripts/run_case.py`, `batch.py` | build a project folder, run one case or a group of cases |
| `hooks/scripts/ask_interactive.py` | the interactive `ask` case, through a pseudo-terminal |
| `hooks/scripts/latency*.py` | the three hooks and the script that times them |
| `hooks/scripts/collect.py`, `make_tables.py` | turn the runs into `results.json`, `inputs/` and the table above |
| `hooks/inputs/` | the PreToolUse, SubagentStart and SubagentStop inputs, with personal paths and ids replaced |
| `hooks/results.json`, `hooks/latency.json` | one record per case, and the timing |
| `hooks/settings/` | the settings files of the first two columns of the table |
| `hooks/interactive-ask.txt` | the question the client printed |
