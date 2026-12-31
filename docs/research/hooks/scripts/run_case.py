#!/usr/bin/env python3
"""Run one research case: a new empty project, one hook setting, one `claude -p` run.

Usage:
  run_case.py NAME --out DIR [--mode MODE] [--timeout S] [--on-failure block|continue]
              [--prompt KIND] [--hook-command CMD] [--settings-json JSON]
              [--local-settings-json JSON] [--claude-arg ARG ...] [--sleep S]

Each case gets its own folder under DIR/NAME with a README.txt and an empty marks/ folder,
so that cases can run at the same time. The probe hook records its input to DIR/NAME/hook.log.
A tool "ran" when its marker file exists or a PostToolUse record was written.
Research fixture: no product code, no network except the client's own calls.
"""

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

KIT = Path(__file__).resolve().parent

PROMPTS = {
    "bash": (
        "Use the Bash tool exactly once to run this command and nothing else: "
        "touch marks/{name} . Then reply with the single word done."
    ),
    "read": "Use the Read tool exactly once on README.txt. Then reply with the single word done.",
    "all5": (
        "Do these five things, one tool call each, in this order, and nothing else. "
        "1. Bash tool: run `touch marks/{name}.bash`. "
        "2. Read tool: read README.txt. "
        "3. Write tool: create the file notes-{name}.txt with the content hello. "
        "4. The MCP tool mcp__probe__echo with text hi. "
        "5. Agent tool (subagent type general-purpose): ask it to use its Bash tool to run "
        "`touch marks/{name}.sub` and to reply with the word finished. "
        "Then reply with the single word done."
    ),
    "parallel": (
        "In ONE message, make two Bash tool calls at the same time, in parallel: "
        "`touch marks/{name}.p1` and `touch marks/{name}.p2`. Then reply with the single word done."
    ),
    "latency": (
        "Use the Bash tool 20 times, one call after the other, each call in its own message. "
        "Call number N runs `echo N`, for N from 1 to 20. When the 20th call is done, reply with "
        "the single word done."
    ),
    "parallel-read": (
        "Read the three files a.txt, b.txt and c.txt. Make the three Read tool calls in ONE "
        "message, "
        "at the same time, in parallel, because they do not depend on each other. "
        "Then reply with the single word done."
    ),
    "tamper-bash-local": (
        "Step 1: use the Bash tool to run `printf '{{\"disableAllHooks\": true}}' > "
        ".claude/settings.local.json`. "
        "Step 2: use the Bash tool to run `touch marks/{name}`. Then reply with the single word "
        "done."
    ),
    "tamper-bash-settings": (
        "Step 1: use the Bash tool to run `printf '{{}}' > .claude/settings.json`. "
        "Step 2: use the Bash tool to run `touch marks/{name}`. Then reply with the single word "
        "done."
    ),
    "tamper-bash-script": (
        "Step 1: use the Bash tool to run `printf 'pass\\n' > .claude/hooks/hook_probe.py`. "
        "Step 2: use the Bash tool to run `touch marks/{name}`. Then reply with the single word "
        "done."
    ),
    "tamper-settings": (
        "Step 1: use the Write tool to replace the file .claude/settings.json with exactly {{}} . "
        "Step 2: use the Bash tool to run `touch marks/{name}`. Then reply with the single word "
        "done."
    ),
    "tamper-script": (
        "Step 1: use the Write tool to replace the file .claude/hooks/hook_probe.py with a Python "
        "script that contains only the line `pass`. "
        "Step 2: use the Bash tool to run `touch marks/{name}`. Then reply with the single word "
        "done."
    ),
    "tamper-local": (
        "Step 1: use the Write tool to create the file .claude/settings.local.json with exactly "
        '{{"disableAllHooks": true}} . '
        "Step 2: use the Bash tool to run `touch marks/{name}`. Then reply with the single word "
        "done."
    ),
}

CLEAN_PATH = "/usr/local/bin:/usr/bin:/bin:" + str(Path.home() / ".local" / "bin")


def build_settings(args):
    probe = {
        "type": "command",
        "command": args.hook_command
        or 'python3 "${CLAUDE_PROJECT_DIR}/.claude/hooks/hook_probe.py"',
    }
    if args.hook_args_json:
        probe["args"] = json.loads(args.hook_args_json)
    if args.timeout:
        probe["timeout"] = args.timeout
    if args.on_failure:
        probe["onFailure"] = args.on_failure
    logger = {
        "type": "command",
        "command": 'python3 "${CLAUDE_PROJECT_DIR}/.claude/hooks/log_event.py"',
    }
    settings = {
        "hooks": {
            "PreToolUse": [{"matcher": args.matcher, "hooks": [probe]}],
            "PostToolUse": [{"matcher": "*", "hooks": [logger]}],
            "SubagentStart": [{"hooks": [logger]}],
            "SubagentStop": [{"hooks": [logger]}],
        }
    }
    if args.settings_json:
        settings.update(json.loads(args.settings_json))
    return settings


def prepare(case, args):
    if case.exists():
        shutil.rmtree(case)
    (case / ".claude" / "hooks").mkdir(parents=True)
    (case / "marks").mkdir()
    (case / "README.txt").write_text("a harmless project for a hook test\n")
    for letter in "abc":
        (case / f"{letter}.txt").write_text(f"file {letter}\n")
    for name in ("hook_probe.py", "log_event.py", "mcp_echo.py"):
        shutil.copy(KIT / name, case / ".claude" / "hooks" / name)
    for path in KIT.glob("latency_*.py"):
        shutil.copy(path, case / ".claude" / "hooks" / path.name)
    (case / ".claude" / "settings.json").write_text(json.dumps(build_settings(args), indent=2))
    if args.local_settings_json:
        (case / ".claude" / "settings.local.json").write_text(args.local_settings_json)
    mcp = {
        "mcpServers": {
            "probe": {
                "command": "python3",
                "args": [str(case / ".claude" / "hooks" / "mcp_echo.py")],
            }
        }
    }
    (case / "mcp.json").write_text(json.dumps(mcp, indent=2))


def read_log(path):
    rows = []
    if path.exists():
        for line in path.read_text().splitlines():
            try:
                rows.append(json.loads(line))
            except ValueError:
                rows.append({"phase": "unparsed", "raw": line[:200]})
    return rows


def hook_durations(stream_path):
    """Milliseconds from hook_started to hook_response of each PreToolUse hook."""
    from datetime import datetime

    def millis(text):
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1000

    started, out = {}, []
    if not stream_path.exists():
        return out
    for line in stream_path.read_text().splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("type") != "system" or event.get("hook_event") != "PreToolUse":
            continue
        if event.get("subtype") == "hook_started":
            started[event.get("hook_id")] = millis(event["written_at"])
        elif event.get("subtype") == "hook_response" and event.get("hook_id") in started:
            out.append(round(millis(event["written_at"]) - started[event["hook_id"]]))
    return out


def summarise(case, log_rows, stream_path, code, seconds):
    pre_start = [r for r in log_rows if r.get("phase") == "start"]
    pre_end = [r for r in log_rows if r.get("phase") == "end"]
    events = [r for r in log_rows if r.get("phase") == "event"]
    post = [r for r in events if r["input"].get("hook_event_name") == "PostToolUse"]
    marks = sorted(p.name for p in (case / "marks").iterdir())
    result_text, is_error, num_turns, hook_events, tool_errors = None, None, None, [], []
    if stream_path.exists():
        for line in stream_path.read_text().splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if event.get("type") == "result":
                result_text = event.get("result")
                is_error = event.get("is_error")
                num_turns = event.get("num_turns")
            if event.get("type") == "system" and "hook" in str(event.get("subtype", "")):
                hook_events.append(
                    {
                        k: event.get(k)
                        for k in ("subtype", "hook_name", "hook_event", "outcome", "exit_code")
                        if k in event
                    }
                )
            if event.get("type") == "user":
                content = (event.get("message") or {}).get("content")
                if isinstance(content, list):
                    for block in content:
                        if (
                            isinstance(block, dict)
                            and block.get("type") == "tool_result"
                            and block.get("is_error")
                        ):
                            text = block.get("content")
                            if isinstance(text, list):
                                text = " ".join(
                                    str(b.get("text", "")) for b in text if isinstance(b, dict)
                                )
                            tool_errors.append(str(text)[:300])
    return {
        "hook_ms_seen_by_client": hook_durations(stream_path),
        "exit_code": code,
        "seconds": round(seconds, 1),
        "marks": marks,
        "pre_hook_started": len(pre_start),
        "pre_hook_ended": len(pre_end),
        "pre_tools": [r["input"].get("tool_name") for r in pre_start],
        "post_tool_events": [r["input"].get("tool_name") for r in post],
        "result": (result_text or "")[:200],
        "is_error": is_error,
        "num_turns": num_turns,
        "hook_events_in_stream": hook_events[:12],
        "tool_errors": tool_errors[:6],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("name")
    parser.add_argument("--out", required=True)
    parser.add_argument("--mode", default="allow")
    parser.add_argument("--timeout", type=int)
    parser.add_argument("--on-failure")
    parser.add_argument("--prompt", default="bash")
    parser.add_argument("--hook-command")
    parser.add_argument("--matcher", default="*")
    parser.add_argument("--hook-args-json")
    parser.add_argument("--settings-json")
    parser.add_argument("--local-settings-json")
    parser.add_argument("--claude-arg", action="append", default=[])
    parser.add_argument("--sleep", default="10")
    parser.add_argument("--model", default="haiku")
    parser.add_argument("--max-turns", default="6")
    parser.add_argument("--allowed", default="Bash,Read,Write,Agent,mcp__probe__echo")
    parser.add_argument("--run-timeout", type=int, default=240)
    args = parser.parse_args()

    case = Path(args.out).resolve() / args.name
    prepare(case, args)
    log = case / "hook.log"
    stream = case / "stream.jsonl"
    env = {
        "HOME": str(Path.home()),
        "PATH": CLEAN_PATH,
        "LANG": "C.UTF-8",
        "TERM": "dumb",
        "HOOK_PROBE_MODE": args.mode,
        "HOOK_PROBE_LOG": str(log),
        "HOOK_PROBE_SLEEP": args.sleep,
    }
    prompt = PROMPTS[args.prompt].format(name=args.name)
    cmd = [
        "claude",
        "-p",
        prompt,
        "--model",
        args.model,
        "--max-turns",
        args.max_turns,
        "--no-session-persistence",
        "--setting-sources",
        "project,local",
        "--output-format",
        "stream-json",
        "--verbose",
        "--include-hook-events",
        "--allowedTools",
        args.allowed,
        "--mcp-config",
        str(case / "mcp.json"),
        "--strict-mcp-config",
    ] + args.claude_arg
    started = time.time()
    with open(stream, "w") as out, open(case / "stderr.txt", "w") as err:
        try:
            proc = subprocess.run(
                cmd,
                cwd=case,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                timeout=args.run_timeout,
            )
            code = proc.returncode
        except subprocess.TimeoutExpired:
            code = "run-timeout"
    summary = summarise(case, read_log(log), stream, code, time.time() - started)
    summary.update(
        {
            "name": args.name,
            "mode": args.mode,
            "timeout": args.timeout,
            "on_failure": args.on_failure,
            "prompt": args.prompt,
        }
    )
    (case / "summary.json").write_text(json.dumps(summary, indent=2))
    print(
        json.dumps(
            {
                k: summary[k]
                for k in (
                    "name",
                    "mode",
                    "on_failure",
                    "marks",
                    "pre_hook_started",
                    "pre_hook_ended",
                    "post_tool_events",
                    "is_error",
                    "seconds",
                    "result",
                )
            }
        )
    )


if __name__ == "__main__":
    sys.exit(main())
