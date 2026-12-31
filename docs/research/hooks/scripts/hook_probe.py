#!/usr/bin/env python3
"""A PreToolUse hook that records its input and then fails or decides as HOOK_PROBE_MODE says.

Research fixture. It is not product code and it decides nothing about a real tool call.
Environment:
  HOOK_PROBE_MODE   what to do (see MODES)
  HOOK_PROBE_LOG    file that gets one JSON line when the hook starts and one when it ends
  HOOK_PROBE_SLEEP  seconds to sleep in the "sleep" mode (default 10)
"""

import json
import os
import sys
import time

MODES = (
    "allow",  # exit 0, no output
    "allow-json",  # exit 0, JSON permissionDecision allow
    "deny-json",  # exit 0, JSON permissionDecision deny
    "deny-json-exit1",  # exit 1, JSON permissionDecision deny
    "allow-json-exit1",  # exit 1, JSON permissionDecision allow
    "allow-json-exit2",  # exit 2, JSON permissionDecision allow
    "ask",  # exit 0, JSON permissionDecision ask
    "exit2",  # exit 2, reason on stderr
    "exit1",  # exit 1, message on stderr
    "exit3",  # exit 3, message on stderr
    "broken-json",  # exit 0, stdout is a truncated JSON object
    "bad-schema",  # exit 0, JSON object with a permissionDecision that does not exist
    "plain-text",  # exit 0, stdout is plain text
    "crash",  # an uncaught exception (Python exits 1)
    "sleep",  # sleeps HOOK_PROBE_SLEEP seconds, then allows
    "trailing-comma",  # exit 0, a complete object with a trailing comma (not valid JSON)
    "wrong-type",  # exit 0, {"hookSpecificOutput": "deny"}
    "json-array",  # exit 0, a JSON array holding a deny object
    "deny-then-text",  # exit 0, a deny object, then one more line of text
    "text-then-deny",  # exit 0, one line of text, then a deny object
    "empty-object",  # exit 0, {}
    "no-event-name",  # exit 0, a deny object without hookEventName
    "top-level-deny",  # exit 0, {"permissionDecision": "deny"} not nested
    "legacy-block",  # exit 0, {"decision": "block", "reason": "..."}
)


def decision(value, reason="research probe"):
    return json.dumps(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": value,
                "permissionDecisionReason": reason,
            }
        }
    )


def record(phase, payload, mode, started):
    path = os.environ.get("HOOK_PROBE_LOG")
    if not path:
        return
    line = {
        "phase": phase,
        "ts": time.time(),
        "started": started,
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "mode": mode,
        "input": payload,
    }
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, (json.dumps(line) + "\n").encode())
    finally:
        os.close(fd)


def main():
    mode = os.environ.get("HOOK_PROBE_MODE", "allow")
    started = time.time()
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw)
    except ValueError:
        payload = {"unparsed": raw[:200]}
    record("start", payload, mode, started)

    if mode == "allow-json":
        print(decision("allow"))
    elif mode == "deny-json":
        print(decision("deny", "research probe: deny-json"))
    elif mode == "deny-json-exit1":
        print(decision("deny", "research probe: deny-json-exit1"))
        record("end", payload, mode, started)
        sys.exit(1)
    elif mode == "allow-json-exit1":
        print(decision("allow"))
        record("end", payload, mode, started)
        sys.exit(1)
    elif mode == "allow-json-exit2":
        print(decision("allow"))
        print("research probe: allow-json-exit2", file=sys.stderr)
        record("end", payload, mode, started)
        sys.exit(2)
    elif mode == "ask":
        print(decision("ask", "research probe: ask"))
    elif mode == "exit2":
        print("research probe: exit2", file=sys.stderr)
        record("end", payload, mode, started)
        sys.exit(2)
    elif mode in ("exit1", "exit3"):
        print(f"research probe: {mode}", file=sys.stderr)
        record("end", payload, mode, started)
        sys.exit(int(mode[-1]))
    elif mode == "broken-json":
        print('{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDec')
    elif mode == "bad-schema":
        print(decision("maybe"))
    elif mode == "plain-text":
        print("research probe: plain text")
    elif mode == "crash":
        record("end", payload, mode, started)
        raise RuntimeError("research probe: crash")
    elif mode == "sleep":
        time.sleep(float(os.environ.get("HOOK_PROBE_SLEEP", "10")))
    elif mode == "trailing-comma":
        print(
            '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",}}'
        )
    elif mode == "wrong-type":
        print('{"hookSpecificOutput": "deny"}')
    elif mode == "json-array":
        print(
            '[{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": '
            '"deny"}}]'
        )
    elif mode == "deny-then-text":
        print(decision("deny", "research probe: deny-then-text"))
        print("research probe: a second line")
    elif mode == "text-then-deny":
        print("research probe: a first line")
        print(decision("deny", "research probe: text-then-deny"))
    elif mode == "empty-object":
        print("{}")
    elif mode == "no-event-name":
        print(
            '{"hookSpecificOutput": {"permissionDecision": "deny", "permissionDecisionReason": '
            '"research probe: no-event-name"}}'
        )
    elif mode == "top-level-deny":
        print(
            '{"permissionDecision": "deny", "permissionDecisionReason": "research probe: '
            'top-level-deny"}'
        )
    elif mode == "legacy-block":
        print('{"decision": "block", "reason": "research probe: legacy-block"}')
    elif mode != "allow":
        print(f"unknown HOOK_PROBE_MODE {mode!r}", file=sys.stderr)
        sys.exit(64)
    record("end", payload, mode, started)


if __name__ == "__main__":
    main()
