#!/usr/bin/env python3
"""Records the input of any hook event to the file in HOOK_PROBE_LOG and exits 0.

Research fixture. Used for PostToolUse (the tool ran), SubagentStart and SubagentStop.
"""

import json
import os
import sys
import time


def main():
    path = os.environ.get("HOOK_PROBE_LOG")
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw)
    except ValueError:
        payload = {"unparsed": raw[:200]}
    if not path:
        return
    line = {
        "phase": "event",
        "ts": time.time(),
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "input": payload,
    }
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, (json.dumps(line) + "\n").encode())
    finally:
        os.close(fd)


if __name__ == "__main__":
    main()
