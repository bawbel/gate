"""Stdlib-only stdio upstream that does not end when its input closes.

Used by tests/test_audit_lock_start.py to check that a gate which starts no session ends the
upstream servers it had started (DESIGN.md 8.6). A server that exits when its input closes would
end by itself and would show nothing.

    python stay_alive_server.py PID_PATH

It writes its process id to PID_PATH, answers `initialize` and `tools/list` with one tool (`echo`),
ignores everything else, and, once its input is closed, sleeps for up to a minute. Only a signal
ends it sooner.
"""

from __future__ import annotations

import json
import os
import sys
import time

TOOLS = [{"name": "echo", "description": "Return the text.", "inputSchema": {"type": "object"}}]
STAY_SECONDS = 60


def main() -> None:
    with open(sys.argv[1], "w", encoding="ascii") as fh:
        fh.write(str(os.getpid()))
    for line in sys.stdin:
        try:
            message = json.loads(line)
        except ValueError:
            continue
        method, request_id = message.get("method"), message.get("id")
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "stay-alive", "version": "0"}}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        else:
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}) + "\n")
        sys.stdout.flush()
    time.sleep(STAY_SECONDS)  # the input is closed: stay, as a server that ignores it would


if __name__ == "__main__":
    main()
