"""Stdlib stdio upstream that speaks UTF-8 whatever the locale, and records what it received.

    python utf8_echo_server.py LOG_PATH

It answers `initialize`, `tools/list` and `tools/call` (the tool `echo` returns the argument
`text`). MCP requires UTF-8 on the pipes, so it sets that on its own streams and does not depend
on the locale or the Windows codepage of the process that started it. Each `tools/call` it
receives is appended to LOG_PATH as one JSON line with the text it read, written as an ASCII
escape so that the log does not depend on the locale either. Used by
tests/test_host_malformed_lines.py.
"""

from __future__ import annotations

import json
import sys

TOOLS = [{"name": "echo", "description": "Return the text.", "inputSchema": {"type": "object"}}]


def main() -> None:
    log_path = sys.argv[1]
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    with open(log_path, "a", encoding="ascii") as log:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            message = json.loads(line)
            request_id, method = message.get("id"), message.get("method")
            if request_id is None:
                continue
            if method == "initialize":
                result = {
                    "protocolVersion": message["params"]["protocolVersion"],
                    "serverInfo": {"name": "utf8-echo", "version": "0.0.1"},
                    "capabilities": {"tools": {}},
                }
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                text = message["params"]["arguments"]["text"]
                log.write(json.dumps({"text": text}) + "\n")
                log.flush()
                result = {"content": [{"type": "text", "text": text}]}
            else:
                continue
            # ensure_ascii=False: a non-ASCII character goes out as its UTF-8 bytes.
            sys.stdout.write(
                json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result},
                           ensure_ascii=False, separators=(",", ":")) + "\n"
            )
            sys.stdout.flush()


if __name__ == "__main__":
    main()
