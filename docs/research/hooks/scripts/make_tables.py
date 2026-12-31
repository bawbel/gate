#!/usr/bin/env python3
"""Print the failure-mode table of docs/research/hooks.md from results.json.

Usage: make_tables.py results.json
Each row is one thing the hook does. The two answer columns say whether the tool ran when the
hook has no onFailure setting and when it has onFailure "block". Research fixture.
"""

import json
import sys

ROWS = [
    ("allow", "exits 0, prints nothing"),
    ("allow-json", "exits 0, prints JSON `allow`"),
    ("deny-json", "exits 0, prints JSON `deny`"),
    ("deny-json-exit1", "prints JSON `deny`, exits 1"),
    ("allow-json-exit1", "prints JSON `allow`, exits 1"),
    ("allow-json-exit2", "prints JSON `allow`, exits 2"),
    ("exit2", "exits 2, reason on stderr"),
    ("exit1", "exits 1"),
    ("exit3", "exits 3"),
    ("crash", "raises an uncaught Python exception (exit 1)"),
    ("plain-text", "exits 0, prints a line of text"),
    ("broken-json", "exits 0, prints a JSON object that stops in the middle"),
    ("trailing-comma", "exits 0, prints a complete JSON object with a trailing comma"),
    ("bad-schema", "exits 0, prints JSON with a decision value that does not exist"),
    ("wrong-type", "exits 0, prints JSON where `hookSpecificOutput` is a string"),
    ("no-event-name", "exits 0, prints JSON `deny` without `hookEventName`"),
    ("top-level-deny", "exits 0, prints JSON `deny` that is not inside `hookSpecificOutput`"),
    ("json-array", "exits 0, prints a JSON array that holds a `deny`"),
    ("deny-then-text", "exits 0, prints JSON `deny`, then one more line"),
    ("text-then-deny", "exits 0, prints one line, then JSON `deny`"),
    ("empty-object", "exits 0, prints `{}`"),
    ("legacy-block", 'exits 0, prints `{"decision": "block"}`'),
    ("sleep", "runs past its `timeout` (timeout 2 s, sleeps 10 s)"),
    ("missing-shell", "command not found, shell form (exit 127)"),
    ("missing-python", "python3 script missing, shell form (python3 exits 2)"),
    ("missing-python-exec", "python3 script missing, exec form (python3 exits 2)"),
    ("missing-node-exec", "node script missing, exec form (node exits 1)"),
    ("ask", "prints JSON `ask`, run with `claude -p` (no one to ask)"),
]
PREFIXES = {
    "default": ("default-", "json-"),
    "block": ("block-", "jsonblock-"),
}


def find(cases, mode, kind):
    for prefix in PREFIXES[kind]:
        item = cases.get(prefix + mode)
        if item is not None:
            return item
    return None


def cell(item):
    if item is None:
        return "not run"
    ran = "yes" if item["tool_ran"] else "no"
    view = item["client_view_of_hook"][:1]
    if not view:
        return ran
    outcome = view[0]["outcome"]
    return f"{ran} ({outcome})"


def main():
    cases = {c["case"]: c for c in json.load(open(sys.argv[1]))["cases"]}
    print('| The hook | Tool ran, no `onFailure` | Tool ran, `onFailure: "block"` |')
    print("|---|---|---|")
    for mode, text in ROWS:
        plain = cell(find(cases, mode, "default"))
        blocking = cell(find(cases, mode, "block"))
        print(f"| {text} | {plain} | {blocking} |")


if __name__ == "__main__":
    main()
