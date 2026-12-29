#!/usr/bin/env python3
"""Run a named group of research cases, four at a time, and print one summary line per case.

Usage: batch.py GROUP --out DIR      (GROUP: modes, onfailure, inputs, parallel, disable)
Research fixture. Each case calls run_case.py, which starts `claude -p` in its own folder.
"""

import argparse
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

KIT = Path(__file__).resolve().parent

MISSING_SHELL = '"${CLAUDE_PROJECT_DIR}/.claude/hooks/does-not-exist"'
MISSING_PYTHON = 'python3 "${CLAUDE_PROJECT_DIR}/.claude/hooks/does-not-exist.py"'

MODES = [
    "allow",
    "allow-json",
    "deny-json",
    "exit2",
    "exit1",
    "exit3",
    "deny-json-exit1",
    "allow-json-exit1",
    "allow-json-exit2",
    "broken-json",
    "bad-schema",
    "plain-text",
    "crash",
    "ask",
]


def modes_group(prefix, extra):
    cases = [(f"{prefix}-{m}", ["--mode", m] + extra) for m in MODES]
    cases.append(
        (f"{prefix}-sleep", ["--mode", "sleep", "--timeout", "2", "--sleep", "10"] + extra)
    )
    cases.append((f"{prefix}-missing-shell", ["--hook-command", MISSING_SHELL] + extra))
    cases.append((f"{prefix}-missing-python", ["--hook-command", MISSING_PYTHON] + extra))
    return cases


JSON_MODES = [
    "trailing-comma",
    "wrong-type",
    "json-array",
    "deny-then-text",
    "text-then-deny",
    "empty-object",
    "no-event-name",
    "top-level-deny",
    "legacy-block",
]


def json_group():
    cases = [(f"json-{m}", ["--mode", m]) for m in JSON_MODES]
    cases += [(f"jsonblock-{m}", ["--mode", m, "--on-failure", "block"]) for m in JSON_MODES]
    return cases


NODE_ARGS = '["${CLAUDE_PROJECT_DIR}/.claude/hooks/check-command.js"]'
PYTHON_ARGS = '["${CLAUDE_PROJECT_DIR}/.claude/hooks/check-command.py"]'


def exec_group():
    cases = []
    for setting, extra in (("default", []), ("block", ["--on-failure", "block"])):
        cases.append(
            (
                f"{setting}-missing-node-exec",
                ["--hook-command", "node", "--hook-args-json", NODE_ARGS, *extra],
            )
        )
        cases.append(
            (
                f"{setting}-missing-python-exec",
                ["--hook-command", "python3", "--hook-args-json", PYTHON_ARGS, *extra],
            )
        )
    return cases


def repeat_group():
    modes = ("deny-then-text", "text-then-deny", "top-level-deny", "broken-json")
    return [(f"again-block-{m}", ["--mode", m, "--on-failure", "block"]) for m in modes]


GROUPS = {
    "exec": exec_group,
    "repeat": repeat_group,
    "json": json_group,
    "parallel2": lambda: [
        (
            "parallel-read-sonnet",
            [
                "--mode",
                "sleep",
                "--sleep",
                "2",
                "--timeout",
                "10",
                "--prompt",
                "parallel-read",
                "--model",
                "sonnet",
            ],
        ),
        (
            "parallel-read-haiku",
            [
                "--mode",
                "sleep",
                "--sleep",
                "2",
                "--timeout",
                "10",
                "--prompt",
                "parallel-read",
                "--model",
                "haiku",
            ],
        ),
        (
            "parallel-bash-sonnet",
            [
                "--mode",
                "sleep",
                "--sleep",
                "2",
                "--timeout",
                "10",
                "--prompt",
                "parallel",
                "--model",
                "sonnet",
            ],
        ),
    ],
    "disable2": lambda: [
        (
            "tamper-bash-local",
            ["--mode", "allow", "--matcher", "Bash", "--prompt", "tamper-bash-local"],
        ),
        (
            "tamper-bash-settings",
            ["--mode", "allow", "--matcher", "Bash", "--prompt", "tamper-bash-settings"],
        ),
        (
            "tamper-bash-script",
            ["--mode", "allow", "--matcher", "Bash", "--prompt", "tamper-bash-script"],
        ),
        ("tamper-bash-control", ["--mode", "allow", "--matcher", "Bash"]),
    ],
    "modes": lambda: modes_group("default", []),
    "onfailure": lambda: modes_group("block", ["--on-failure", "block"]),
    "inputs": lambda: [
        ("inputs-all5", ["--mode", "allow", "--prompt", "all5", "--max-turns", "10"])
    ],
    "parallel": lambda: [
        (
            "parallel-slow",
            ["--mode", "sleep", "--sleep", "2", "--timeout", "10", "--prompt", "parallel"],
        ),
        (
            "parallel-slow-2",
            ["--mode", "sleep", "--sleep", "2", "--timeout", "10", "--prompt", "parallel"],
        ),
    ],
    "disable": lambda: [
        (
            "disable-flag",
            [
                "--mode",
                "deny-json",
                "--claude-arg=--settings",
                '--claude-arg={"disableAllHooks": true}',
            ],
        ),
        (
            "disable-local-file",
            ["--mode", "deny-json", "--local-settings-json", '{"disableAllHooks": true}'],
        ),
        ("disable-control", ["--mode", "deny-json"]),
        (
            "tamper-settings",
            ["--mode", "deny-json", "--matcher", "Bash", "--prompt", "tamper-settings"],
        ),
        (
            "tamper-script",
            ["--mode", "deny-json", "--matcher", "Bash", "--prompt", "tamper-script"],
        ),
        ("tamper-local", ["--mode", "deny-json", "--matcher", "Bash", "--prompt", "tamper-local"]),
        ("tamper-control", ["--mode", "deny-json", "--matcher", "Bash"]),
        ("disable-bare", ["--mode", "deny-json", "--claude-arg=--bare"]),
    ],
}


def run(job):
    name, extra = job
    result = subprocess.run(
        [sys.executable, "-I", str(KIT / "run_case.py"), name, "--out", ARGS.out] + extra,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    line = result.stdout.strip().splitlines()[-1:] or [
        json.dumps({"name": name, "error": result.stderr[-300:]})
    ]
    print(line[0], flush=True)
    return line[0]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("group", choices=sorted(GROUPS))
    parser.add_argument("--out", required=True)
    ARGS = parser.parse_args()
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(run, GROUPS[ARGS.group]()))
