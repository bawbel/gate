#!/usr/bin/env python3
"""Turn the raw run folders into the files that are kept: results.json and inputs/*.json.

Usage: collect.py RUNS_DIR OUT_DIR
Paths of this machine, the user name and real ids are replaced before anything is written.
Research fixture.
"""

import getpass
import json
import re
import statistics
import sys
import tempfile
from pathlib import Path

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
TOOLU = re.compile(r"toolu_[0-9A-Za-z]+")
AGENT = re.compile(r"\bagent-?a[0-9a-f]{16}\b|\ba[0-9a-f]{16}\b")


class Redactor:
    def __init__(self, case_dir, home):
        self.case_dir = str(case_dir)
        self.home = str(home)
        self.slug = self.case_dir.replace("/", "-").replace("_", "-").replace(".", "-")
        self.ids = {}

    def _stable(self, kind, value):
        key = (kind, value)
        if key not in self.ids:
            self.ids[key] = len([k for k in self.ids if k[0] == kind]) + 1
        return self.ids[key]

    def __call__(self, obj):
        text = json.dumps(obj, indent=2)
        text = text.replace(self.case_dir, "<PROJECT_DIR>").replace(self.slug, "<PROJECT_SLUG>")
        text = text.replace(self.home, "<HOME>")
        text = UUID.sub(
            lambda m: f"00000000-0000-4000-8000-{self._stable('uuid', m.group(0)):012d}", text
        )
        text = TOOLU.sub(lambda m: f"toolu_EXAMPLE{self._stable('toolu', m.group(0)):02d}", text)
        text = AGENT.sub(lambda m: f"agentEXAMPLE{self._stable('agent', m.group(0)):02d}", text)
        return text


def leftovers(text):
    """Names of this machine still in the text: the home folder, the temp folder, the user."""
    names = (str(Path.home()), tempfile.gettempdir() + "/", getpass.getuser())
    return [name for name in names if name and name in text]


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def main():
    runs, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    home = Path.home()
    (out / "inputs").mkdir(parents=True, exist_ok=True)

    # 1. the input of each tool, from the case that used all five
    case = runs / "inputs-all5"
    log_rows = rows(case / "hook.log")
    # the folder the client reports as its working directory is the one to hide
    redact = Redactor(log_rows[0]["input"]["cwd"], home)
    seen = {}
    for row in log_rows:
        data = row["input"]
        event = data.get("hook_event_name")
        if row["phase"] == "start":
            tool = data["tool_name"]
            label = (
                "subagent-bash"
                if data.get("agent_id")
                else tool.replace("mcp__probe__echo", "mcp-tool")
            )
            name = f"pretooluse-{label.lower()}.json"
        elif row["phase"] == "event" and event in ("SubagentStart", "SubagentStop"):
            name = f"{event.lower()}.json"
        else:
            continue
        seen.setdefault(name, data)
    for name, data in sorted(seen.items()):
        text = redact(data)
        assert not leftovers(text), (name, leftovers(text))
        (out / "inputs" / name).write_text(text + "\n")

    # 2. one line per case
    results = []
    for case in sorted(runs.iterdir()):
        summary = case / "summary.json"
        if not summary.exists():
            continue
        s = json.loads(summary.read_text())
        redact = Redactor(case, home)
        pre = [
            {"exit_code": e.get("exit_code"), "outcome": e.get("outcome")}
            for e in s["hook_events_in_stream"]
            if e.get("subtype") == "hook_response" and e.get("hook_event") == "PreToolUse"
        ]
        notice = (s["tool_errors"] or [""])[0]
        name = s["name"]
        mode = s["mode"]
        if "missing-python-exec" in name:
            mode = "python3 script not found, exec form (python3 exits 2)"
        elif "missing-node-exec" in name:
            mode = "node script not found, exec form (node exits 1)"
        elif "missing-python" in name:
            mode = "python3 script not found, shell form (python3 exits 2)"
        elif "missing-shell" in name:
            mode = "command not found, shell form (exit 127)"
        item = {
            "case": name,
            "hook_mode": mode,
            "on_failure": s["on_failure"],
            "timeout_seconds": s["timeout"],
            "prompt": s["prompt"],
            "markers": s["marks"],
            "tools_that_ran": s["post_tool_events"],
            "pre_hook_starts_logged": s["pre_hook_started"],
            "pre_hook_ends_logged": s["pre_hook_ended"],
            "client_view_of_hook": pre[:3],
            "notice_given_to_the_agent": json.loads(redact(notice))[:240],
            "client_exit_code": s["exit_code"],
        }
        if s["prompt"] == "bash":
            item["tool_ran"] = name in s["marks"]
        if s.get("hook_ms_seen_by_client"):
            ms = s["hook_ms_seen_by_client"]
            item["hook_ms_seen_by_client"] = {
                "calls": len(ms),
                "median": statistics.median(ms),
                "max": max(ms),
                "min": min(ms),
            }
        results.append(item)
    interactive = []
    for path in sorted(runs.glob("*/interactive.json")):
        record = json.loads(path.read_text())
        interactive.append(
            {
                "case": record["name"],
                "hook_mode": record["mode"],
                "question_shown": record["asked"],
                "markers": record["marks"],
                "hook_starts_logged": record["hook_starts"],
                "steps": [step for step, _ in record["events"]],
            }
        )
    text = json.dumps(
        {"client": "claude-code", "cases": results, "interactive_cases": interactive}, indent=2
    )
    assert not leftovers(text), leftovers(text)
    (out / "results.json").write_text(text + "\n")
    print(f"{len(seen)} input files, {len(results)} cases")


if __name__ == "__main__":
    main()
