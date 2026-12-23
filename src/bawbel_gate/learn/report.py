"""Learning mode report: per-server used/unused tool table + arg observations.

Reads a JSONL observations file produced by LearnRecorder.flush() and
produces a human-readable text report. See DESIGN.md 7.5.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import TextIO

from bawbel_gate.learn.recorder import CHAR_CLASSES, LENGTH_BUCKETS, closed_shape, safe_arg_path


def render_report(obs_path: Path, out: TextIO) -> None:
    """Read obs_path (JSONL) and write a text report to out."""
    observations = _load(obs_path)
    if not observations:
        out.write("No observations recorded.\n")
        return

    by_server: dict[str, list[dict]] = defaultdict(list)
    for obs in observations:
        by_server[obs["server"]].append(obs)

    for server, tools in sorted(by_server.items()):
        total_calls = sum(t["call_count"] for t in tools)
        out.write(f"\n=== {server} ({len(tools)} tool(s), {total_calls} call(s)) ===\n")
        for tool in sorted(tools, key=lambda t: -t["call_count"]):
            out.write(
                f"  {tool['tool']:40s}  calls={tool['call_count']}  last={tool['last_seen']}\n"
            )
            arg_types: dict[str, set[str]] = defaultdict(set)
            arg_lengths: dict[str, set[str]] = defaultdict(set)
            arg_classes: dict[str, set[str]] = defaultdict(set)
            for a in tool["arg_observations"]:
                shown = safe_arg_path(a["arg_path"])
                a = {**a, "arg_path": shown}
                arg_types[a["arg_path"]].add(a["value_type"])
                # Only the shape is read. A file from an earlier version may hold argument text
                # in sample_prefix; it is never copied.
                if length := closed_shape(a.get("length_bucket"), LENGTH_BUCKETS):
                    arg_lengths[a["arg_path"]].add(length)
                if char_class := closed_shape(a.get("char_class"), CHAR_CLASSES):
                    arg_classes[a["arg_path"]].add(char_class)
            for path, types in sorted(arg_types.items()):
                shape = ""
                if arg_lengths[path]:
                    shape += f"  length={sorted(arg_lengths[path])}"
                if arg_classes[path]:
                    shape += f"  chars={sorted(arg_classes[path])}"
                out.write(f"    args.{path}: {sorted(types)}{shape}\n")


def _load(path: Path) -> list[dict]:
    if not path.exists():
        return []
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            record = json.loads(line)
            if "server" in record:  # a header record holds no observations
                records.append(record)
    return records
