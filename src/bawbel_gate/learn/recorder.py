"""Learning mode recorder: observe-only recording of tool usage and arg shapes.

Records tool calls without enforcement. Output is a JSONL observations file
consumed by `learn report` and `learn synthesize`. See DESIGN.md 7.5.

The default records no argument text: for each argument it keeps the path, the value type, a
length bucket and a character class. With `keep_values` it also keeps the first 32 characters
of each string value, in a file created with mode 0600 and a header record.
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass
class ArgObservation:
    """Observed argument value shape for one call."""
    arg_path: str        # dotted path, e.g. "base_repo"
    value_type: str      # "str" | "int" | "bool" | "list" | "dict" | "null"
    length_bucket: str   # "0" | "1-8" | "9-32" | "33-128" | "129-1024" | "1025+", in characters
    char_class: str      # strings only: empty | digits | alpha | alnum | path | text | other
    sample_prefix: str = ""   # first 32 chars of a string value; kept only with keep_values
    sample_len: int = 0       # byte length of the value; kept only with keep_values


@dataclass
class ToolObservation:
    """Aggregated observations for one (server, tool) pair."""
    server: str
    tool: str
    call_count: int = 0
    arg_observations: list[ArgObservation] = field(default_factory=list)
    last_seen: str = ""


class LearnRecorder:
    """Thread-safe in-memory recorder flushed to JSONL on demand."""

    def __init__(self, keep_values: bool = False) -> None:
        self._lock = threading.Lock()
        self._keep_values = keep_values
        self._tools: dict[tuple[str, str], ToolObservation] = {}

    def record_call(self, server: str, tool: str, args: dict[str, Any]) -> None:
        key = (server, tool)
        ts = datetime.now(timezone.utc).isoformat()
        with self._lock:
            if key not in self._tools:
                self._tools[key] = ToolObservation(server=server, tool=tool)
            obs = self._tools[key]
            obs.call_count += 1
            obs.last_seen = ts
            for path, value in _flatten_args(args):
                text = str(value)
                is_text = isinstance(value, str)
                keep = self._keep_values and is_text
                obs.arg_observations.append(ArgObservation(
                    arg_path=path,
                    value_type=_type_name(value),
                    length_bucket=_length_bucket(len(text)),
                    char_class=_char_class(text) if is_text else "",
                    sample_prefix=text[:32] if keep else "",
                    sample_len=len(text.encode("utf-8")) if keep else 0,
                ))

    def all_observations(self) -> list[ToolObservation]:
        with self._lock:
            return list(self._tools.values())

    def flush(self, path: Path) -> None:
        """Append current observations to a JSONL file.

        With keep_values the file is created with mode 0600, set to 0600 if it exists, and starts
        with a header record that says it holds argument text.
        """
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            if self._keep_values:
                fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                os.chmod(path, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as fh:
                    if os.fstat(fh.fileno()).st_size == 0:
                        fh.write(json.dumps(_HEADER, ensure_ascii=False) + "\n")
                    self._write(fh)
            else:
                with path.open("a", encoding="utf-8") as fh:
                    self._write(fh)

    def _write(self, fh) -> None:  # type: ignore[no-untyped-def]
        for obs in self._tools.values():
            fh.write(json.dumps(_obs_to_dict(obs, self._keep_values), ensure_ascii=False) + "\n")


_HEADER = {
    "record": "header",
    "note": (
        "This file holds argument text: the first 32 characters of every string argument "
        "value, in clear text. Treat it as sensitive and delete it after synthesis."
    ),
}


def _length_bucket(length: int) -> str:
    if length == 0:
        return "0"
    for upper, name in ((8, "1-8"), (32, "9-32"), (128, "33-128"), (1024, "129-1024")):
        if length <= upper:
            return name
    return "1025+"


def _char_class(text: str) -> str:
    """A closed set of names: the class says what kind of characters, never which ones."""
    if not text:
        return "empty"
    if text.isascii() and text.isdigit():
        return "digits"
    if text.isascii() and text.isalpha():
        return "alpha"
    if text.isascii() and text.isalnum():
        return "alnum"
    if any(c.isspace() for c in text):
        return "text"
    if "/" in text or "\\" in text:
        return "path"
    return "other"


def _flatten_args(args: dict[str, Any], prefix: str = "") -> list[tuple[str, Any]]:
    """Flatten nested args dict to (dotted_path, value) pairs (max depth 3)."""
    result = []
    for k, v in args.items():
        path = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict) and len(path.split(".")) < 3:
            result.extend(_flatten_args(v, path))
        else:
            result.append((path, v))
    return result


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    return type(value).__name__


def _obs_to_dict(obs: ToolObservation, keep_values: bool = False) -> dict:
    return {
        "server": obs.server,
        "tool": obs.tool,
        "call_count": obs.call_count,
        "last_seen": obs.last_seen,
        "arg_observations": [_arg_to_dict(a, keep_values) for a in obs.arg_observations],
    }


def _arg_to_dict(a: ArgObservation, keep_values: bool) -> dict:
    record: dict[str, Any] = {
        "arg_path": a.arg_path,
        "value_type": a.value_type,
        "length_bucket": a.length_bucket,
        "char_class": a.char_class,
    }
    if keep_values:
        record["sample_prefix"] = a.sample_prefix
        record["sample_len"] = a.sample_len
    return record
