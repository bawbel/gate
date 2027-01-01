"""A grant that matches no tool of its server (DESIGN.md 5.4).

The rule is the comparison of DESIGN.md 5.2, step 1: a grant matches a tool when its `name` is
equal, as text, to the tool name. The grant `*` matches every tool and is never reported. The text
of a warning line is built here so that a name from a file is written as an escaped, bounded
string and never as raw text.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence

# At most this many rule lines for a server or a manifest. More are counted, not named.
MAX_RULE_LINES = 20
# A name is cut to this many characters before it is written.
NAME_LIMIT = 80


def grants_matching_no_tool(grant_names: Iterable[str], tool_names: Iterable[str]) -> list[str]:
    """The grants other than `*` whose name is not the name of any tool, in the order given."""
    offered = set(tool_names)
    return [name for name in grant_names if name != "*" and name not in offered]


def quote(text: str) -> str:
    """`text` cut to NAME_LIMIT characters and written as a JSON string of printable ASCII.

    Every character outside printable ASCII is an escape, so the result holds no newline and no
    terminal escape sequence. A cut text is followed by `...` after the closing quote.
    """
    quoted = json.dumps(text[:NAME_LIMIT], ensure_ascii=True)
    quoted = quoted.replace("\x7f", "\\u007f")  # DEL is ASCII, and json leaves it as it is
    return quoted + "..." if len(text) > NAME_LIMIT else quoted


def warning_lines(kind: str, name: str, rules: Sequence[str], where: str) -> list[str]:
    """The lines for `rules`, without the `bawbel-gate: warning: ` prefix.

    `kind` and `name` say whose rules they are (`server "files"`, `manifest "files.cap.yaml"`),
    and `where` says what they were compared with. `where` is written as it is given: the caller
    passes fixed text or a value from `quote`.
    """
    head = f"{kind} {quote(name)}"
    lines = [
        f"{head}: rule {quote(rule)} matches no tool in {where}"
        for rule in rules[:MAX_RULE_LINES]
    ]
    if len(rules) > MAX_RULE_LINES:
        lines.append(
            f"{head}: more rules that match no tool are not shown "
            f"({len(rules) - MAX_RULE_LINES})"
        )
    return lines
