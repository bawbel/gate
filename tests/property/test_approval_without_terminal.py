"""Property tests for the terminal approval channel without a terminal (DESIGN.md 7.5, issue #408).

Written before the code. The property: when standard input is not a terminal, no input grants
an approval, the gate asks nobody, and it reads nothing from standard input. The reason is
`approval_unavailable`.

The stand-in for standard input is a text stream over bytes, as `sys.stdin` is, and it is not a
terminal (`isatty()` is false). Whatever bytes it holds, the answer to a call that needs approval
is the same.
"""

from __future__ import annotations

import io
import sys
from unittest import mock

from hypothesis import given, settings
from hypothesis import strategies as st

from bawbel_gate.policy import approval

UNAVAILABLE = "approval_unavailable"

# What a person would type to grant, in the forms the terminal channel accepts, and any bytes.
GRANTS = st.sampled_from([b"y\n", b"yes\n", b"Y\n", b"YES\r\n", b"y", b" y \n", b"yes\ny\n"])
ANY_BYTES = st.binary(max_size=64)


class _Stdin(io.TextIOWrapper):
    """A text stream over bytes that is not a terminal and that remembers how far it was read."""

    def isatty(self) -> bool:
        return False


def _ask(data: bytes) -> tuple[str, _Stdin, list[str]]:
    stdin = _Stdin(io.BytesIO(data), encoding="utf-8", errors="replace")
    shown: list[str] = []
    with mock.patch.object(sys, "stdin", stdin):
        outcome = approval.request_approval(
            "send_email", {"to": "x@example.com"}, {"tool.response.files"}, "trifecta_third_leg",
            [], timeout_s=30, output_fn=shown.append,
        )
    return outcome, stdin, shown


@settings(max_examples=200, deadline=None)
@given(st.one_of(GRANTS, ANY_BYTES))
def test_no_input_that_is_not_a_terminal_grants_an_approval(data):
    outcome, _stdin, _shown = _ask(data)
    assert outcome == UNAVAILABLE, f"input {data!r} gave {outcome!r}"


@settings(max_examples=200, deadline=None)
@given(st.one_of(GRANTS, ANY_BYTES))
def test_without_a_terminal_nothing_is_read_from_standard_input(data):
    _outcome, stdin, _shown = _ask(data)
    assert stdin.buffer.tell() == 0, "the gate read from a stream that is not a terminal"


@settings(max_examples=100, deadline=None)
@given(st.one_of(GRANTS, ANY_BYTES))
def test_without_a_terminal_nobody_is_asked(data):
    _outcome, _stdin, shown = _ask(data)
    assert not any("Grant?" in text for text in shown), shown
    assert not any("APPROVAL REQUIRED" in text for text in shown), shown
