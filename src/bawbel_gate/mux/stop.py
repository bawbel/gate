"""A gate that receives SIGTERM ends its session as it does on SIGINT (DESIGN.md 6.2).

`serve` runs inside `StopOnSigterm`. The first SIGTERM raises `SigtermStop` in the main thread,
which is a `KeyboardInterrupt`: the code that handles SIGINT handles it, ends the upstream servers
and writes `SESSION_END`. The same signal starts a `Limit`: if the end has not finished after
5 seconds and 2 more for each upstream server, the gate says so and exits with status 1. A SIGTERM
that arrives while the gate is already ending does not interrupt it and does not move the limit.

On Windows a process that is stopped with `terminate()` runs no code, so the handler is never
called there. No other signal is handled.
"""

from __future__ import annotations

import os
import signal
import sys
import threading
from collections.abc import Callable
from types import FrameType
from typing import Any

BASE_SECONDS = 5.0
SECONDS_PER_UPSTREAM = 2.0
SAY_SECONDS = 0.5  # how long the exit waits for the line on stderr


def limit_seconds(upstreams: int) -> float:
    """The time the end of a session has after the first SIGTERM (DESIGN.md 6.2)."""
    return BASE_SECONDS + SECONDS_PER_UPSTREAM * upstreams


class SigtermStop(KeyboardInterrupt):
    """Raised in the main thread by the first SIGTERM: the path of SIGINT."""


def _say_on_stderr(line: str) -> None:
    sys.stderr.write(line + "\n")
    sys.stderr.flush()


class Limit:
    """After `seconds`, say so on stderr and exit with status 1.

    The line is written in a thread that the exit waits for at most `say_seconds`: the reason the
    end does not finish can be a stderr that nobody reads, and then the line would never be written.
    """

    def __init__(
        self, seconds: float, *, exit_fn: Callable[[int], object] = os._exit,
        say: Callable[[str], object] = _say_on_stderr, say_seconds: float = SAY_SECONDS,
    ) -> None:
        self._seconds = seconds
        self._exit = exit_fn
        self._say = say
        self._say_seconds = say_seconds
        self._timer = threading.Timer(seconds, self._expire)
        self._timer.daemon = True

    def start(self) -> None:
        self._timer.start()

    def cancel(self) -> None:
        self._timer.cancel()

    def _expire(self) -> None:
        line = (f"bawbel-gate: the end of the session took more than {self._seconds:g} seconds: "
                "the gate exits now")
        speaker = threading.Thread(target=self._say, args=(line,), daemon=True)
        speaker.start()
        speaker.join(self._say_seconds)
        self._exit(1)


_active: "StopOnSigterm | None" = None


def mark_ending() -> None:
    """The end of the session has begun: from here a SIGTERM does not interrupt it."""
    if _active is not None:
        _active.mark_ending()


class StopOnSigterm:
    """Around the run of `serve`: the first SIGTERM ends the session as SIGINT does."""

    def __init__(self, upstreams: int) -> None:
        self._seconds = limit_seconds(upstreams)
        self._limit: Limit | None = None
        self._ending = False
        self._previous: Any = None
        self._installed = False

    def __enter__(self) -> "StopOnSigterm":
        global _active
        if threading.current_thread() is threading.main_thread():  # only there can a handler be set
            self._previous = signal.signal(signal.SIGTERM, self._on_sigterm)
            self._installed = True
        _active = self
        return self

    def __exit__(self, *exc_info: object) -> None:
        global _active
        _active = None
        if self._limit is not None:
            self._limit.cancel()
        if self._installed:
            signal.signal(signal.SIGTERM,
                          self._previous if self._previous is not None else signal.SIG_DFL)

    def mark_ending(self) -> None:
        self._ending = True

    def _on_sigterm(self, signum: int, frame: FrameType | None) -> None:
        if self._limit is None:
            self._limit = Limit(self._seconds)
            self._limit.start()
        if self._ending:
            return
        self._ending = True
        raise SigtermStop
