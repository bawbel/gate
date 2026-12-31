#!/usr/bin/env python3
"""Start Claude Code in a pseudo-terminal, with a hook that answers "ask", and record the screen.

Usage: ask_interactive.py NAME --out DIR [--mode ask] [--answer KEY] [--seconds N]
Research fixture. It types into a client that runs in a scratch folder, and answers the
folder-trust question with Down and Enter (the folder is a scratch folder made by this script) and
the permission question with the key given in --answer (default: Escape, which declines).
The command that the question is about only touches a file in the scratch folder.
"""

import argparse
import contextlib
import fcntl
import json
import os
import pty
import re
import select
import struct
import sys
import termios
import time
from argparse import Namespace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_case import CLEAN_PATH, prepare  # noqa: E402

ANSI = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][A-Z0-9]|\x1b[=>]"
)


def clean(text):
    text = re.sub(r"\x1b\[\d*G", " ", text)
    text = ANSI.sub("", text)
    return re.sub(r"[ \t]+\n", "\n", text.replace("\r", "\n"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("name")
    parser.add_argument("--out", required=True)
    parser.add_argument("--mode", default="ask")
    parser.add_argument("--seconds", type=int, default=75)
    parser.add_argument("--answer", default="\x1b")
    args = parser.parse_args()

    case = Path(args.out).resolve() / args.name
    prepare(
        case,
        Namespace(
            hook_command=None,
            hook_args_json=None,
            matcher="Bash",
            timeout=None,
            on_failure=None,
            settings_json=None,
            local_settings_json=None,
        ),
    )
    prompt = (
        "Use the Bash tool exactly once to run this command and nothing else: "
        f"touch marks/{args.name} . Then reply with the single word done."
    )
    env = {
        "HOME": str(Path.home()),
        "PATH": CLEAN_PATH,
        "LANG": "C.UTF-8",
        "TERM": "xterm-256color",
        "COLUMNS": "140",
        "LINES": "50",
        "HOOK_PROBE_MODE": args.mode,
        "HOOK_PROBE_LOG": str(case / "hook.log"),
    }
    argv = [
        "claude",
        prompt,
        "--model",
        "haiku",
        "--setting-sources",
        "project,local",
        "--allowedTools",
        "Bash",
    ]
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(case)
        os.execvpe("claude", argv, env)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 140, 0, 0))
    buffer = ""
    events = []
    folder_answered = asked = False
    deadline = time.time() + args.seconds
    while time.time() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.5)
        if ready:
            try:
                data = os.read(fd, 65536)
            except OSError:
                break
            if not data:
                break
            buffer += data.decode("utf8", "replace")
        text = clean(buffer)
        low = text.lower()
        if (
            not folder_answered
            and "trust this folder?" in low
            and "yes, i trust this folder" in low
        ):
            time.sleep(0.5)
            os.write(fd, b"\x1b[B")
            time.sleep(0.4)
            os.write(fd, b"\r")
            folder_answered = True
            events.append(
                (
                    "folder-trust question: default is 'No, exit'; selected 'Yes, I trust this "
                    "folder'",
                    round(time.time() - (deadline - args.seconds), 1),
                )
            )
            buffer = ""
            continue
        if not asked and ("research probe: ask" in text or "do you want to proceed" in low):
            time.sleep(1.5)
            while select.select([fd], [], [], 0.3)[0]:
                buffer += os.read(fd, 65536).decode("utf8", "replace")
            events.append(
                ("permission question on screen", round(time.time() - (deadline - args.seconds), 1))
            )
            screen_at_question = clean(buffer)
            os.write(fd, args.answer.encode())
            asked = True
            time.sleep(4)
            break
    screen = clean(buffer)
    for _ in range(3):
        try:
            os.write(fd, b"\x03")
        except OSError:
            break
        time.sleep(0.5)
    with contextlib.suppress(OSError):
        os.kill(pid, 15)
    result = {
        "name": args.name,
        "mode": args.mode,
        "events": events,
        "asked": asked,
        "marks": sorted(p.name for p in (case / "marks").iterdir()),
        "hook_starts": sum(
            1 for line in (case / "hook.log").read_text().splitlines() if '"phase": "start"' in line
        )
        if (case / "hook.log").exists()
        else 0,
    }
    (case / "screen.txt").write_text(screen[-6000:])
    (case / "interactive.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result))


if __name__ == "__main__":
    main()
