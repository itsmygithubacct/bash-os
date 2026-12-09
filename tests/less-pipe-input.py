#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""less pages piped input as it reads it, as less 668 does (r99-a2-018):
yes | less showed nothing and ignored q, as the builtin read the whole
input before the first page. Now the first page shows at once, commands
read only as far as they go (a line number, a search), G and other
commands that need the end can be interrupted, and the length of the
input is unknown (? in prompts) until less reaches its end.

Each case runs less from the bash-os binary (with an empty PATH, so the
builtin is used; the producers are shell loops) on a 40x8 pseudo-terminal.
The expected screens are those of less 668.

Usage: python3 tests/less-pipe-input.py [BASH]"""

import fcntl
import os
from pathlib import Path
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else "out/bash").resolve())
ROWS, COLS = 8, 40
SEQUENCE = re.compile(r"\033\[([?<>=]?)([0-9;]*)([ -/]*)([@-~])|\033\][^\007\033]*(?:\007|\033\\)"
                      r"|\033[()][0-9A-Za-z]|\033[78=>DEMc]")


def read_quiet(master, out, idle=0.3, limit=5.0):
    """Collect output until the terminal has been quiet for IDLE seconds."""
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        if not select.select([master], [], [], idle)[0]:
            return
        try:
            data = os.read(master, 65536)
        except OSError:
            return
        if not data:
            return
        out.extend(data)


def screen(data):
    """The rows a terminal shows after DATA (enough of xterm for less)."""
    grid = [[" "] * COLS for _ in range(ROWS)]
    y = x = 0
    pending = False
    text = data.decode("utf-8", "replace")
    i = 0
    while i < len(text):
        m = SEQUENCE.match(text, i) if text[i] == "\033" else None
        if m:
            i = m.end()
            if not m.group(4) or m.group(1) or m.group(3):
                continue
            params = [int(v) if v else 0 for v in m.group(2).split(";")] if m.group(2) else []
            first = params[0] if params else 0
            final = m.group(4)
            pending = False
            if final in "Hf":
                y = min(ROWS - 1, max(1, first) - 1)
                x = min(COLS - 1, max(1, params[1] if len(params) > 1 else 1) - 1)
            elif final == "J":
                if first == 0:
                    grid[y][x:] = [" "] * (COLS - x)
                    for r in range(y + 1, ROWS):
                        grid[r] = [" "] * COLS
                else:
                    grid = [[" "] * COLS for _ in range(ROWS)]
            elif final == "K":
                grid[y][x:] = [" "] * (COLS - x)
            elif final == "A":
                y = max(0, y - max(1, first))
            elif final == "B":
                y = min(ROWS - 1, y + max(1, first))
            elif final == "C":
                x = min(COLS - 1, x + max(1, first))
            elif final == "D":
                x = max(0, x - max(1, first))
            continue
        ch = text[i]
        i += 1
        if ch == "\r":
            x = 0
            pending = False
        elif ch == "\n":
            pending = False
            if y == ROWS - 1:
                grid = grid[1:] + [[" "] * COLS]
            else:
                y += 1
        elif ch == "\b":
            x = max(0, x - 1)
            pending = False
        elif ch == "\t":
            x = min(COLS - 1, (x // 8 + 1) * 8)
        elif ch >= " " and ch != "\x7f":
            if pending:
                x = 0
                pending = False
                if y == ROWS - 1:
                    grid = grid[1:] + [[" "] * COLS]
                else:
                    y += 1
            grid[y][x] = ch
            if x == COLS - 1:
                pending = True
            else:
                x += 1
    return ["".join(row).rstrip() for row in grid]


def run_less(command, keys, root, rows=8):
    """The screen after running COMMAND and typing KEYS ("^C" is an
    interrupt), and the shell's exit status once q was typed (None when
    it did not leave)."""
    global ROWS
    ROWS = rows
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    env = {"PATH": "", "TERM": "xterm", "LC_ALL": "C.UTF-8",
           "HOME": str(root), "LESSHISTFILE": "-"}

    def attach():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    process = subprocess.Popen([BINARY, "--noprofile", "--norc", "-c", command],
                               cwd=root, env=env, stdin=slave, stdout=slave,
                               stderr=slave, preexec_fn=attach)
    os.close(slave)
    out = bytearray()
    status = None
    try:
        read_quiet(master, out)
        for key in keys:
            os.write(master, b"\x03" if key == "^C" else key.encode("latin1"))
            read_quiet(master, out)
        shown = bytes(out)
        os.write(master, b"q")
        read_quiet(master, out)
        try:
            status = process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            status = None
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
        os.close(master)
    return screen(shown), status


YES = "while :; do echo y; done"
COUNT = "i=0; while :; do echo $((i+=1)); done"
FIFTY = "for ((i = 1; i <= 50; i++)); do echo $i; done"


class LessPipeInput(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-less-pipe-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_endless_input_shows_first_page_and_quits(self):
        rows, status = run_less(f"{YES} | less; echo LESS-EXIT=$?", [], self.root)
        self.assertEqual(rows, ["y"] * 7 + [":"])
        self.assertEqual(status, 0)

    def test_endless_input_pages_and_jumps(self):
        rows, status = run_less(f"{YES} | less", [" ", "j", "5j", "b"], self.root)
        self.assertEqual(rows, ["y"] * 7 + [":"])
        self.assertEqual(status, 0)
        rows, status = run_less(f"{COUNT} | less -P'%lt %L %D'", ["30g"], self.root)
        self.assertEqual(rows, [str(i) for i in range(30, 37)] + ["30 ? ?"])
        self.assertEqual(status, 0)

    def test_endless_input_search_reads_as_far_as_the_match(self):
        rows, status = run_less(f"{COUNT} | less -M", ["/^1234$\r"], self.root)
        self.assertEqual(rows, [str(i) for i in range(1234, 1241)] + ["lines 1234-1240"])
        self.assertEqual(status, 0)

    def test_interrupt_stops_reading_for_G(self):
        rows, status = run_less(f"{COUNT} | less -M", ["G", "^C"], self.root)
        self.assertEqual(rows[-2:], ["Cannot seek to end of file  (press RETUR", "N)"])
        self.assertEqual(status, 0)

    def test_finite_pipe_prompts(self):
        expect = [("-M", [], "lines 1-7"), ("-M", ["20g"], "lines 20-26"),
                  ("-M", ["G"], "lines 44-50/50 (END)"),
                  ("-m", [], "byte 14"), ("", ["="], "lines 1-7 byte 14  (press RETURN)"),
                  ("-P'%l/%L ?e(e):(noe).'", ["44g"], "44/? (noe)"),
                  ("-P'%l/%L ?e(e):(noe).'", ["44g", "j"], "44/50 (e)"),
                  ("-P'%l/%L ?e(e):(noe).'", ["45g"], "45/50 (e)")]
        for flags, keys, prompt in expect:
            with self.subTest(flags=flags, keys=keys):
                rows, status = run_less(f"{FIFTY} | less {flags}", keys, self.root)
                self.assertEqual(rows[-1], prompt)
                self.assertEqual(status, 0)

    def test_short_pipe_with_F_and_search(self):
        rows, status = run_less(f"{FIFTY} | less -M", ["/45\r"], self.root)
        self.assertEqual(rows, [str(i) for i in range(45, 51)] + ["~", "lines 45-50/50 (END)"])
        rows, status = run_less("printf 'a\\nb\\n' | less -F; echo F-EXIT=$?", [], self.root)
        self.assertEqual(rows[:3], ["a", "b", "F-EXIT=0"])


if __name__ == "__main__":
    unittest.main()
