#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The less prompt escapes %d and %D (page number and number of pages)
and the ?d and ?D conditions, as less 668 counts them (r99-a2-019): pages
of the screen height less one line, and less the --header lines; %D is 0
for an empty file and ? for piped input whose end has not been read.

Each case runs less from the bash-os binary (with an empty PATH, so the
builtin is used) on a 40x10 pseudo-terminal; the expected prompts are
those of less 668.

Usage: python3 tests/less-page-prompt.py [BASH]"""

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


PROMPT = "-P'%d/%D %db/%dB ?d(d):(nod). ?D(D):(noD).'"


class LessPagePrompt(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-less-page-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "f").write_text("".join(f"line {i}\n" for i in range(1, 101)))
        (self.root / "e").write_text("")

    def prompt(self, args, keys=(), command=None):
        rows, status = run_less(command or f"less {args}", list(keys), self.root, rows=10)
        self.assertEqual(status, 0)
        return rows[-1]

    def test_finding_repro(self):
        self.assertEqual(self.prompt("-P'%d/%D ?d(d):(nod).' f"), "1/12 (d)")
        self.assertEqual(self.prompt("-P'%d/%D ?d(d):(nod).' f", ["30g"]), "4/12 (d)")

    def test_page_positions(self):
        self.assertEqual(self.prompt(f"{PROMPT} f"), "1/12 1/2 (d) (D)")
        self.assertEqual(self.prompt(f"{PROMPT} f", ["30g"]), "4/12 5/5 (d) (D)")
        self.assertEqual(self.prompt(f"{PROMPT} f", ["G"]), "11/12 12/12 (d) (D)")

    def test_tiny_terminal(self):
        for height in (1, 2):
            with self.subTest(height=height):
                screen_rows, status = run_less("less -P'%d/%D' f", ["50g"], self.root, height)
                self.assertEqual(status, 0)
                self.assertEqual(screen_rows[-1], "50/100")

    def test_percent_counts_end_position(self):
        for suffix in ("", "\n"):
            with self.subTest(suffix=suffix):
                (self.root / "two").write_text("a\nb" + suffix)
                self.assertEqual(self.prompt("-P'%Pt/%Pb/%PB' two"), "33/67/67")

    def test_header_lines_shorten_the_page(self):
        self.assertEqual(self.prompt(f"--header=2 {PROMPT} f"), "1/15 2/2 (d) (D)")
        self.assertEqual(self.prompt(f"--header=2 {PROMPT} f", ["30g"]), "4/15 6/6 (d) (D)")
        self.assertEqual(self.prompt("--header=2 -P'%lt/%lb/%L' f", ["30g"]), "28/36/100")

    def test_empty_file_has_no_pages(self):
        self.assertEqual(self.prompt(f"{PROMPT} e"), "?/0 ?/? (nod) (D)")

    def test_pipe_has_no_page_count_until_its_end(self):
        pipe = "for ((i = 1; i <= 100; i++)); do echo $i; done | less "
        self.assertEqual(self.prompt(None, command=pipe + PROMPT), "1/? 1/2 (d) (noD)")
        self.assertEqual(self.prompt(None, ["G"], command=pipe + PROMPT), "11/12 12/12 (d) (D)")


if __name__ == "__main__":
    unittest.main()
