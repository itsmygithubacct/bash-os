#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Interactive top on a terminal: -p, -u and -i choose the rows, as they
do in batch mode and in procps-ng top 4.0.4.

Each case runs a command through the bash-os binary (`bash -c`) on a
24x100 pseudo-terminal, lets top draw (or types keys), replays the
cursor moves into a screen grid and reads the PID column. The only
processes started are the case's own `sleep` and busy loop, which the
command kills before it ends.

Usage: python3 tests/top-interactive.py [BASH]"""

import fcntl
import os
from pathlib import Path
import pty
import pwd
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
ROWS, COLS = 24, 100


def run(command, keys=(), wait=8.0):
    """(screen rows, exit status) for COMMAND; each key is typed after the
    terminal has been quiet for a second."""
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))

    def attach():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    with tempfile.TemporaryDirectory(prefix="bash-os-top-") as root:
        process = subprocess.Popen([BINARY, "--noprofile", "--norc", "-c", command], cwd=root,
                                   env={"PATH": "/usr/bin:/bin", "TERM": "xterm", "LC_ALL": "C"},
                                   stdin=slave, stdout=slave, stderr=slave, preexec_fn=attach)
        os.close(slave)
        out = bytearray()
        pending = list(keys)
        deadline = time.monotonic() + wait
        try:
            while time.monotonic() < deadline:
                ready = select.select([master], [], [], 1.0)[0]
                if ready:
                    try:
                        data = os.read(master, 65536)
                    except OSError:
                        break
                    if not data:
                        break
                    out.extend(data)
                elif pending and out:
                    os.write(master, pending.pop(0).encode())
                elif process.poll() is not None:
                    break
        finally:
            if process.poll() is None:
                process.kill()
            status = process.wait(timeout=5)
            try:   # the case's sleep and busy loop, should the command not end them
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.close(master)
    return bytes(out), status


SEQ = re.compile(rb"\033\[([0-9;?]*)([A-Za-z])|\033[()][0-9A-Za-z]|\033[=>]|[\r\n]|[^\033\r\n]+")


def screen(raw):
    """The rows of the last screen drawn before top left it (?1049l)."""
    raw = raw.split(b"\033[?1049l", 1)[0]
    grid = [[" "] * COLS for _ in range(ROWS)]
    row = col = 0
    for m in SEQ.finditer(raw):
        token = m.group(0)
        if m.group(2):
            args, op = m.group(1).decode(), m.group(2).decode()
            if op == "H":
                parts = [int(p) if p else 1 for p in args.split(";")] if args else [1, 1]
                row, col = parts[0] - 1, (parts[1] if len(parts) > 1 else 1) - 1
            elif op == "J" and args == "2":
                grid = [[" "] * COLS for _ in range(ROWS)]
            elif op == "K" and 0 <= row < ROWS:
                grid[row][col:] = [" "] * (COLS - col)
        elif token == b"\r":
            col = 0
        elif token == b"\n":
            row += 1
        elif not token.startswith(b"\033"):
            for ch in token.decode("utf-8", "replace"):
                if 0 <= row < ROWS and 0 <= col < COLS:
                    grid[row][col] = ch
                col += 1
    return ["".join(r).rstrip() for r in grid]


def pids(rows):
    """PIDs in the process rows (those below the column header)."""
    try:
        start = next(i for i, r in enumerate(rows) if r.lstrip().startswith("PID USER")) + 1
    except StopIteration:
        return None
    return [int(r.split()[0]) for r in rows[start:] if r.split() and r.split()[0].isdigit()
            and len(r.split()) > 4]


def ids(raw):
    """S, B and top's status, printed by the command after top ends."""
    m = re.search(rb"IDS (\d+) (\d+) (\d+)", raw.split(b"\033[?1049l", 1)[-1])
    return tuple(int(v) for v in m.groups()) if m else None


class TopSelection(unittest.TestCase):
    """S is an idle sleep, B a busy loop; both belong to this user."""

    def top(self, options, keys=()):
        command = ("sleep 300 & S=$!; while :; do :; done & B=$!; sleep 1; top "
                   + options + "; rc=$?; kill $S $B; printf 'IDS %s %s %s\\n' $S $B $rc")
        raw, status = run(command, keys)
        self.assertEqual(status, 0)
        found = ids(raw)
        self.assertIsNotNone(found, raw[-400:])
        s, b, rc = found
        self.assertEqual(rc, 0)
        rows = screen(raw)
        shown = pids(rows)
        self.assertIsNotNone(shown, rows)
        return rows, shown, s, b

    def test_pid(self):
        """r82-a2-007: top -p PID lists only that task and counts one."""
        rows, shown, s, _ = self.top("-n 1 -d 1 -p $S")
        self.assertEqual(shown, [s])
        self.assertIn(" procs 1 ", rows[0])
        # S's long command line is cut at the edge, not wrapped onto row 2.
        header = next(i for i, r in enumerate(rows) if r.lstrip().startswith("PID USER"))
        self.assertEqual(len([r for r in rows[header + 1:] if r.strip()]), 1, rows)

    def test_pid_list(self):
        rows, shown, s, b = self.top("-n 1 -d 1 -p $S,$B")
        self.assertEqual(sorted(shown), sorted([s, b]))

    def test_user(self):
        """r82-a2-007: top -u USER lists only that user's tasks."""
        rows, shown, s, b = self.top("-n 1 -d 1 -u $UID")
        self.assertIn(b, shown)   # the busy loop sorts first
        user = pwd.getpwuid(os.getuid()).pw_name[:8]
        others = [r for r in rows if r.split() and r.split()[0].isdigit()
                  and len(r.split()) > 4 and r.split()[1] != user]
        self.assertEqual(others, [])
        _, shown, _, _ = self.top("-n 1 -d 1 -u 2147483000")
        self.assertEqual(shown, [])

    def test_idle(self):
        """r82-a3-004: -i, and the i key, hide the idle sleep."""
        _, shown, _, b = self.top("-n 1 -d 1 -i -p $S,$B")
        self.assertEqual(shown, [b])
        rows, shown, _, b = self.top("-n 2 -d 9 -p $S,$B", ["i"])
        self.assertEqual(shown, [b])
        self.assertIn("idle tasks hidden", "\n".join(rows))


if __name__ == "__main__":
    unittest.main()
