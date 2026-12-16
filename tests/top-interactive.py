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
                                   env={"PATH": "/usr/bin:/bin", "TERM": "xterm", "LC_ALL": "C", "HOME": root},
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


END = b"\033[?25h\033[999;1H"
START = b"\033[H\033[2J"
SEQ = re.compile(rb"\033\[([0-9;?]*)([A-Za-z])|\033[()][0-9A-Za-z]|\033[=>]|[\r\n]|[^\033\r\n]+")


def screen(raw):
    """The rows of the last screen drawn before top ended (cursor shown)."""
    raw = raw.split(END, 1)[0]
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
    m = re.search(rb"IDS (\d+) (\d+) (\d+)", raw.split(END, 1)[-1])
    return tuple(int(v) for v in m.groups()) if m else None


class TopSelection(unittest.TestCase):
    """S is an idle sleep, B a busy loop; both belong to this user."""

    def top(self, options, keys=(), last=False):
        command = ("sleep 300 & S=$!; while :; do :; done & B=$!; sleep 1; top "
                   + options + "; rc=$?; kill $S $B; printf 'IDS %s %s %s\\n' $S $B $rc")
        raw, status = run(command, keys)
        self.assertEqual(status, 0)
        found = ids(raw)
        self.assertIsNotNone(found, raw[-400:])
        s, b, rc = found
        self.assertEqual(rc, 0)
        rows = screen(raw.split(START)[-1] if last else raw)
        shown = pids(rows)
        self.assertIsNotNone(shown, rows)
        return rows, shown, s, b

    def test_pid(self):
        """r82-a2-007: top -p PID lists only that task and counts one."""
        rows, shown, s, _ = self.top("-n 1 -d 1 -p $S")
        self.assertEqual(shown, [s])
        self.assertTrue(rows[1].startswith("Tasks:   1 total,"), rows)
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
        _, shown, _, b = self.top("-n 2 -d 9 -p $S,$B", ["i"])
        self.assertEqual(shown, [b])

    def test_layout(self):
        """r134-a5-030: the summary and columns of procps top."""
        rows, _, _, _ = self.top("-n 1 -p $S,$B")
        self.assertRegex(rows[0], r"^top - \d\d:\d\d:\d\d up .*, +\d+ users?,  load average: ")
        self.assertEqual(rows[1], "Tasks:   2 total,   1 running,   1 sleeping,   0 stopped,   0 zombie")
        self.assertRegex(rows[2], r"^%Cpu\(s\): *[\d.]+ us, .* st$")
        self.assertRegex(rows[3], r"^MiB Mem : .* total, .* free, .* used, .* buff/cache$")
        self.assertRegex(rows[4], r"^MiB Swap: .* total, .* free, .* used\. .* avail Mem$")
        self.assertEqual(rows[5], "")
        self.assertEqual(rows[6], "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND")

    def test_delays(self):
        """r134-a5-032, r134-a6-013: fractions of a second, with or without a 0."""
        for delay in (".2", "0.5", "0"):
            _, shown, s, _ = self.top(f"-n 3 -d {delay} -p $S")
            self.assertEqual(shown, [s])

    def test_width(self):
        """r134-a6-014: -w limits the line; a column that does not fit is left out."""
        rows, _, _, _ = self.top("-n 1 -w 60 -p $S")
        self.assertLessEqual(max(map(len, rows)), 60)
        self.assertTrue(rows[6].endswith(" %CPU"), rows[6])

    def test_summary_keys(self):
        """l, t, m and 1 change the summary."""
        rows, _, _, _ = self.top("-n 5 -d 60 -p $S", ["l", "t", "m", "1"])
        self.assertTrue(rows[0].startswith("Tasks:"), rows)
        self.assertRegex(rows[1], r"^%Cpu0 +: +[\d.]+/[\d.]+ +\d+\[[| ]+\]$")
        self.assertTrue(any(re.match(r"MiB Swap: *[\d.]+/[\d.]+ +\[", r) for r in rows), rows)

    def test_fields_and_tree(self):
        """f adds a field; V indents a child below its parent."""
        rows, _, _, _ = self.top("-n 3 -d 60 -p $$,$S", ["V", "f\033[F d q".replace(" ", "")])
        self.assertTrue(rows[6].rstrip().endswith("nsTIME"), rows)
        self.assertTrue(any("`- sleep" in r for r in rows), rows)

    def test_saved_settings(self):
        """W keeps the settings; the next top starts with them."""
        rows, _, _, _ = self.top("-d 60 -p $S; top -n 1 -d 60 -p $S", ["l", "W", "q"], last=True)
        self.assertTrue(rows[0].startswith("Tasks:"), rows)

    def test_saved_windows_and_filters(self):
        """The filters are saved as procps writes them, and batch mode shows
        every window when that was the view."""
        command = ("top -d 60 -p $$; printf 'RC:'; sed -n '/^begin/,$p' .config/procps/toprc;"
                   " printf 'BATCH:'; top -b -n 1 -p $$")
        raw, status = run(command, ["A", "oPID=1\r", "O!COMMAND=top\r", "W", "q"], wait=12.0)
        self.assertEqual(status, 0)
        text = raw.decode("utf-8", "replace").replace("\r", "")
        self.assertIn("RC:begin: saved other filter data -------------------\n"
                      "window #0, osel_tot=2\n\ttype=79,\tfilter=!COMMAND=top\n\ttype=111,\tfilter=PID=1\n"
                      "end  : saved other filter data -------------------\nBATCH:", text)
        batch = text.split("BATCH:")[1]
        self.assertEqual([r[0] for r in batch.splitlines() if re.match(r"[1-4] *PID ", r)], list("1234"), batch)

    def test_conflicting_selections(self):
        raw, status = run("top -b -n 1 -u root -p 1")
        self.assertEqual((raw, status), (b"top: conflicting process selections (U/p/u)\r\n", 1))


if __name__ == "__main__":
    unittest.main()
