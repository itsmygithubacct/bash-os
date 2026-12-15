#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""less terminal and file-reload behaviour compared with less 668: ^S
reaches less with flow control off, and the setting comes back on exit
(r94-a2-009); R reads a grown file again (r94-a2-010); --follow-name
makes F show a new file put under the name (r94-a2-011); --quotes sets
the quote characters of :e's file names (r94-a2-012).

Each case runs less from the bash-os binary on a 60x8 pseudo-terminal,
types the keys (a callable in the list is run instead, to change the
file while less shows it), then = and q, and checks the last
"lines X-Y" report. big.txt is "line 1" .. "line 60".

Usage: python3 tests/less-session-reload.py [BASH]"""

import fcntl
import os
from pathlib import Path
import pty
import re
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else "out/bash").resolve())
ROWS, COLS = 8, 60
CSI = re.compile(rb"\033\[[0-9;?]*[A-Za-z]|\033[=>]")
STATUS = re.compile(r"((?:\(file \d+ of \d+\) )?lines \d+-\d+(?:/\d+)?)")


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


def run_less(command, keys, root):
    """The text painted after the keys and =, without escapes, the exit
    status, and the terminal's input flags after less has quit."""
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    attrs = termios.tcgetattr(slave)
    attrs[0] |= termios.IXON
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    env = {"PATH": "/usr/bin:/bin", "TERM": "xterm", "LC_ALL": "C.UTF-8",
           "HOME": str(root), "LESSHISTFILE": "-"}

    def attach():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    process = subprocess.Popen([BINARY, "--noprofile", "--norc", "-c", command],
                               cwd=root, env=env, stdin=slave, stdout=slave,
                               stderr=slave, preexec_fn=attach)
    out = bytearray()
    iflag = None
    try:
        read_quiet(master, out)
        for key in keys + ["="]:
            if callable(key):
                key()
                continue
            os.write(master, key.encode("latin1"))
            read_quiet(master, out)
        os.write(master, b"\rq")
        read_quiet(master, out)
        code = process.wait(timeout=5)
        iflag = termios.tcgetattr(slave)[0]
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        os.close(slave)
        os.close(master)
    text = CSI.sub(b" ", bytes(out)).decode("utf-8", "replace")
    found = STATUS.findall(text)
    return (found[-1] if found else "NO-STATUS"), code, iflag


class LessSessionReload(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-less-reload-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "big.txt").write_text("".join(f"line {i}\n" for i in range(1, 61)))
        (self.root / "s1.txt").write_text("alpha\nbeta\ngamma\n")
        (self.root / "x y.txt").write_text("".join(f"line {i}\n" for i in range(1, 61)))

    def pos(self, keys, command="less big.txt"):
        found, code, _ = run_less(command, keys, self.root)
        self.assertEqual(code, 0)
        return found

    def append(self, name, text):
        return lambda: (self.root / name).open("a").write(text)

    # r94-a2-009: ^S is not taken as XOFF; at the prompt it is the ^S N
    # sub-pattern modifier; the terminal's IXON comes back on exit.
    def test_ctrl_s_does_not_stop_output(self):
        self.assertEqual(self.pos(["\x13", "G"]), "lines 54-60/60")

    def test_ctrl_s_search_modifier(self):
        self.assertEqual(self.pos(["/\x132line 5\r"]), "lines 5-11/60")

    def test_flow_control_restored(self):
        _, code, iflag = run_less("less big.txt", ["G"], self.root)
        self.assertEqual(code, 0)
        self.assertTrue(iflag & termios.IXON)

    # r94-a2-010: R reads the file again; without a change it stays put.
    def test_R_reads_appended_lines(self):
        (self.root / "c.txt").write_text("alpha\nbeta\ngamma\n")
        self.assertEqual(self.pos([self.append("c.txt", "added\n"), "R", "G"],
                                  "less c.txt"), "lines 1-4/4")

    def test_without_R_the_old_lines_stay(self):
        (self.root / "c.txt").write_text("alpha\nbeta\ngamma\n")
        self.assertEqual(self.pos([self.append("c.txt", "added\n"), "G"],
                                  "less c.txt"), "lines 1-3/3")

    def test_R_keeps_the_place(self):
        self.assertEqual(self.pos(["20g", self.append("big.txt", "line 61\n"), "R"]),
                         "lines 20-26/61")

    # r94-a2-011: --follow-name opens the name again during F.
    def rotate(self, name):
        def go():
            (self.root / name).rename(self.root / (name + ".old"))
            (self.root / name).write_text("n1\nn2\nn3\n")
            time.sleep(0.6)
        return go

    def test_follow_name_reopens(self):
        (self.root / "a.txt").write_text("f1\nf2\n")
        self.assertEqual(self.pos(["F", self.rotate("a.txt"), "\x03"],
                                  "less --follow-name a.txt"), "lines 1-3/3")

    def test_follow_keeps_the_renamed_file(self):
        (self.root / "a.txt").write_text("f1\nf2\n")
        self.assertEqual(self.pos(["F", self.rotate("a.txt"), "\x03"],
                                  "less a.txt"), "lines 1-2/2")

    # r94-a2-012: --quotes=CC and --quotes=C quote :e's file names.
    def test_quotes_open_and_close(self):
        self.assertEqual(self.pos([":e<x y.txt>\r"], "less '--quotes=<>' s1.txt"),
                         "(file 2 of 2) lines 1-7/60")

    def test_quotes_one_character(self):
        self.assertEqual(self.pos([":e|x y.txt|\r"], "less '--quotes=|' s1.txt"),
                         "(file 2 of 2) lines 1-7/60")

    def test_quotes_default(self):
        self.assertEqual(self.pos([':e"x y.txt"\r'], "less s1.txt"),
                         "(file 2 of 2) lines 1-7/60")


if __name__ == "__main__":
    unittest.main()
