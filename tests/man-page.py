#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""man on a terminal: the page goes through the pager that -P, MANPAGER or
PAGER names, in this order, with bold and underlined text and as wide as the
terminal; the builtin less shows it when none is named. A page that includes
itself comes to an end.

Usage: python3 tests/man-page.py [BASH]"""

import fcntl
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else "out/bash").resolve())
PAGE = ".TH PROBE 1\n.SH NAME\nprobe \\- a page\n.SH FILES\n.I name\nand\n.B more\n"


class ManTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "man1").mkdir()
        (self.root / "man1/probe.1").write_text(PAGE)

    def terminal(self, command, keys=b"", until=b"", **more):
        """What COMMAND writes on a terminal of 60 columns; KEYS are typed
        once UNTIL is there."""
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "TERM": "xterm",
               "MANPATH": str(self.root), "HOME": str(self.root), **more}
        pid, master = pty.fork()
        if not pid:
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("4H", 24, 60, 0, 0))
            os.execve(BINARY, ["bash", "--noprofile", "--norc", "-c", command], env)
        out, end = b"", time.monotonic() + 15
        while time.monotonic() < end:
            if not select.select([master], [], [], 0.2)[0]:
                continue
            try:
                data = os.read(master, 65536)
            except OSError:
                break
            if not data:
                break
            out += data
            if keys and until in out:
                os.write(master, keys)
                keys = b""
        else:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
            self.fail(f"{command} did not end: {out!r}")
        os.close(master)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 0, out)
        return out.decode().replace("\r\n", "\n")

    def test_the_named_pager_gets_the_page(self):
        text = self.terminal("man -P 'sed s/^/P:/' probe", MANPAGER="false", PAGER="false")
        self.assertIn("P:\033[1mNAME\033[0m\n", text)
        self.assertIn("P:       \033[4mname\033[24m and \033[1mmore\033[0m\n", text)
        self.assertEqual(len(text.split("\n")[-2].replace("\033[4m", "").replace("\033[24m", "")), 61)

    def test_order_of_the_variables(self):
        self.assertIn("M:", self.terminal("man probe", MANPAGER="sed s/^/M:/", PAGER="false"))
        self.assertIn("G:", self.terminal("man probe", PAGER="sed s/^/G:/"))
        self.assertIn("status 3", self.terminal("man probe; echo status $?", PAGER="false"))

    def test_the_prompt_names_the_page(self):
        text = self.terminal("man -P less probe", b"q", b"probe(1)")
        self.assertIn("page probe(1) line 1/9 (END)", text)

    def test_global_search_asks_before_the_next_page(self):
        (self.root / "man5").mkdir()
        (self.root / "man5/second.5").write_text(".TH SECOND 5\n.SH NAME\nsecond page\n")
        prompt = "--Man-- next: second(5) [ view (return) | skip (Ctrl-D) | quit (Ctrl-C) ]"
        for flags, key, view in [("-K", b"\n", True), ("-Ka", b"\x04", False)]:
            with self.subTest(flags=flags):
                text = self.terminal(f"man {flags} -P cat page", key, prompt.encode())
                self.assertEqual(text.count(prompt), 1)
                first, second = text.split(prompt)
                self.assertIn("a page", first)
                self.assertEqual("second page" in second, view)
                if not view:
                    self.assertEqual(second, "\n")

    def test_a_page_in_itself_ends(self):
        (self.root / "man1/self.1").write_text(PAGE + ".so man1/self.1\n")
        done = subprocess.run([BINARY, "--noprofile", "--norc", "-c", "man self"], capture_output=True, stdin=subprocess.DEVNULL,
                              env={"PATH": "/usr/bin:/bin", "MANPATH": str(self.root)}, timeout=10)
        self.assertEqual(done.returncode, 3, done.stderr)
        self.assertIn(b"recursive", done.stderr)
        self.assertLess(len(done.stdout), 5000)


if __name__ == "__main__":
    unittest.main()
