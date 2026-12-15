#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""less -N under an &pattern filter shows each line's number in the file,
as less 668 does, not the position of the line in the filtered view
(r90-a2-003).

Each case runs `less -X -N f30` from the bash-os binary on an 80x24
pseudo-terminal, types the keys, then q, and checks the numbered lines
painted. f30 is "line 1" .. "line 30".

Usage: python3 tests/less-filter-numbers.py [BASH]"""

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
ROWS, COLS = 24, 80
CSI = re.compile(rb"\033\[[0-9;?]*[A-Za-z]|\033[=>]")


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


def run_less(args, keys, root, rows=ROWS, manual=False, raw=False):
    """The text less paints after the last key, before q, without escapes."""
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, COLS, 0, 0))
    env = {"PATH": "", "TERM": "xterm", "LC_ALL": "C.UTF-8", "HOME": str(root),
           "LESSHISTFILE": "-"}

    if manual:
        env["BASHOS_MAN_PAGER"] = "1"

    def attach():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    process = subprocess.Popen([BINARY, "--noprofile", "--norc", "-c", f"less {args}"],
                               cwd=root, env=env, stdin=slave, stdout=slave,
                               stderr=slave, preexec_fn=attach)
    os.close(slave)
    out = bytearray()
    try:
        read_quiet(master, out)
        mark = 0
        for key in keys:
            mark = len(out)
            os.write(master, key.encode())
            read_quiet(master, out)
        page = bytes(out[mark:])
        os.write(master, b"q")
        read_quiet(master, out)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        os.close(master)
    if raw:
        return page
    return CSI.sub(b"", page).replace(b"\r", b"").decode()


def numbered(text):
    """(number, text) for each -N line in TEXT."""
    return [(int(m.group(1)), m.group(2))
            for m in re.finditer(r"^ *(\d+) (line \d+)$", text, re.M)]


class LessFilterNumbers(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-less-filter-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "f30").write_text("".join(f"line {i}\n" for i in range(1, 31)))

    def test_filtered_prompt(self):
        # The page holds 23 matches. Percentages use original bytes.
        data = "".join(f"{i}\n" for i in range(1, 201))
        (self.root / "numbers").write_text(data)
        matches = [i for i in range(1, 201) if "1" in str(i)]
        last = matches[ROWS - 2]
        percent = round(100 * sum(len(f"{i}\n") for i in range(1, last + 1)) / len(data))
        for opt, prompt in [("", ":"), ("-m", f"{percent}%"),
                            ("-M", f"numbers lines 1-{last}/200 {percent}%")]:
            page = run_less(f"-X {opt} numbers", ["&1", "\r"], self.root)
            self.assertIn("& " + prompt, page)

    def test_pipe_waits_before_redraw(self):
        page = run_less("-X f30", ["|.echo PIPEOUT", "\r"], self.root)
        self.assertRegex(page, r"PIPEOUT\n\|done  \(press RETURN\)")
        self.assertNotIn("line 1\n", page)

    def test_filtered_info(self):
        (self.root / "f").write_text("".join(f"line {i}\n" for i in range(1, 101)))
        for info in ("=", ":f"):
            page = run_less("-X f", ["&5\r", "G", info], self.root, rows=10)
            self.assertIn("f lines 55-95/100 byte 792/792 (END)", page)

    def test_filter_skips_hidden_bytes_before_next_row(self):
        (self.root / "f").write_text("".join(f"line {i}\n" for i in range(1, 201)))
        page = run_less("-X -M f", ["&5\r"], self.root)
        self.assertIn("& f lines 5-135/200 70%", page)
        info = run_less("-X f", ["&5\r", "="], self.root)
        self.assertIn("lines 5-135/200 byte 1188/1692 70%", info)

    def test_partial_filtered_page_includes_hidden_tail(self):
        for n, bottom in [(26, 26), (28, 27)]:
            (self.root / "f").write_text("".join(
                ("keep" if i % 3 == 0 else "drop") + f" {i}\n" for i in range(1, n + 1)))
            for extra in ([], ["="]):
                text = run_less("-X -M f", ["&keep\r"] + extra, self.root, rows=10)
                self.assertIn(f"lines 3-{bottom}/{n}", text)
            text = run_less("-X -M f", ["&absent\r"], self.root, rows=10)
            self.assertIn(f"lines {n}-{n}/{n}", text)

    def test_short_filter_bottom_alignment(self):
        (self.root / "f").write_text("m1\nx\nm2\n" + "".join(f"{n}\n" for n in range(1, 31)))
        for keys, end in [(["G"], 3), (["G", "="], 3), (["G", ":f"], 3),
                          (["G", "g", "="], 33), (["G", " ", "="], 33)]:
            page = run_less("-X -M f", ["&^m\r"] + keys, self.root, rows=10)
            self.assertIn(f"lines 1-{end}/33", page)
            if keys[-1] in ("=", ":f"):
                self.assertIn("byte 89/89 (END)", page)

    def test_bottom_aligned_hidden_prefix(self):
        (self.root / "f").write_text("".join(
            ("hit" if n % 10 == 0 and n <= 60 else "no") + "\n" for n in range(1, 101)))
        for keys, span in [(["="], "10-100"), (["G"], "1-60"),
                           (["G", "="], "1-60"), (["G", "g", ":f"], "1-100")]:
            page = run_less("-X -M f", ["&hit\r"] + keys, self.root, rows=10)
            self.assertIn(f"lines {span}/100", page)

    def test_filtered_jump(self):
        (self.root / "f").write_text("".join(f"line {i}\n" for i in range(1, 101)))
        for jump in ("50%", "50p", "50g"):
            page = run_less("-X -M f", ["&9\r", jump], self.root, rows=10)
            self.assertIn("& f lines 49-93/100 93%", page)

    def test_overstrike_search(self):
        for word in ("NEEDLE", "café"):
            for text in ("".join(c + "\b" + c for c in word),
                         "".join("_\b" + c for c in word),
                         "".join(c + "\b_" for c in word)):
                (self.root / "bold").write_text("row\n" * 14 + text + "\n" + "row\n" * 25)
                page = run_less("-X -M bold", ["/" + word, "\r"], self.root, rows=10)
                self.assertIn("bold lines 15-23/40", page)

    def test_manual_percentage_after_search(self):
        data = "TEST(1)\n" + "".join(f"o{i}\n" for i in range(1, 100))
        (self.root / "manual").write_text(data)
        page = run_less("-X manual", ["/o20", "\r"], self.root, rows=10, manual=True)
        self.assertRegex(page, r"Manual page test\(1\) line 21/100 \d+%")

    def test_manual_percentage_after_end(self):
        data = "TEST(1)\n" + "body\n" * 99
        (self.root / "manual").write_text(data)
        page = run_less("-X manual", ["G", "g"], self.root, rows=10, manual=True)
        self.assertIn("Manual page test(1) line 1/100 10% (press h", page)

    def test_highlight_preserves_overstrike_style(self):
        for word, style in [("a\bab\bb", b"1"), ("_\ba_\bb", b"4")]:
            (self.root / "styled").write_text("intro\n" + word + "\n")
            page = run_less("-X styled", ["/ab", "\r"], self.root, raw=True)
            self.assertIn(b"\033[" + style + b"m\033[7mab", page)

    def test_manual_info_omits_temporary_path(self):
        (self.root / "f30").write_text("TEST(1)\n" + "body\n" * 29)
        page = run_less("-X f30", ["="], self.root, manual=True)
        self.assertNotIn("f30 lines", page)
        self.assertIn("lines 1-23/30", page)

    def test_filter_keeps_file_numbers(self):
        got = numbered(run_less("-X -N f30", ["&7", "\r"], self.root))
        self.assertEqual(got, [(7, "line 7"), (17, "line 17"), (27, "line 27")])

    def test_negated_filter_keeps_file_numbers(self):
        got = numbered(run_less("-X -N f30", ["&!1", "\r"], self.root))
        self.assertEqual(got[:3], [(2, "line 2"), (3, "line 3"), (4, "line 4")])
        self.assertIn((20, "line 20"), got)
        self.assertNotIn((19, "line 20"), got)

    def test_cleared_filter_numbers_every_line(self):
        # The line at the top stays there, as in less 668 (r98-a2-004).
        got = numbered(run_less("-X -N f30", ["&7", "\r", "&", "\r"], self.root))
        self.assertEqual(got[:3], [(7, "line 7"), (8, "line 8"), (9, "line 9")])


if __name__ == "__main__":
    unittest.main()
