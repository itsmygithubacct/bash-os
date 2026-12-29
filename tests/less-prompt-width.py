#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""less keeps a prompt wider than the terminal on one row, as less 668
does: it shows the prompt's last columns, so the page does not scroll and
no line is lost (r97-a2-004; man in a narrow terminal lost its title row
and every page forward skipped a line).

Each case runs less from the bash-os binary (with an empty PATH, so the
builtin is used) on a 40x8 pseudo-terminal, types the keys, rebuilds the
screen with a small terminal model that wraps and scrolls, then quits.

Usage: python3 tests/less-prompt-width.py [BASH]"""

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


def run_less(command, keys, root, after_quit=False, env_extra=None, raw=False,
             winsize=(ROWS, COLS)):
    """The screen after running COMMAND and typing KEYS (before q); with
    AFTER_QUIT, the screen of what less wrote once it left the alternate
    screen."""
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", *winsize, 0, 0))
    env = {"PATH": "", "TERM": "xterm", "LC_ALL": "C.UTF-8",
           "HOME": str(root), "LESSHISTFILE": "-"}
    env.update(env_extra or {})

    def attach():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    process = subprocess.Popen([BINARY, "--noprofile", "--norc", "-c", command],
                               cwd=root, env=env, stdin=slave, stdout=slave,
                               stderr=slave, preexec_fn=attach)
    os.close(slave)
    out = bytearray()
    try:
        read_quiet(master, out)
        for key in keys:
            os.write(master, key.encode("latin1"))
            read_quiet(master, out)
        shown = bytes(out)
        os.write(master, b"\rq")
        read_quiet(master, out)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        os.close(master)
    if raw:
        return shown
    if after_quit:
        parts = bytes(out).split(b"\033[?1049l")
        return screen(parts[-1]) if len(parts) > 1 else None
    return screen(shown)


LONG = "This prompt is deliberately longer than forty columns wide"
NAME = "a-rather-long-file-name-for-the-probe.txt"


class LessPromptWidth(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-less-prompt-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        lines = "".join(f"L{i}\n" for i in range(1, 51))
        (self.root / "f").write_text(lines)
        (self.root / NAME).write_text(lines)
        (self.root / "page").write_text(
            "LS(1)        User Commands        LS(1)\n"
            + "".join(f"body {i}\n" for i in range(1, 41)))

    def test_long_prompt_keeps_first_line(self):
        rows = run_less(f"less -P'{LONG}' f", [], self.root)
        self.assertEqual(rows, [f"L{i}" for i in range(1, 8)] + [LONG[-COLS:]])

    def test_missing_dimension_keeps_the_other(self):
        # Relative overrides bring just the missing dimension's default
        # back to the size of the screen model.
        for size, env in [((0, COLS), {"LESS_LINES": str(ROWS - 24)}),
                          ((ROWS, 0), {"LESS_COLUMNS": str(COLS - 80)})]:
            with self.subTest(size=size):
                rows = run_less(f"less -P'{LONG}' f", [], self.root,
                                env_extra=env, winsize=size)
                self.assertEqual(rows, [f"L{i}" for i in range(1, ROWS)] + [LONG[-COLS:]])

    def test_long_prompt_pages_without_skipping(self):
        rows = run_less(f"less -P'{LONG}' f", [" "], self.root)
        self.assertEqual(rows, [f"L{i}" for i in range(8, 15)] + [LONG[-COLS:]])

    def test_prompt_of_exactly_the_width(self):
        rows = run_less("less -P" + "B" * COLS + " f", [], self.root)
        self.assertEqual(rows, [f"L{i}" for i in range(1, 8)] + ["B" * COLS])

    def test_short_prompt_unchanged(self):
        rows = run_less("less -P'Prompt one' f", [], self.root)
        self.assertEqual(rows[-1], "Prompt one")

    def test_long_and_medium_prompts(self):
        rows = run_less(f"less -M {NAME}", [], self.root)
        self.assertEqual(rows, [f"L{i}" for i in range(1, 8)]
                         + [f"{NAME} lines 1-7/50 11%"[-COLS:]])
        rows = run_less(f"less -m {NAME}", [], self.root)
        self.assertEqual(rows, [f"L{i}" for i in range(1, 8)] + [f"{NAME} 11%"[-COLS:]])
        rows = run_less(f"less {NAME}", [], self.root)
        self.assertEqual(rows[0], "L1")
        self.assertEqual(rows[-1], NAME[-COLS:])

    # r97-c-001: with several files, -m and -M keep their fields after
    # "(file N of M)", and the end of a file names the next one.
    def test_several_files_long_prompt(self):
        (self.root / "g").write_text("".join(f"{i}\n" for i in range(1, 51)))
        expect = [([], "f (file 1 of 2) lines 1-7/50 11%"),
                  ([" "], "f lines 8-14/50 25%"),
                  (["G"], "f lines 44-50/50 (END) - Next: g"),
                  (["G", ":n"], "g (file 2 of 2) lines 1-7/50 10%"),
                  (["G", ":n", "G"], "g lines 44-50/50 (END)")]
        for keys, prompt in expect:
            with self.subTest(keys=keys):
                self.assertEqual(run_less("less -M f g", keys, self.root)[-1], prompt)

    def test_several_files_medium_and_short_prompts(self):
        (self.root / "g").write_text("".join(f"{i}\n" for i in range(1, 51)))
        expect = [("-m", [], "f (file 1 of 2) 11%"), ("-m", [" "], "25%"),
                  ("-m", ["G"], "(END) - Next: g"), ("-m", [":n"], "g (file 2 of 2) 10%"),
                  ("", [], "f (file 1 of 2)"), ("", [" "], ":"),
                  ("", ["G"], "(END) - Next: g"), ("", [":n", "G"], "(END)")]
        for flag, keys, prompt in expect:
            with self.subTest(flag=flag, keys=keys):
                self.assertEqual(run_less(f"less {flag} f g", keys, self.root)[-1], prompt)

    def test_short_first_file_names_the_next(self):
        (self.root / "h").write_text("1\n2\n3\n")
        self.assertEqual(run_less("less -m h f", [], self.root)[-1],
                         "h (file 1 of 2) (END) - Next: f")

    # r97-c-004: a file shown again with :n, :p, :x or :e comes back at the
    # page it was left at, as in less 668; ++CMD still moves it, and a
    # file :d took off the list starts again at its top.
    def test_files_shown_again_keep_their_page(self):
        (self.root / "g").write_text("".join(f"{i}\n" for i in range(1, 51)))
        expect = [("-M f g", ["G", ":n", ":p"], "L44", "f (file 1 of 2) lines 44-50/50 (END) - Next: g"),
                  ("-M f g", ["20g", ":n", ":p"], "L20", "f (file 1 of 2) lines 20-26/50 50%"),
                  ("-M f g", ["G", ":n", ":x"], "L44", "f (file 1 of 2) lines 44-50/50 (END) - Next: g"),
                  ("-M f g", ["/L30\r", ":n", ":p"], "L30", "f (file 1 of 2) lines 30-36/50 71%"),
                  ("-M f g", ["20g", ":n", ":e f\r"], "L20", "f (file 1 of 2) lines 20-26/50 50%"),
                  ("-M ++3 f g", ["G", ":n", ":p"], "L3", "f (file 1 of 2) lines 3-9/50 14%"),
                  ("-M f g", ["G", ":n", ":p", ":d", ":e f\r"], "L1", "f (file 2 of 2) lines 1-7/50 11%")]
        for args, keys, top, prompt in expect:
            with self.subTest(args=args, keys=keys):
                rows = run_less(f"less {args}", keys, self.root)
                self.assertEqual((rows[0], rows[-1]), (top, prompt[-COLS:]))

    def test_manual_page_keeps_its_title_row(self):
        rows = run_less("less page", [], self.root, env_extra={"BASHOS_MAN_PAGER": "1"})
        self.assertEqual(rows[0], "LS(1)        User Commands        LS(1)")
        self.assertEqual(rows[6], "body 6")
        self.assertTrue(rows[-1].endswith("(press h for help or q to quit)"), rows[-1])
        self.assertEqual(len(rows[-1]), COLS)

    def test_wide_character_cut_in_two_is_a_space(self):
        prompt = "\u754c" * 21 + "x"
        out = run_less(f"less -P'{prompt}' f", [], self.root, raw=True).decode("utf-8")
        self.assertIn(" " + "\u754c" * 19 + "x", out)
        self.assertNotIn("\u754c" * 20 + "x", out)


if __name__ == "__main__":
    unittest.main()
