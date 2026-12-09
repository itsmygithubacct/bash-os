#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""less options that change the display, compared with less 668:
--header=L,C,N (r93-a2-001); --proc-tab, --proc-return,
--proc-backspace and the --PROC-* forms (r93-a2-002); --modelines=N
takes the tab stops of a vim modeline (r93-a2-003); --status-col-width
(r93-a2-009); --mouse, --MOUSE and --wheel-lines (r93-a2-016); the
option commands -+X, -!X and -^PX (r93-a2-017); --redraw-on-quit
(r94-a2-007); --search-options=R (r94-a2-008).

Each case runs less from the bash-os binary (with an empty PATH, so the
builtin is used) on a 40x8 pseudo-terminal with -X, types the keys,
rebuilds the screen with a small terminal model, then quits.

Usage: python3 tests/less-options-display.py [BASH]"""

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


def run_less(command, keys, root, after_quit=False):
    """The screen after running COMMAND and typing KEYS (before q); with
    AFTER_QUIT, the screen of what less wrote once it left the alternate
    screen."""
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
    if after_quit:
        parts = bytes(out).split(b"\033[?1049l")
        if len(parts) == 1:
            cap = subprocess.run([BINARY, "-c", "builtin tinfo getstr rmcup xterm"],
                                 cwd=root, env=env, capture_output=True)
            if cap.returncode or not cap.stdout.strip():
                raise unittest.SkipTest("redraw-on-quit requires compiled xterm alternate-screen capabilities")
            raise AssertionError("less did not leave the xterm alternate screen")
        return screen(parts[-1])
    return screen(shown)

STATUS = re.compile(r"lines \d+-\d+/\d+")


def position(command, keys, root):
    """The last "lines A-B/N" that = shows after KEYS."""
    found = STATUS.findall("\n".join(run_less(command, keys + ["="], root)))
    return found[-1] if found else "NO-STATUS"


class LessOptionsDisplay(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-less-options-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "big.txt").write_text("".join(f"line {i}\n" for i in range(1, 61)))
        (self.root / "wide.txt").write_text(
            "".join(f"ID{i:02d}|{'x' * 60}|end{i:02d}\n" for i in range(1, 21)))
        (self.root / "s1.txt").write_text("alpha\nbeta\ngamma\n")
        (self.root / "ml.txt").write_text("# vim: set ts=4 :\na\tb\tc\n")
        (self.root / "ml2.txt").write_text("/* vi:ts=2 */\na\tb\n")
        (self.root / "ml3.txt").write_text("x\n# vim: ts=4:sw=2 tabstop=6\na\tb\tc\n")
        (self.root / "ctl.txt").write_bytes(b"a\tb\tc\nX\rY\r\nbo\bold u\b_n\n")

    def rows(self, command, keys, count):
        return run_less(command, keys, self.root)[:count]

    # r93-a2-001: --header=L,C,N.
    def test_header_lines(self):
        self.assertEqual(self.rows("less -X --header=2 big.txt", ["10g"], 3),
                         ["line 1", "line 2", "line 10"])

    def test_header_columns_stay_when_scrolled(self):
        first = self.rows("less -X -S --header=0,5 wide.txt", ["\033)"], 1)[0]
        self.assertTrue(first.startswith("ID01|x"), first)

    def test_header_first_line(self):
        self.assertEqual(self.rows("less -X --header=2,,5 big.txt", [], 3),
                         ["line 5", "line 6", "line 7"])

    def test_header_typed_in_less_starts_at_top_line(self):
        self.assertEqual(self.rows("less -X big.txt", ["10g", "--header\r", "2\r"], 3),
                         ["line 10", "line 11", "line 12"])

    # r93-a2-002: --proc-X handles X as without -U; --PROC-X shows it as ^X.
    def test_control_characters_with_U(self):
        self.assertEqual(self.rows("less -X -U ctl.txt", [], 3),
                         ["a^Ib^Ic", "X^MY^M", "bo^Hold u^H_n"])

    def test_proc_options_override_U(self):
        self.assertEqual(self.rows("less -X -U --proc-tab ctl.txt", [], 1), ["a       b       c"])
        self.assertEqual(self.rows("less -X -U --proc-return ctl.txt", [], 2)[1], "X^MY")
        self.assertEqual(self.rows("less -X -U --proc-backspace ctl.txt", [], 3)[2], "bold un")

    def test_upper_case_proc_options_show_controls(self):
        self.assertEqual(self.rows("less -X --PROC-TAB ctl.txt", [], 3),
                         ["a^Ib^Ic", "X^MY", "bold un"])
        self.assertEqual(self.rows("less -X --PROC-RETURN ctl.txt", [], 2)[1], "X^MY^M")
        self.assertEqual(self.rows("less -X --PROC-BACKSPACE ctl.txt", [], 3),
                         ["a       b       c", "X^MY", "bo^Hold u^H_n"])

    # r93-a2-003: --modelines=N reads ts= and tabstop= from a modeline.
    def test_modeline_set_form(self):
        self.assertEqual(self.rows("less -X --modelines=5 ml.txt", [], 2)[1], "a   b   c")

    def test_modeline_vi_form(self):
        self.assertEqual(self.rows("less -X --modelines=5 ml2.txt", [], 2)[1], "a b")

    def test_modeline_last_setting_counts(self):
        self.assertEqual(self.rows("less -X --modelines=2 ml3.txt", [], 3)[2], "a     b     c")

    def test_modeline_past_the_lines_read(self):
        self.assertEqual(self.rows("less -X --modelines=1 ml3.txt", [], 3)[2], "a       b       c")

    def test_modeline_needs_the_option(self):
        self.assertEqual(self.rows("less -X ml.txt", [], 2)[1], "a       b       c")

    # r93-a2-009: --status-col-width sets -J's column, 1 to 4 wide.
    def test_status_column_default(self):
        self.assertEqual(self.rows("less -X -J big.txt", ["ma"], 2), ["a line 1", "  line 2"])

    def test_status_column_width(self):
        self.assertEqual(self.rows("less -X -J --status-col-width=4 big.txt", ["ma"], 2),
                         ["a   line 1", "    line 2"])

    def test_status_column_width_limits(self):
        self.assertEqual(self.rows("less -X -J --status-col-width=0 big.txt", ["ma"], 2),
                         ["aline 1", " line 2"])
        self.assertEqual(self.rows("less -X -J --status-col-width=9 big.txt", ["ma"], 2),
                         ["a line 1", "  line 2"])

    # r93-a2-016: --mouse scrolls with the wheel (SGR and X10 reports).
    def test_mouse_wheel_down(self):
        down = "\033[<65;5;3M"
        self.assertEqual(position("less -X --mouse big.txt", [down, down], self.root), "lines 3-9/60")

    def test_mouse_wheel_lines(self):
        self.assertEqual(position("less -X --mouse --wheel-lines=3 big.txt", ["\033[<65;5;3M"],
                                  self.root), "lines 4-10/60")

    def test_mouse_wheel_up(self):
        self.assertEqual(position("less -X --mouse big.txt", ["20g", "\033[<64;5;3M"], self.root),
                         "lines 19-25/60")

    def test_mouse_x10_report(self):
        self.assertEqual(position("less -X --mouse big.txt", ["\033[Ma%#", "\033[Ma%#"], self.root),
                         "lines 3-9/60")

    def test_mouse_reversed(self):
        self.assertEqual(position("less -X --MOUSE big.txt", ["20g", "\033[<65;5;3M"], self.root),
                         "lines 19-25/60")

    def test_mouse_click_and_modified_wheel_ignored(self):
        keys = ["10g", "\033[<0;5;3M", "\033[<0;5;3m", "\033[<69;5;3M"]
        self.assertEqual(position("less -X --mouse big.txt", keys, self.root), "lines 10-16/60")

    # r93-a2-017: -+X resets X, -!X sets the opposite of its default, and
    # -^P changes an option with no message.
    def numbered(self, command, keys):
        screen = run_less(command, keys, self.root)
        # A message wider than the screen wraps (and scrolls it up a row).
        return [row for row in screen if re.match(r" *[0-9] [a-z]", row)], "".join(screen)

    def test_option_reset(self):
        rows, screen = self.numbered("less -X -N s1.txt", ["-+N"])
        self.assertEqual(rows, [])
        self.assertIn("Use line numbers", screen)

    def test_option_opposite_of_default(self):
        rows, screen = self.numbered("less -X s1.txt", ["-!N"])
        self.assertGreaterEqual(len(rows), 2)
        self.assertIn("Constantly display line numbers", screen)

    def test_option_without_message(self):
        rows, screen = self.numbered("less -X s1.txt", ["-\x10N"])
        self.assertEqual(len(rows), 3)
        self.assertNotIn("RETURN", screen)

    def test_option_commands_refuse_values(self):
        screen = "".join(run_less("less -X s1.txt", ["-+x"], self.root))
        self.assertIn('Cannot use "-+" or "--" for a string opt', screen)
        screen = "".join(run_less("less -X s1.txt", ["-!z"], self.root))
        self.assertIn('Can\'t use "-!" for a numeric option', screen)

    # r94-a2-007: --redraw-on-quit writes the last page again after
    # leaving the alternate screen (without -X).
    def test_redraw_on_quit(self):
        rows = run_less("less --redraw-on-quit s1.txt", [], self.root, after_quit=True)
        self.assertEqual(rows[:4], ["alpha", "beta", "gamma", ""])

    def test_redraw_on_quit_after_moving(self):
        # run_less types RETURN before q, so the last page starts at line 11.
        rows = run_less("less --redraw-on-quit big.txt", ["10g"], self.root, after_quit=True)
        self.assertEqual(rows[:7], [f"line {i}" for i in range(11, 18)])

    def test_no_redraw_without_option(self):
        rows = run_less("less s1.txt", [], self.root, after_quit=True)
        self.assertEqual("".join(rows), "")

    # r94-a2-008: --search-options=R takes every pattern literally.
    def test_search_options_literal(self):
        command = "less -X --search-options=R big.txt"
        self.assertEqual(position(command, ["/l.ne 3\r"], self.root), "lines 1-7/60")
        self.assertEqual(position(command, ["/line 3.\r"], self.root), "lines 1-7/60")
        self.assertEqual(position(command, ["/line 3\r", "n"], self.root), "lines 30-36/60")
        self.assertEqual(position("less -X big.txt", ["/l.ne 3\r"], self.root), "lines 3-9/60")


if __name__ == "__main__":
    unittest.main()
