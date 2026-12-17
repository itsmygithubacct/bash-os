#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""less on a terminal: where searches start, paging at the end of the
file, runtime options, sideways scrolling and prompt percentages, as in
less 668.

Each case runs `less ARGS FILE` from the bash-os binary on an 80x24
pseudo-terminal (TERM=xterm, C.UTF-8), types the keys one at a time, and
checks the screen it then shows: its first row and its prompt. The
expected values were taken from Debian's less 668 on the same terminal.
FILE is "line 1" .. "line 60", with " needle" after line 30.

Usage: python3 tests/less-search-paging.py [BASH]"""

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

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pager_screen import Screen

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else "out/bash").resolve())
ROWS, COLS = 24, 80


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


def run_less(args, keys, root, files=("f60",)):
    """The bytes less writes while KEYS are typed, before q."""
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    env = {"PATH": "", "TERM": "xterm", "LC_ALL": "C.UTF-8", "HOME": str(root),
           "LESSHISTFILE": "-"}

    def attach():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    process = subprocess.Popen([BINARY, "--noprofile", "--norc", "-c",
                                f"less {args} {' '.join(files)}"], cwd=root, env=env,
                               stdin=slave, stdout=slave, stderr=slave, preexec_fn=attach)
    os.close(slave)
    out = bytearray()
    try:
        read_quiet(master, out)
        for key in keys:
            os.write(master, key.encode() if isinstance(key, str) else key)
            read_quiet(master, out)
        screen = bytes(out)
        os.write(master, b"q")
        read_quiet(master, out)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        os.close(master)
    return screen


def last_screen(raw):
    """(screen rows, prompt) of the screen RAW draws."""
    screen = Screen(ROWS, COLS)
    screen.feed(raw.decode())
    rows = screen.text()
    return rows[:-1], rows[-1]


class LessSearchPaging(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-less-paging-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        lines = [f"line {i}" + (" needle" if i == 30 else "") for i in range(1, 61)]
        (self.root / "f60").write_text("\n".join(lines) + "\n")
        (self.root / "f2").write_text("two-a\ntwo-b\n")

    def check(self, cases, row=0, files=("f60",)):
        """Each case: the line on screen row ROW (0 is the top) and the prompt."""
        for name, args, keys, line, prompt in cases:
            with self.subTest(name=name):
                lines, got = last_screen(run_less(args, keys, self.root, files))
                self.assertEqual((lines[row], got), (line, prompt))

    def test_search_start_and_count(self):
        """r76-a2-003: a new forward search starts at the top line, a
        backward one at the bottom line; -a skips the screen; n starts after
        the target; a count picks the Nth match."""
        self.check([
            ("forward-includes-top", "", ["/line 1\r"], "line 1", ":"),
            ("n-after-target", "", ["/line 1\r", "n"], "line 10", ":"),
            ("a-skips-screen", "-a", ["/line 1\r"], "line 1",
             "Pattern not found  (press RETURN)"),
            ("a-finds-below", "-a", ["/line 3\r"], "line 30 needle", ":"),
            ("backward-includes-bottom", "", ["G", "?line 5\r"], "line 59", "(END)"),
            ("count-forward", "", ["2", "/line 2\r"], "line 20", ":"),
            ("count-backward", "", ["G", "2", "?line 4\r"], "line 48", "(END)"),
            ("count-n", "", ["/line 2\r", "3", "n"], "line 22", ":"),
            ("toggle-a", "", ["-", "a"], "line 1",
             "Search skips displayed screen  (press RETURN)"),
            ("toggle-a-search", "", ["-", "a", "\r", "/line 1\r"], "line 1",
             "Pattern not found  (press RETURN)"),
        ])

    def test_forward_stops_at_end(self):
        """r76-a2-004: forward commands keep the last full page (top line 38
        of 60 in 23 rows) instead of scrolling past the end; ESC-SPACE may
        still go past it, and -c pages a whole window."""
        self.check([
            ("G-space", "", ["G", " "], "line 38", "(END)"),
            ("space-x3", "", [" ", " ", " "], "line 38", "(END)"),
            ("G-f", "", ["G", "f"], "line 38", "(END)"),
            ("G-ctrl-f", "", ["G", "\x06"], "line 38", "(END)"),
            ("G-j", "", ["G", "j"], "line 38", "(END)"),
            ("near-end-d", "", ["30g", "d"], "line 38", "(END)"),
            ("count-space", "", ["G", "100 "], "line 38", "(END)"),
            ("esc-space", "", ["G", "\033 "], "line 60", "(END)"),
            ("c-space-x3", "-c", [" ", " ", " "], "line 47", "(END)"),
            ("c-G-space", "-c", ["G", " "], "line 38", "(END)"),
            ("page-back-unchanged", "", [" ", " ", "b"], "line 15", ":"),
        ])
        # --header 2: the body below the two header lines clamps the same way.
        self.check([
            ("header-space-x2", "--header 2", [" ", " "], "line 40", "(END)"),
            ("header-G", "--header 2", ["G"], "line 40", "(END)"),
            ("c-header-space-x2", "-c --header 2", [" ", " "], "line 40", "(END)"),
        ], row=2)

    def test_runtime_options_follow_and_percent(self):
        """r76-a2-005: -j typed at run time takes effect; ^X leaves F; the
        =, -M and -m percentages round the byte past the bottom line."""
        self.check([
            ("runtime-j", "", ["-", "j", "5\r", "/needle\r"], "line 26", ":"),
            ("startup-j", "-j5", ["/needle\r"], "line 26", ":"),
            ("runtime-j-invalid", "", ["-", "j", "x\r"], "line 1",
             "Invalid number  (press RETURN)"),
            ("show-j", "-j5", ["_", "j"], "line 1",
             "Position target at screen line 5  (press RETURN)"),
            ("equals-first-page", "", ["="], "line 1",
             "f60 lines 1-23/60 byte 175/478 37%  (press RETURN)"),
            ("equals-at-end", "", ["G", "="], "line 38",
             "f60 lines 38-60/60 byte 478/478 (END)  (press RETURN)"),
            ("M-first-page", "-M", [], "line 1", "f60 lines 1-23/60 37%"),
            ("m-first-page", "-m", [], "line 1", "f60 37%"),
            ("m-later", "-m", ["30g"], "line 30 needle", "87%"),
            ("follow-ctrl-x-back", "+F", ["\x18", "b"], "line 15", ":"),
        ])
        self.check([("follow-ctrl-x", "+F", ["\x18"], "two-b", "f2 (END)")], row=21, files=("f2",))
        raw = run_less("+F", [], self.root, ("f2",))
        self.assertIn(b"Waiting for data... (^X or interrupt to abort)", raw)

    def test_scroll_window(self):
        """r78-a2-013: -z N sets how far SPACE, f, b and ESC-SPACE move and
        leaves the page a full screen; a negative N is the terminal height
        less N; N z and N w set the window from then on."""
        self.check([
            ("z5-space", "-z5", [" "], "line 6", ":"),
            ("z-4-space", "-z-4", [" "], "line 21", ":"),
            ("z5-f-b", "-z5", ["f", "f", "b"], "line 6", ":"),
            ("z5-G-b", "-z5", ["G", "b"], "line 33", ":"),
            ("z5-esc-space", "-z5", ["\033 "], "line 6", ":"),
            ("window-long", "--window=4", [" "], "line 5", ":"),
            ("count-z-sticks", "", ["3z", " "], "line 7", ":"),
            ("too-negative", "-z-30", [" "], "line 1", ":"),
        ])
        # The page under -z5 still fills the 23 text rows.
        self.check([("z5-full-page", "-z5", [" "], "line 28", ":")], row=22)

    def test_meta_keys(self):
        """r78-a2-014: ESC-<, ESC->, ESC-{ and ESC-} work when ESC and the
        key arrive in one read (an Alt/Meta key) as well as one at a time;
        a lone ESC waits for its key and a second ESC cancels it."""
        wide = "".join("row%d " % i + "".join("%02d-" % j for j in range(40)) + "\n"
                       for i in range(1, 4))
        (self.root / "wide").write_text(wide)
        end = "3-14-15-16-17-18-19-20-21-22-23-24-25-26-27-28-29-30-31-32-33-34-35-36-37-38-39-"
        start = "row1 " + "".join("%02d-" % j for j in range(25))[:-1] + ">"
        self.check([
            ("meta-gt", "", ["\033>"], "line 38", "(END)"),
            ("meta-lt", "", ["G", "\033<"], "line 1", ":"),
            ("split-gt", "", ["\033", ">"], "line 38", "(END)"),
            ("esc-unbound", "", ["\033", "j"], "line 1", ":"),
            ("esc-esc-cancels", "", ["\033", "\033", "j"], "line 2", ":"),
        ])
        self.check([
            ("meta-rbrace", "-S", ["\033}"], end, "(END)"),
            ("split-rbrace", "-S", ["\033", "}"], end, "(END)"),
            ("meta-lbrace", "-S", ["\033)", "\033{"], start, "(END)"),
        ], files=("wide",))

    def test_tabs_scrolled(self):
        """r78-a2-015: tab stops count from the start of the line, also
        when -S has scrolled it sideways."""
        (self.root / "tabbed").write_text("a\tb\t" + "z" * 100 + "Q\n")
        self.check([
            ("x4-right", "-S -x4", ["\033)"], "z" * 68 + "Q", "(END)"),
            ("x2-6-rbrace", "-S -x2,6", ["\033}"], "z" * 79 + "Q", "(END)"),
            ("default-shift-5", "-S -#5", ["\033)"], "   b       " + "z" * 68 + ">", "(END)"),
        ], files=("tabbed",))


    def test_runtime_tab_stops(self):
        """r79-a2-008: -x typed while paging reads new stops at a "Tab
        stops: " prompt (a value with no stop keeps the old ones), and _x or
        an empty value reports them in less 668's words."""
        (self.root / "tabs").write_text("a\tb\tc\td\n")
        self.check([
            ("runtime-x4", "", ["-", "x", "4\r"], "a   b   c   d", "(END)"),
            ("runtime-x-list", "", ["-", "x", "3,5\r"], "a  b c d", "(END)"),
            ("runtime-x-empty", "-x4", ["-", "x", "\r"], "a   b   c   d",
             "Tab stops every 4 spaces  (press RETURN)"),
            ("runtime-x0", "-x4", ["-", "x", "0\r"], "a   b   c   d", "(END)"),
            ("show-x", "-x4", ["_", "x"], "a   b   c   d",
             "Tab stops every 4 spaces  (press RETURN)"),
            ("show-x-list", "-x2,6", ["_", "x"], "a b   c   d",
             "Tab stops 2,6 and then every 4 spaces  (press RETURN)"),
            ("show-x-default", "", ["_", "x"], "a       b       c       d",
             "Tab stops every 8 spaces  (press RETURN)"),
        ], files=("tabs",))
        raw = run_less("", ["-", "x"], self.root, ("tabs",))
        self.assertIn(b"Tab stops: ", raw)

    def test_shift_without_chop(self):
        """r79-a2-009: ESC-), ESC-( and ESC-} scroll sideways without -S
        too; shifted lines are chopped until the view is back at the first
        column, and toggling -S keeps the shift."""
        line = "row1 " + "".join("%02d-" % j for j in range(40))
        (self.root / "wide").write_text("".join(
            "row%d " % i + "".join("%02d-" % j for j in range(40)) + "\n" for i in range(1, 4)))
        end = "3-14-15-16-17-18-19-20-21-22-23-24-25-26-27-28-29-30-31-32-33-34-35-36-37-38-39-"
        self.check([
            ("right", "", ["\033)"], line[40:119] + ">", "(END)"),
            # Back at the first column the line folds again.
            ("right-left", "", ["\033)", "\033("], line[:80], "(END)"),
            ("rbrace", "", ["\033}"], end, "(END)"),
            ("right-lbrace", "", ["\033)", "\033{"], line[:80], "(END)"),
            ("right-toggle-S", "", ["\033)", "-", "S", "\r"], line[40:119] + ">", "(END)"),
        ], files=("wide",))

    def test_escaped_digit_letters(self):
        (self.root / "letters").write_text("first\n12\nno-digit\n")
        files = ("letters",)
        raw = run_less("", [r"/\d" + "\r"], self.root, files)
        self.assertEqual(last_screen(raw)[0][0], "no-digit")
        self.assertIn(b"Pattern not found", run_less("", [r"/\D" + "\r"], self.root, files))
        for pattern, match in [(r"&\d", "no-digit"), ("&[[:digit:]]", "12")]:
            with self.subTest(pattern=pattern):
                raw = run_less("", [pattern + "\r"], self.root, files)
                self.assertEqual(last_screen(raw)[0][0], match)

    def test_filter_modifiers(self):
        """r80-a2-013: & keeps the matching lines; with ! or ^N only the
        lines that do not match, and ^R takes the pattern literally."""
        for keys, first in [("&needle\r", "line 30 needle"), ("&!1\r", "line 2"),
                            ("&\x0e1\r", "line 2"), ("&!\x12e 3\r", "line 1"),
                            ("&\x12.\r", "~")]:
            with self.subTest(keys=keys):
                lines, prompt = last_screen(run_less("", [keys], self.root))
                self.assertEqual(lines[0], first)

    def test_wordwrap(self):
        """r81-a2-009: --wordwrap folds a long line before the word that
        would cross the screen's edge; without it the line folds anywhere."""
        line = " ".join("word%02d" % i for i in range(1, 15))
        (self.root / "wrap").write_text(line + "\n")
        for args, cut in (("--wordwrap", 77), ("", COLS)):
            with self.subTest(args=args):
                lines, prompt = last_screen(run_less(args, [], self.root, ("wrap",)))
                self.assertEqual((lines[-2:], prompt),
                                 ([line[:cut].rstrip(), line[cut:]], "wrap (END)"))

    def test_line_num_width(self):
        """r81-a2-010: --line-num-width sets the columns of -N's numbers
        (7 by default); more than 16 is refused, and 7 used after RETURN."""
        self.check([
            ("width-3", "-N --line-num-width=3", [], "  1 line 1", "f60"),
            ("width-0", "-N --line-num-width=0", [], "1 line 1", "f60"),
            ("default", "-N", [], "      1 line 1", "f60"),
            ("too-wide", "-N --line-num-width=20", ["\r"], "      1 line 1", "f60"),
        ])

    def test_jump_target_near_start(self):
        """r100-a2-007: -j keeps the match on its screen line when fewer
        lines sit above it, drawing tilde rows before the file. With no
        gap, or once those rows have been scrolled off, the page starts
        on a file line and backing up does not draw the tildes again."""
        (self.root / "words").write_text("alphabet\nbeta\nword beta word\n")
        lines, prompt = last_screen(run_less("-j 3 -p beta", [], self.root, ("words",)))
        self.assertEqual(lines[:4], ["~", "alphabet", "beta", "word beta word"])
        self.assertEqual(prompt, "words (END)")
        lines, prompt = last_screen(run_less("-j 5 -p beta", [], self.root, ("words",)))
        self.assertEqual(lines[:5], ["~", "~", "~", "alphabet", "beta"])
        self.assertEqual(prompt, "words (END)")
        lines, prompt = last_screen(run_less("-p beta", [], self.root, ("words",)))
        self.assertEqual((lines[0], prompt), ("beta", "words (END)"))
        lines, prompt = last_screen(run_less("-j 1 -p beta", [], self.root, ("words",)))
        self.assertEqual((lines[0], prompt), ("beta", "words (END)"))
        lines, _ = last_screen(run_less("-j4 -p '^line 2$'", [], self.root))
        self.assertEqual(lines[:4], ["~", "~", "line 1", "line 2"])
        lines, _ = last_screen(run_less("-j4 -p '^line 2$'", ["j"], self.root))
        self.assertEqual(lines[:3], ["~", "line 1", "line 2"])
        lines, _ = last_screen(run_less("-j4 -p '^line 2$'", ["j", "j"], self.root))
        self.assertEqual(lines[0], "line 1")
        lines, _ = last_screen(run_less("-j4 -p '^line 2$'", ["j", "j", "k"], self.root))
        self.assertEqual(lines[0], "line 1")
        lines, _ = last_screen(run_less("-j4 -p '^line 2$'", [" "], self.root))
        self.assertEqual(lines[0], "line 22")

    def test_incsearch(self):
        """r81-a2-011: with --incsearch the page moves to the first match
        while the pattern is typed, and stays there when the text is
        erased, as in less 668; without it nothing moves before RETURN."""
        for name, args, keys, top in [
                ("incsearch", "--incsearch", ["/", "n", "e", "e", "d"], "line 30 needle"),
                ("erased", "--incsearch", ["/", "n", "e", "e", "d", "\x7f", "\x7f"],
                 "line 30 needle"),
                ("no-match", "--incsearch", ["/", "z", "z"], "line 1"),
                ("plain", "", ["/", "n", "e", "e", "d"], "line 1")]:
            with self.subTest(name=name):
                raw = run_less(args, keys, self.root)
                self.assertEqual(last_screen(raw)[0][0], top)


if __name__ == "__main__":
    unittest.main()
