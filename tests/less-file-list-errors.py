#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""less compared with less 668: :n, :p, :x and :d to a file that cannot
be opened (r98-a2-003), & with an empty pattern (r98-a2-004), the status
when only directories are named (r98-a2-012) and -u with CR LF line ends
and backspaces (r98-a2-013).

Each case runs less from the bash-os binary on an 80x24 pseudo-terminal
with -X, types the keys, then q, and checks what was painted after the
last key and the status less left. f is "line 1" .. "line 100".

Usage: python3 tests/less-file-list-errors.py [BASH]"""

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

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pager_screen import Screen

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


def plain(data):
    return CSI.sub(b"", data).replace(b"\r", b"").decode("latin1")


def run_less(command, keys, root, raw=None):
    """(painted after the last key, everything after it and q) for the
    shell COMMAND, which reports less's status as "status=N". RAW, when
    given, gets every byte before q."""
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    env = {"PATH": "", "TERM": "xterm", "LC_ALL": "C.UTF-8", "HOME": str(root),
           "LESSHISTFILE": "-"}

    def attach():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    process = subprocess.Popen([BINARY, "--noprofile", "--norc", "-c",
                                command + '; s=$?; echo "status=$s"'],
                               cwd=root, env=env, stdin=slave, stdout=slave,
                               stderr=slave, preexec_fn=attach)
    os.close(slave)
    out = bytearray()
    try:
        read_quiet(master, out)
        mark = 0
        for key in keys:
            if callable(key):
                key()
                continue
            mark = len(out)
            os.write(master, key.encode())
            read_quiet(master, out)
        page = plain(bytes(out[mark:]))
        if raw is not None:
            raw.extend(out)
        os.write(master, b"q")
        read_quiet(master, out)
        rest = plain(bytes(out[mark:]))
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        os.close(master)
    return page, rest


def status(text):
    found = re.findall(r"status=(\d+)", text)
    return int(found[-1]) if found else None


def numbered(text):
    return [int(m.group(1)) for m in re.finditer(r"^ *(\d+) line \d+$", text, re.M)]


class LessFileListErrors(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-less-list-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "f").write_text("".join(f"line {i}\n" for i in range(1, 101)))
        (self.root / "g").write_text("".join(f"g {i}\n" for i in range(1, 6)))
        (self.root / "d").mkdir()

    # r98-a2-003: less names the file :n cannot open and stays on the
    # file it shows; the file leaves the list, so :n then has no next one.
    def test_next_to_missing_file_stays(self):
        page, rest = run_less("less -X f nosuch", [":n"], self.root)
        self.assertIn("nosuch: No such file or directory  (press RETURN)", page)
        self.assertNotIn("status=", page)
        # The q that takes the message away runs after "No next file".
        page, rest = run_less("less -X f nosuch", [":n", "q"], self.root)
        self.assertIn("No next file  (press RETURN)", page)
        self.assertNotIn("status=", page)
        self.assertEqual(status(rest), 0)

    def test_no_next_file_after_the_error(self):
        page, _ = run_less("less -X f nosuch", [":n", "\r"], self.root)
        self.assertIn("No next file  (press RETURN)", page)
        page, _ = run_less("less -X f nosuch", [":n", "\r", "\r", "="], self.root)
        self.assertIn("f lines 1-23/100", page)
        self.assertNotIn("of 2", page)

    # A key other than RETURN at the first message does not take away
    # "No next file", which waits for a key of its own; the first key
    # runs once that message has gone, as in less 668.
    def test_key_at_first_message_waits(self):
        page, _ = run_less("less -X -N f nosuch", [":n", "j"], self.root)
        self.assertIn("No next file  (press RETURN)", page)
        self.assertIn(numbered(page)[:1], ([], [1]))
        page, _ = run_less("less -X -N f nosuch", [":n", "j", "="], self.root)
        self.assertIn("f lines 1-23/100", page)
        for last in ("\r", " ", "k"):
            page, _ = run_less("less -X f nosuch", [":n", "j", last, "="], self.root)
            self.assertIn("f lines 2-24/100", page, repr(last))
        page, _ = run_less("less -X f nosuch", [":n", "j", "=", "\r", "="], self.root)
        self.assertIn("f lines 2-24/100", page)

    # Several files in a row that cannot be opened are named in turn, as
    # less 668 tries each; then the file after them, or "No next file".
    def test_each_missing_file_is_named(self):
        page, _ = run_less("less -X f n1 n2 g", [":n", "\r"], self.root)
        self.assertIn("n2: No such file or directory  (press RETURN)", page)
        page, _ = run_less("less -X f n1 n2 g", [":n", "\r", "\r", "="], self.root)
        self.assertIn("g (file 2 of 2) lines 1-5/5", page)
        page, _ = run_less("less -X f n1 n2", [":n", "\r", "\r"], self.root)
        self.assertIn("No next file  (press RETURN)", page)
        page, _ = run_less("less -X g n1 n2 f", ["4:x", ":p", "\r"], self.root)
        self.assertIn("n1: No such file or directory  (press RETURN)", page)
        page, _ = run_less("less -X g n1 n2 f", ["4:x", ":p", "\r", "\r", "="], self.root)
        self.assertIn("g (file 1 of 2) lines 1-5/5", page)

    # A key that takes away the message and so moves on to the next file
    # runs there, and the prompt still names the file, as in less 668. A
    # scroll among such keys moves nothing, as the page is drawn first.
    def test_key_carried_to_next_file(self):
        (self.root / "h").write_text("".join(f"h {i}\n" for i in range(1, 101)))
        page, _ = run_less("less -X f n1 h", [":n", "G"], self.root)
        self.assertIn("h (file 2 of 2) (END)", page)
        page, _ = run_less("less -X f", [":e n1 h\r", "G"], self.root)
        self.assertIn("h (file 2 of 2) (END)", page)
        page, _ = run_less("less -X f n1 h", [":n", "j", "="], self.root)
        self.assertIn("h (file 2 of 2) lines 1-23/100", page)
        page, _ = run_less("less -X f n1 h", [":n", "j", "j", "="], self.root)
        self.assertIn("h (file 2 of 2) lines 2-24/100", page)

    # At a "(press RETURN)" message RETURN or space only takes it away;
    # another key runs as a command, as in less 668.
    def test_space_only_takes_message_away(self):
        page, _ = run_less("less -X f", ["=", " ", "="], self.root)
        self.assertIn("f lines 1-23/100", page)
        page, _ = run_less("less -X f", ["=", "j", "="], self.root)
        self.assertIn("f lines 2-24/100", page)
        _, rest = run_less("less -X f", ["=", "q"], self.root)
        self.assertEqual(status(rest), 0)

    # n and N with no search before say so, as in less 668; after :n to
    # a missing file, a key held from its message runs after them.
    def test_no_previous_search(self):
        for key in ("n", "N"):
            page, _ = run_less("less -X f", [key], self.root)
            self.assertIn("No previous regular expression  (press RETURN)", page, key)
        page, _ = run_less("less -X f nosuch", [":n", "j", ":n"], self.root)
        self.assertIn("No previous regular expression  (press RETURN)", page)

    def test_next_to_directory_stays(self):
        page, rest = run_less("less -X f d", [":n"], self.root)
        self.assertIn("d is a directory  (press RETURN)", page)
        self.assertNotIn("status=", page)
        _, rest = run_less("less -X f d", [":n", "\r", "\r"], self.root)
        self.assertEqual(status(rest), 0)

    def test_next_skips_to_the_file_after(self):
        page, _ = run_less("less -X f nosuch g", [":n", "\r", "="], self.root)
        self.assertIn("g (file 2 of 2) lines 1-5/5", page)
        page, _ = run_less("less -X f nosuch g", [":n", "\r", ":p", "="], self.root)
        self.assertIn("f (file 1 of 2) lines 1-23/100", page)

    def test_previous_to_removed_file_stays(self):
        (self.root / "h").write_text("h 1\n")
        gone = lambda: (self.root / "h").unlink()
        page, rest = run_less("less -X h f", [":n", gone, ":p"], self.root)
        self.assertIn("h: No such file or directory  (press RETURN)", page)
        (self.root / "h").write_text("h 1\n")
        _, rest = run_less("less -X h f", [":n", gone, ":p", "\r", "\r"], self.root)
        self.assertEqual(status(rest), 0)
        (self.root / "h").write_text("h 1\n")
        page, _ = run_less("less -X h f", [":n", gone, ":p", "\r"], self.root)
        self.assertIn("No previous file  (press RETURN)", page)

    # :x N and :d onto a file that cannot be opened name it, take it off
    # the list and stay on the shown file, as less 668 does; :x then says
    # "No such file".
    def test_examine_number_to_directory_stays(self):
        page, _ = run_less("less -X f d", ["2:x"], self.root)
        self.assertIn("d is a directory  (press RETURN)", page)
        self.assertNotIn("status=", page)
        page, _ = run_less("less -X f d", ["2:x", "\r"], self.root)
        self.assertIn("No such file  (press RETURN)", page)
        page, rest = run_less("less -X f d", ["2:x", "\r", "\r", "="], self.root)
        self.assertIn("f lines 1-23/100", page)
        self.assertNotIn("of 2", page)
        self.assertEqual(status(rest), 0)
        page, _ = run_less("less -X f d g", ["3:x", "2:x", "\r", "\r", "="], self.root)
        self.assertIn("g (file 2 of 2) lines 1-5/5", page)

    def test_delete_onto_removed_file_stays(self):
        (self.root / "h").write_text("h 1\n")
        gone = lambda: (self.root / "h").unlink()
        page, rest = run_less("less -X h f", [":n", gone, ":d"], self.root)
        self.assertIn("h: No such file or directory  (press RETURN)", page)
        self.assertNotIn("status=", page)
        self.assertEqual(status(rest), 0)
        (self.root / "h").write_text("h 1\n")
        page, _ = run_less("less -X h f", [":n", gone, ":d", "\r", "="], self.root)
        self.assertIn("f lines 1-23/100", page)
        self.assertNotIn("of 2", page)
        (self.root / "h").write_text("h 1\n")
        page, _ = run_less("less -X f h g", [gone, ":d", "\r", "="], self.root)
        self.assertIn("f (file 1 of 2) lines 1-23/100", page)

    # :n and :p reach standard input ("-"), and a name LESSOPEN's
    # preprocessor shows, as less 668 tries them before it checks the
    # file; standard input shows what it read the first time again.
    def test_next_to_standard_input(self):
        page, rest = run_less("printf '1\\n2\\n3\\n' | less -X f -", [":n"], self.root)
        self.assertIn("1\n2\n3\n~", page)
        self.assertIn("(file 2 of 2) (END)", page)
        self.assertNotIn("No such file", page)
        self.assertEqual(status(rest), 0)

    def test_back_to_standard_input(self):
        page, _ = run_less("printf '1\\n2\\n3\\n' | less -X - g", [":n", ":p"], self.root)
        self.assertIn("1\n2\n3\n~", page)
        self.assertIn("(file 1 of 2) (END) - Next: g", page)
        page, _ = run_less("printf '1\\n2\\n3\\n' | less -X - g", [":n", ":p", "="], self.root)
        self.assertIn("(file 1 of 2) lines 1-3/3", page)

    def test_next_to_preprocessed_name(self):
        page, _ = run_less("LESSOPEN='|echo hi %s' less -X f nosuch", [":n"], self.root)
        self.assertIn("hi nosuch", page)
        self.assertIn("nosuch (file 2 of 2) (END)", page)
        page, _ = run_less("LESSOPEN='|echo hi %s' less -X f d", [":n"], self.root)
        self.assertIn("hi d", page)
        for command in ("LESSOPEN='|echo hi %s' less -X -L f nosuch",
                        "LESSOPEN='|echo hi %s' LESSSECURE=1 less -X f nosuch",
                        "LESSOPEN='|: %s' less -X f nosuch"):
            page, _ = run_less(command, [":n"], self.root)
            self.assertIn("nosuch: No such file or directory  (press RETURN)", page, command)

    # A file named twice is one entry, as in less 668: by its name, or by
    # its real path; "-" too.
    def test_file_named_twice_is_one_entry(self):
        for command, count in (("less -X f f", ""), ("less -X f ./f g f", " (file 1 of 2)"),
                               ("printf 'x\\n' | less -X f - g -", " (file 1 of 3)")):
            page, _ = run_less(command, ["="], self.root)
            self.assertIn(f"f{count} lines 1-23/100", page, command)
        page, _ = run_less("less -X f nosuch nosuch g", [":n", "\r", "="], self.root)
        self.assertIn("g (file 2 of 2) lines 1-5/5", page)
        # Piped input has no known length until its end is read
        # (r99-a2-018), as in less 668.
        page, _ = run_less("less f f | less -X", ["="], self.root)
        self.assertIn("lines 1-23 byte 175", page)

    # A file named twice keeps the first place under the shortest of its
    # names, the first of those, as less 668 adopts a shorter name.
    def test_file_named_twice_keeps_shortest_name(self):
        (self.root / "lf").symlink_to("f")
        for command, name in (("less -X lf f", "f"), ("less -X f lf", "f"), ("less -X lf ./f", "lf"),
                              ("less -X ./f lf f g", "f (file 1 of 2)")):
            page, _ = run_less(command, ["="], self.root)
            self.assertIn(f"\n{name} lines 1-23/100", page, command)

    # Finding the files named twice stays quick with many operands: each
    # real path is found once, not once for every pair (a few thousand
    # files took seconds).
    def test_many_operands_stay_quick(self):
        many = self.root / "many"
        many.mkdir()
        for i in range(2000):
            (many / f"m{i}").write_text(f"m {i}\n")
        started = time.monotonic()
        done = subprocess.run([BINARY, "--noprofile", "--norc", "-c", "less many/* ./many/*"],
                              cwd=self.root, env={"PATH": "", "LC_ALL": "C"},
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
        took = time.monotonic() - started
        self.assertEqual(done.returncode, 0)
        self.assertEqual(done.stdout.count(b"\n"), 2000)
        self.assertLess(took, 5.0)

    # = on standard input has no name before its place, as in less 668.
    def test_equals_on_standard_input(self):
        page, _ = run_less("printf '1\\n2\\n' | less -X", ["="], self.root)
        self.assertIn("\nlines 1-2/2 byte 4/4 (END)  (press RETURN)", page)
        page, _ = run_less("printf '1\\n2\\n' | less -X - f", ["="], self.root)
        self.assertIn("\n(file 1 of 2) lines 1-2/2", page)

    # r98-a2-004: & with an empty pattern keeps the line at the top; a
    # new filter starts at the first line from there that it keeps.
    def test_cleared_filter_keeps_position(self):
        for keys, first in ((["30g", "&\r"], 30), (["30g", "&line 4\r"], 40),
                            (["30g", "&line 4\r", "&\r"], 40)):
            with self.subTest(keys=keys):
                raw = bytearray()
                run_less("less -X -N f", keys, self.root, raw)
                screen = Screen(ROWS, COLS)
                screen.feed(raw.decode())
                self.assertEqual(numbered("\n".join(screen.text()))[:2], [first, first + 1])

    # r98-a2-012: less fails when every file named is a directory, as
    # less 668 does on a terminal; copying to a pipe it succeeds.
    def test_directory_status(self):
        page, rest = run_less("less d", [], self.root)
        self.assertIn("d is a directory", rest)
        self.assertEqual(status(rest), 1)
        _, rest = run_less("less nosuch d", [], self.root)
        self.assertIn("nosuch: No such file or directory", rest)
        self.assertEqual(status(rest), 1)
        _, rest = run_less("less -X d g", ["\r"], self.root)
        self.assertIn("g 5", rest)
        self.assertEqual(status(rest), 0)
        _, rest = run_less('less d | less -X; s=${PIPESTATUS[0]}; (exit $s)', [], self.root)
        self.assertEqual(status(rest), 0)

    # r98-a2-013: -u shows the carriage return of CR LF, like -U; without
    # either it is hidden. -u and -U are one option with three settings.
    def test_u_shows_cr_of_crlf(self):
        (self.root / "crlf").write_bytes(b"a\r\nb\r\n")
        for option, shown in (("-u", "a^M\nb^M"), ("-U", "a^M\nb^M"), ("", "a\nb\ncrlf (END)")):
            page, _ = run_less(f"less -X {option} crlf", [], self.root)
            self.assertIn(shown, page, option)
        page, _ = run_less("less -X -u -+u crlf", [], self.root)
        self.assertNotIn("^M", page)
        page, _ = run_less("less -X crlf", ["-u", "\r", "g"], self.root)
        self.assertIn("a^M", page)

    # -u sends backspaces to the terminal as they are, as less 668 does;
    # first in a line it shows ^H. --proc-backspace and -U still decide.
    def test_u_sends_backspaces(self):
        (self.root / "bs").write_bytes(b"a\bab\b_\tx\r\n\bq\tr\n")
        raw = "a\bab\b_      x^M\n^Hq"
        for option, shown in (("-u", raw), ("-U -u", raw), ("-u -R", raw),
                              ("-u --PROC-RETURN", raw), ("-u --proc-tab", raw),
                              ("-u --proc-return", "a\bab\b_      x\n^Hq"),
                              ("-u --PROC-TAB", "a\bab\b_^Ix^M\n^Hq^Ir"),
                              ("-u --proc-backspace", "ab      x^M\n^Hq"),
                              ("-u -U", "a^Hab^H_^Ix^M\n^Hq^Ir"),
                              ("", "ab      x\n^Hq")):
            page, _ = run_less(f"less -X {option} bs", [], self.root)
            self.assertIn(shown, page, option)

    # Overstrike works on wide characters too, as in less 668: the
    # second character shows, and _ underlines.
    def test_wide_character_overstrike(self):
        (self.root / "wide").write_bytes("你\bx|\n_\b你|\n你\b你|\n".encode())
        for option in ("", "-u --proc-backspace"):
            page, _ = run_less(f"less -X {option} wide", [], self.root)
            wide = "你".encode().decode("latin1")   # plain() reads bytes as latin1
            self.assertIn(f"x|\n{wide}|\n{wide}|", page, option)
            self.assertNotIn("^H", page, option)

    def test_u_and_U_toggle_messages(self):
        keys, want = [], ("Backspaces cause overstrike",
                          "Display underlined text in underline mode",
                          "Print backspace as ^H", "Backspaces cause overstrike")
        for key, message in zip(("-u", "-u", "-U", "-u"), want):
            keys.append(key)
            page, _ = run_less("less -X f", keys, self.root)
            self.assertIn(message + "  (press RETURN)", page, keys)
            keys.append("\r")


if __name__ == "__main__":
    unittest.main()
