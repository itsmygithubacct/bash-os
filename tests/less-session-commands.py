#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""less session commands compared with less 668: '' (r91-a2-002), ^K
searches (r91-a2-003), ESC-m (r91-a2-004), ESC-G (r91-a2-005), /* and
/^E multi-file searches (r91-a2-006), --name typed in the session
(r91-a2-007), = with several files (r91-a2-008); J, K and Y (r92-a2-001),
N:n and N:p (r92-a2-002), :e # (r92-a2-003), :e with several names
(r92-a2-004), t and T between the matches of a tag (r92-a2-005), :e of
a missing file (r92-a2-009), a -S match shifted into view
(r92-a2-006), --no-number-headers (r92-a2-007), -o on an existing file
(r92-a2-008), -F on a binary file (r92-a2-013), LESS_LINES
and LESS_COLUMNS (r92-a2-015), binary lesskey files (r92-a2-016);
^W and --search-options=W (r93-a2-005), ^F (r93-a2-006),
ESC-n and ESC-N (r93-a2-007), -j with g and % (r93-a2-008), -j near
the start of the file (r100-a2-007), bracket
matching (r93-a2-012), M (r93-a2-013), +CMD and ++CMD
(r93-a2-019); --show-preproc-errors (r93-a2-004), % and # in !
commands (r93-a2-010), lesskey #line-edit (r93-a2-011), OSC 8 link
commands (r93-a2-014), --lesskey-content and LESSKEY_CONTENT
(r93-a2-015), E and ^X^V (r93-a2-018); '^ and '$ (r94-a2-004),
^X^X (r94-a2-005), ^G (r94-a2-006).

Each case runs less from the bash-os binary on an 60x8 pseudo-terminal,
types the keys, then = and q, and checks the last "lines X-Y" report.
big.txt is "line 1" .. "line 60".

Usage: python3 tests/less-session-commands.py [BASH]"""

import fcntl
import gzip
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
STATUS = re.compile(r"((?:\S+ )?(?:\((?:file|tag) \d+ of \d+\) )?lines \d+-\d+(?:/\d+)?)")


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


def run_less(command, keys, root, extra_env=None, finish=("=",)):
    """The text painted after the keys and FINISH (=), without escapes."""
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    env = {"PATH": "/usr/bin:/bin", "TERM": "xterm", "LC_ALL": "C.UTF-8",
           "HOME": str(root), "LESSHISTFILE": "-", **(extra_env or {})}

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
        for key in keys + list(finish):
            os.write(master, key.encode("latin1"))
            read_quiet(master, out)
        os.write(master, b"\rq")
        read_quiet(master, out)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        os.close(master)
    return CSI.sub(b" ", bytes(out)).decode("utf-8", "replace")


def status(command, keys, root, extra_env=None):
    found = STATUS.findall(run_less(command, keys, root, extra_env))
    return found[-1] if found else "NO-STATUS"


class LessSessionCommands(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-less-session-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "big.txt").write_text("".join(f"line {i}\n" for i in range(1, 61)))
        (self.root / "s1.txt").write_text("alpha\nbeta\ngamma\n")
        (self.root / "s2.txt").write_text("delta\nbeta two\n")
        (self.root / "s3.txt").write_text("epsilon\ndelta again\n")

    def pos(self, keys, command="less big.txt", env=None):
        return status(command, keys, self.root, env)

    # r91-a2-002: '' returns to where the last large movement started.
    def test_quote_quote_after_goto(self):
        self.assertEqual(self.pos(["40g", "'", "'"]), "big.txt lines 1-7/60")

    def test_quote_quote_after_search(self):
        self.assertEqual(self.pos(["/line 30\r", "'", "'"]), "big.txt lines 1-7/60")

    def test_quote_quote_toggles(self):
        self.assertEqual(self.pos(["40g", "'", "'", "'", "'"]), "big.txt lines 40-46/60")

    def test_quote_quote_after_mark(self):
        self.assertEqual(self.pos(["20g", "ma", "40g", "'a", "'", "'"]),
                         "big.txt lines 40-46/60")

    # r91-a2-003: a ^K search highlights but keeps the position.
    def test_keep_position_search(self):
        self.assertEqual(self.pos(["/\x0bline 50\r"]), "big.txt lines 1-7/60")

    def test_keep_position_search_then_n(self):
        self.assertEqual(self.pos(["/\x0bline 50\r", "n"]), "big.txt lines 50-56/60")

    # r91-a2-004: ESC-m clears a mark.
    def test_clear_mark(self):
        self.assertEqual(self.pos(["20g", "ma", "1g", "\x1bma", "'a"]), "big.txt lines 1-7/60")

    def test_clear_mark_keeps_others(self):
        self.assertEqual(self.pos(["20g", "ma", "30g", "mb", "1g", "\x1bma", "'b"]),
                         "big.txt lines 30-36/60")

    # r91-a2-005: ESC-G goes to the last line read, like G.
    def test_esc_G_on_a_pipe(self):
        # less 668 may not know the total yet; only the lines are compared.
        self.assertIn("lines 24-30", self.pos(["\x1bG"], "seq 30 | sed 's/^/line /' | less"))

    def test_esc_G_with_a_number(self):
        self.assertEqual(self.pos(["5\x1bG"]), "big.txt lines 5-11/60")

    # r91-a2-008: with several files = names the file's place in the list.
    def test_equals_single_file(self):
        self.assertEqual(self.pos([]), "big.txt lines 1-7/60")

    def test_equals_file_of_m(self):
        self.assertEqual(self.pos([], "less s1.txt s2.txt"), "s1.txt (file 1 of 2) lines 1-3/3")

    def test_equals_after_next_file(self):
        self.assertEqual(self.pos([":n"], "less s1.txt s2.txt"), "s2.txt (file 2 of 2) lines 1-2/2")

    # r91-a2-006: /* and /^E go on into the next files.
    def test_star_search_next_file(self):
        self.assertEqual(self.pos(["/*delta\r"], "less s1.txt s2.txt"),
                         "s2.txt (file 2 of 2) lines 1-2/2")

    def test_ctrl_e_search_next_file(self):
        self.assertEqual(self.pos(["/\x05delta\r"], "less s1.txt s2.txt"),
                         "s2.txt (file 2 of 2) lines 1-2/2")

    def test_plain_search_stays(self):
        self.assertEqual(self.pos(["/delta\r", "\r"], "less s1.txt s2.txt"),
                         "s1.txt (file 1 of 2) lines 1-3/3")

    def test_star_search_not_found_stays(self):
        self.assertEqual(self.pos(["/*nothing\r", "\r"], "less s1.txt s2.txt"),
                         "s1.txt (file 1 of 2) lines 1-3/3")

    def test_star_search_n_goes_on(self):
        self.assertEqual(self.pos(["/*delta\r", "n"], "less s1.txt s2.txt s3.txt"),
                         "s3.txt (file 3 of 3) lines 2-2/2")

    def test_star_search_backward(self):
        self.assertEqual(self.pos([":n", "?*gamma\r"], "less s1.txt s2.txt"),
                         "s1.txt (file 1 of 2) lines 3-3/3")

    # r91-a2-007: --NAME RETURN changes an option, __NAME shows it.
    def test_long_option_toggle(self):
        self.assertEqual(self.pos(["--chop-long-lines\r"]), "big.txt lines 1-7/60")

    def test_long_option_changes_setting(self):
        text = run_less("less big.txt", ["--LINE-NUMBERS\r", "\r", "__LINE-NUMBERS\r"], self.root)
        self.assertIn("Constantly display line numbers", text)

    def test_long_option_abbreviation(self):
        text = run_less("less big.txt", ["--chop-lo\r"], self.root)
        self.assertIn("Chop long lines", text)

    def test_unknown_long_option(self):
        text = run_less("less big.txt", ["--no-such-thing\r"], self.root)
        self.assertIn("There is no --no-such-thing option", text)

    def test_ambiguous_long_option(self):
        text = run_less("less big.txt", ["--LINE-NUM\r"], self.root)
        self.assertIn("There is no --LINE-NUM option", text)

    # r92-a2-001: K and Y are k; J is j that goes on past the end.
    def test_K_scrolls_back(self):
        self.assertEqual(self.pos(["G", "K"]), "big.txt lines 53-59/60")

    def test_Y_scrolls_back(self):
        self.assertEqual(self.pos(["G", "Y"]), "big.txt lines 53-59/60")

    def test_J_scrolls_forward(self):
        self.assertEqual(self.pos(["10g", "J"]), "big.txt lines 11-17/60")

    def test_J_past_the_end(self):
        text = run_less("less big.txt", ["G", "J", "J"], self.root)
        self.assertIn("~", text)
        self.assertEqual(STATUS.findall(text)[-1], "big.txt lines 56-60/60")

    # r92-a2-002: a count before :n and :p moves that many files.
    def test_count_next_file(self):
        self.assertEqual(self.pos(["2:n"], "less s1.txt s2.txt s3.txt"),
                         "s3.txt (file 3 of 3) lines 1-2/2")

    def test_count_previous_file(self):
        self.assertEqual(self.pos([":n", ":n", "2:p"], "less s1.txt s2.txt s3.txt"),
                         "s1.txt (file 1 of 3) lines 1-3/3")

    def test_count_past_the_last_file(self):
        text = run_less("less s1.txt s2.txt s3.txt", ["3:n"], self.root)
        self.assertIn("No (N-th) next file", text)
        self.assertEqual(STATUS.findall(text)[-1], "s1.txt (file 1 of 3) lines 1-3/3")

    # r92-a2-009: :e of a file that cannot be read says why.
    def test_examine_missing_file(self):
        text = run_less("less s1.txt", [":enosuch92\r"], self.root)
        self.assertIn("nosuch92: No such file or directory  (press RETURN)", text)
        self.assertEqual(STATUS.findall(text)[-1], "s1.txt lines 1-3/3")

    def test_examine_directory(self):
        (self.root / "adir").mkdir()
        text = run_less("less s1.txt", [":eadir\r"], self.root)
        self.assertIn("adir is a directory  (press RETURN)", text)

    # r92-a2-003: :e # shows the file shown before; a new file goes in
    # after the current one.
    def test_examine_previous_file(self):
        self.assertEqual(self.pos([":n", ":e#\r"], "less s1.txt s2.txt"),
                         "s1.txt (file 1 of 2) lines 1-3/3")

    def test_examine_inserts_after_current(self):
        self.assertEqual(self.pos([":es2.txt\r"], "less s1.txt s3.txt"),
                         "s2.txt (file 2 of 3) lines 1-2/2")

    def test_examine_previous_after_new_file(self):
        self.assertEqual(self.pos([":e s2.txt\r", ":e #\r"], "less s1.txt s3.txt"),
                         "s1.txt (file 1 of 3) lines 1-3/3")

    def test_examine_previous_toggles(self):
        self.assertEqual(self.pos([":n", ":e#\r", ":e#\r"], "less s1.txt s2.txt s3.txt"),
                         "s2.txt (file 2 of 3) lines 1-2/2")

    def test_examine_previous_without_one(self):
        text = run_less("less s1.txt", [":e#\r"], self.root)
        self.assertIn("#: No such file or directory  (press RETURN)", text)

    # r92-a2-004: :e with several names or a pattern adds every file.
    def test_examine_several_names(self):
        self.assertEqual(self.pos([":es2.txt s3.txt\r"], "less s1.txt"),
                         "s2.txt (file 2 of 3) lines 1-2/2")

    def test_examine_pattern(self):
        self.assertEqual(self.pos([":es[23].txt\r", ":n"], "less s1.txt"),
                         "s3.txt (file 3 of 3) lines 1-2/2")

    def test_examine_quoted_name(self):
        self.assertEqual(self.pos([':e"s3.txt"\r'], "less s1.txt s2.txt"),
                         "s3.txt (file 2 of 3) lines 1-2/2")

    def test_examine_pattern_without_match(self):
        text = run_less("less s1.txt", [":e*.none\r"], self.root)
        self.assertIn("*.none: No such file or directory  (press RETURN)", text)

    def test_examine_skips_missing_name(self):
        self.assertEqual(self.pos([":es3.txt nosuch s2.txt\r"], "less s1.txt"),
                         "s3.txt (file 2 of 3) lines 1-2/2")

    def test_examine_missing_first_name(self):
        text = run_less("less s1.txt", [":enosuch s2.txt\r", "\r"], self.root)
        self.assertIn("nosuch: No such file or directory  (press RETURN)", text)
        self.assertEqual(STATUS.findall(text)[-1], "s2.txt (file 2 of 2) lines 1-2/2")

    # r92-a2-005: t and T move between the matches of a tag, and = says
    # which one is shown.
    def write_tags(self):
        (self.root / "tags").write_text("f1\tbig.txt\t/^line 10$/\nf1\tbig.txt\t/^line 40$/\n"
                                        "f2\tbig.txt\t/^line 25$/\n"
                                        "f3\ts1.txt\t/^beta$/\nf3\tbig.txt\t/^line 5$/\n")

    def test_tag_first_match(self):
        self.write_tags()
        self.assertEqual(self.pos([], "less -t f1"), "big.txt (tag 1 of 2) lines 10-16/60")

    def test_tag_single_match(self):
        self.write_tags()
        self.assertEqual(self.pos([], "less -t f2"), "big.txt lines 25-31/60")

    def test_tag_next(self):
        self.write_tags()
        self.assertEqual(self.pos(["t"], "less -t f1"), "big.txt (tag 2 of 2) lines 40-46/60")

    def test_tag_next_then_previous(self):
        self.write_tags()
        self.assertEqual(self.pos(["t", "T"], "less -t f1"), "big.txt (tag 1 of 2) lines 10-16/60")

    def test_tag_no_next_or_previous(self):
        self.write_tags()
        self.assertIn("No next tag  (press RETURN)", run_less("less -t f1", ["t", "t"], self.root))
        self.assertIn("No previous tag  (press RETURN)", run_less("less -t f1", ["T"], self.root))

    def test_tag_matches_in_two_files(self):
        self.write_tags()
        self.assertEqual(self.pos(["t"], "less -t f3"), "big.txt (tag 2 of 2) lines 5-11/60")
        self.assertEqual(self.pos(["t", "T"], "less -t f3"), "s1.txt (tag 1 of 2) lines 2-3/3")

    def test_colon_t_then_next(self):
        self.write_tags()
        self.assertEqual(self.pos([":tf1\r", "t"], "less s1.txt"),
                         "big.txt (tag 2 of 2) lines 40-46/60")


    # r92-a2-006: with -S a search shifts a match past the right edge
    # into view, --match-shift columns from the left (half the screen).
    def write_wide(self):
        (self.root / "ms.txt").write_text("0" * 80 + "needle\n" + "needle short\n")

    def test_next_file_resets_horizontal_scroll(self):
        self.write_wide()
        text = run_less("less -S ms.txt s1.txt", ["\x1b[C", ":n"], self.root)
        self.assertIn("alpha", text)

    def test_match_shift_default(self):
        self.write_wide()
        text = run_less("less -S ms.txt", ["/needle\r"], self.root)
        self.assertRegex(text, r"(?<!0)0{30} *needle")

    def test_match_shift_columns(self):
        self.write_wide()
        text = run_less("less -S --match-shift=5 ms.txt", ["/needle\r"], self.root)
        self.assertRegex(text, r"(?<!0)0{5} *needle")

    def test_match_shift_to_line_end(self):
        (self.root / "ms.txt").write_text("0" * 80 + "needle tail\n")
        text = run_less("less -S ms.txt", ["/needle\r"], self.root)
        self.assertRegex(text, r"(?<!0)0{48} *needle +tail")

    def test_match_in_view_no_shift(self):
        self.write_wide()
        text = run_less("less -S ms.txt", ["/short\r"], self.root)
        self.assertNotRegex(text, r"0needle")

    # r92-a2-007: --no-number-headers leaves the header lines unnumbered
    # and numbers the line after them 1.
    def test_no_number_headers(self):
        text = run_less("less -N --header=2 --no-number-headers big.txt", [], self.root)
        self.assertIn("        line 1", text)
        self.assertRegex(text, r" 1 +line 3")
        self.assertNotRegex(text, r" 1 +line 1")

    def test_header_lines_numbered(self):
        self.assertRegex(run_less("less -N --header=2 big.txt", [], self.root), r" 1 +line 1")

    # r92-a2-008: -o asks before it writes to a file that exists; -O
    # replaces it without asking.
    def log_after(self, option, keys):
        log = self.root / "o.log"
        log.write_text("old\n")
        text = run_less(f"seq 3 | less {option} o.log", keys, self.root)
        return text, log.read_text()

    def test_log_file_overwrite(self):
        text, log = self.log_after("-o", ["O"])
        self.assertIn('Warning: "o.log" exists; Overwrite, Append, Don\'t log, or Quit?', text)
        self.assertEqual(log, "1\n2\n3\n")

    def test_log_file_append(self):
        self.assertEqual(self.log_after("-o", ["a"])[1], "old\n1\n2\n3\n")

    def test_log_file_dont_log(self):
        self.assertEqual(self.log_after("-o", ["D"])[1], "old\n")

    def test_log_file_asks_again(self):
        text, log = self.log_after("-o", ["x", "O"])
        self.assertIn('(Type "O", "A", "D" or "Q")', text)
        self.assertEqual(log, "1\n2\n3\n")

    def test_log_file_replace_without_asking(self):
        text, log = self.log_after("-O", [])
        self.assertNotIn("Overwrite", text)
        self.assertEqual(log, "1\n2\n3\n")

    def test_log_file_new(self):
        run_less("seq 3 | less -o new.log", [], self.root)
        self.assertEqual((self.root / "new.log").read_text(), "1\n2\n3\n")

    # r92-a2-013: -F still asks before it shows a binary file.
    def write_binary(self):
        (self.root / "bin.dat").write_bytes(gzip.compress(b"hello gz\n", mtime=0))

    def test_quit_if_one_screen_binary_asks(self):
        self.write_binary()
        text = run_less("less -F bin.dat", ["n"], self.root)
        self.assertIn('"bin.dat" may be a binary file.  See it anyway?', text)
        self.assertNotIn("<8B>", text)

    def test_quit_if_one_screen_binary_shown(self):
        self.write_binary()
        self.assertIn("<8B>", run_less("less -FX bin.dat", ["y"], self.root))

    def test_quit_if_one_screen_binary_forced(self):
        self.write_binary()
        text = run_less("less -Ff bin.dat", [], self.root)
        self.assertNotIn("may be a binary file", text)
        self.assertIn("<8B>", text)

    # r92-a2-015: LESS_LINES and LESS_COLUMNS set the screen size; a
    # negative value is taken off the terminal's.
    def test_less_lines(self):
        self.assertEqual(self.pos(["f"], "LESS_LINES=4 less big.txt"), "big.txt lines 4-6/60")

    def test_less_lines_negative(self):
        self.assertEqual(self.pos(["f"], "LESS_LINES=-3 less big.txt"), "big.txt lines 5-8/60")

    def test_less_columns(self):
        (self.root / "wide.txt").write_text("0" * 100 + "7\n")
        text = run_less("LESS_COLUMNS=30 less -S wide.txt", [], self.root)
        self.assertRegex(text, r"(?<!0)0{29} *>")
        self.assertNotRegex(text, r"0{30}")

    # r92-a2-016: binary lesskey files as lesskey(1) of less 668 writes
    # them, from -k, --lesskey-file, LESSKEY and ~/.less. This one binds
    # Z to goto-end (action 16); VARS is a variables section.
    @staticmethod
    def lesskey_binary(vars=b""):
        commands = b"Z\0\x10"
        return (b"\0M+G" + b"c" + bytes([len(commands), 0]) + commands + b"e\0\0"
                + b"v" + bytes([len(vars), 0]) + vars + b"xEnd")

    def test_lesskey_file_option(self):
        (self.root / "lk.bin").write_bytes(self.lesskey_binary())
        self.assertEqual(self.pos(["Z"], "less -k lk.bin big.txt"), "big.txt lines 54-60/60")

    def test_lesskey_file_long_option(self):
        (self.root / "lk.bin").write_bytes(self.lesskey_binary())
        self.assertEqual(self.pos(["Z"], "less --lesskey-file=lk.bin big.txt"),
                         "big.txt lines 54-60/60")

    def test_lesskey_environment(self):
        (self.root / "lk.bin").write_bytes(self.lesskey_binary())
        self.assertEqual(self.pos(["Z"], "LESSKEY=lk.bin less big.txt"), "big.txt lines 54-60/60")

    def test_lesskey_home_file_with_less_variable(self):
        (self.root / ".less").write_bytes(self.lesskey_binary(b"LESS\0\x81-N\0"))
        text = run_less("less big.txt", ["Z"], self.root)
        self.assertEqual(STATUS.findall(text)[-1], "big.txt lines 54-60/60")
        self.assertRegex(text, r" 60 +line 60")

    def test_lesskey_file_not_binary(self):
        (self.root / "junk.bin").write_text("Z goto-end\n")
        text = run_less("less -k junk.bin big.txt", ["\r"], self.root)
        self.assertIn('Cannot use lesskey file "junk.bin"', text)

    # r93-a2-005: ^W and --search-options=W wrap around the file.
    def test_wrap_search(self):
        text = run_less("less big.txt", ["40g", "/\x17line 3$\r"], self.root)
        self.assertIn("Search hit bottom; continuing at top", text)
        self.assertEqual(STATUS.findall(text)[-1], "big.txt lines 3-9/60")

    def test_wrap_search_backward(self):
        text = run_less("less big.txt", ["40g", "?\x17line 50$\r"], self.root)
        self.assertIn("Search hit top; continuing at bottom", text)
        self.assertEqual(STATUS.findall(text)[-1], "big.txt lines 50-56/60")

    def test_wrap_search_option(self):
        self.assertEqual(self.pos(["40g", "/line 3$\r"], "less --search-options=W big.txt"),
                         "big.txt lines 3-9/60")

    def test_wrap_search_repeat(self):
        self.assertEqual(self.pos(["/\x17line 5$\r", "40g", "n"]), "big.txt lines 5-11/60")

    def test_no_wrap_without_modifier(self):
        text = run_less("less big.txt", ["40g", "/line 3$\r"], self.root)
        self.assertIn("Pattern not found", text)

    # r93-a2-006: ^F (or @) begins at the first line of the first file.
    def test_first_line_search(self):
        self.assertEqual(self.pos(["G", "/\x06line 5$\r"]), "big.txt lines 5-11/60")
        self.assertEqual(self.pos(["30g", "/@line 5$\r"]), "big.txt lines 5-11/60")

    def test_first_file_search(self):
        self.assertEqual(self.pos([":n", ":n", "/\x06beta\r"], "less s1.txt s2.txt s3.txt"),
                         "s1.txt (file 1 of 3) lines 2-3/3")

    def test_first_file_search_goes_on(self):
        self.assertEqual(self.pos([":n", ":n", "/\x06\x05delta\r"], "less s1.txt s2.txt s3.txt"),
                         "s2.txt (file 2 of 3) lines 1-2/2")

    def test_first_file_search_not_found_stays(self):
        text = run_less("less s1.txt s2.txt s3.txt", [":n", ":n", "/\x06delta\r"], self.root)
        self.assertIn("Pattern not found", text)
        self.assertEqual(STATUS.findall(text)[-1], "s3.txt (file 3 of 3) lines 1-2/2")

    # r93-a2-007: ESC-n and ESC-N go on into the next and previous files.
    def test_esc_n_next_file(self):
        self.assertEqual(self.pos(["/beta\r", "\x1bn"], "less s1.txt s2.txt"),
                         "s2.txt (file 2 of 2) lines 2-2/2")

    def test_esc_N_previous_file(self):
        self.assertEqual(self.pos([":n", "/beta\r", "\x1bN"], "less s1.txt s2.txt"),
                         "s1.txt (file 1 of 2) lines 2-3/3")

    def test_esc_n_twice(self):
        self.assertEqual(self.pos(["/delta\r", "\x1bn", "\x1bn"], "less s1.txt s2.txt s3.txt"),
                         "s3.txt (file 3 of 3) lines 2-2/2")

    def test_esc_n_not_found_stays(self):
        text = run_less("less s1.txt s2.txt", ["/nothing\r", "\r", "\x1bn"], self.root)
        self.assertIn("Pattern not found", text)
        self.assertEqual(STATUS.findall(text)[-1], "s1.txt (file 1 of 2) lines 1-3/3")

    # r93-a2-008: -j puts the line of a g or % jump on the target line.
    def test_jump_target_goto_line(self):
        self.assertEqual(self.pos(["30g"], "less -j4 big.txt"), "big.txt lines 27-33/60")
        self.assertEqual(self.pos(["30G"], "less -j4 big.txt"), "big.txt lines 27-33/60")

    def test_jump_target_goto_line_fraction(self):
        self.assertEqual(self.pos(["30g"], "less -j.5 big.txt"), "big.txt lines 27-33/60")

    def test_jump_target_percent(self):
        self.assertEqual(self.pos(["50%"], "less -j4 big.txt"), "big.txt lines 28-34/60")

    def test_jump_target_end_unchanged(self):
        self.assertEqual(self.pos(["G"], "less -j4 big.txt"), "big.txt lines 54-60/60")

    # r100-a2-007: a numbered line near the start is placed on the -j
    # line, so = counts the file lines under the tilde rows. An unnumbered
    # g, and 0g, stay at the top of the file.
    def test_jump_target_near_start(self):
        self.assertEqual(self.pos(["1g"], "less -j4 big.txt"), "big.txt lines 1-4/60")
        self.assertEqual(self.pos(["2g"], "less -j4 big.txt"), "big.txt lines 1-5/60")
        self.assertEqual(self.pos(["g"], "less -j4 big.txt"), "big.txt lines 1-7/60")
        self.assertEqual(self.pos(["0g"], "less -j4 big.txt"), "big.txt lines 1-7/60")

    # r93-a2-012: { ( [ and ESC-^F go to the matching bracket of one in
    # the top line, onto the bottom line; } ) ] and ESC-^B go back.
    def write_brackets(self, name, edits):
        lines = [f"r {i}" for i in range(1, 61)]
        for number, text in edits.items():
            lines[number - 1] = text
        (self.root / name).write_text("".join(line + "\n" for line in lines))

    def test_bracket_forward(self):
        self.write_brackets("b.txt", {10: "r 10 { {", 20: "r 20 }", 30: "r 30 {", 35: "r 35 }", 40: "r 40 }"})
        self.assertEqual(self.pos(["10g", "{"], "less b.txt"), "b.txt lines 34-40/60")
        self.assertEqual(self.pos(["10g", "2{"], "less b.txt"), "b.txt lines 14-20/60")

    def test_bracket_backward(self):
        self.write_brackets("b.txt", {10: "r 10 { {", 20: "r 20 }", 30: "r 30 {", 35: "r 35 }", 40: "r 40 }"})
        self.assertEqual(self.pos(["34g", "}"], "less b.txt"), "b.txt lines 10-16/60")
        self.assertEqual(self.pos(["14g", "}"], "less b.txt"), "b.txt lines 10-16/60")

    def test_bracket_parentheses_and_square(self):
        self.write_brackets("p.txt", {10: "r 10 (a) (", 12: "r 12 )"})
        self.assertEqual(self.pos(["10g", "("], "less p.txt"), "p.txt lines 4-10/60")
        self.write_brackets("q.txt", {10: "[ x", 44: "]"})
        self.assertEqual(self.pos(["10g", "["], "less q.txt"), "q.txt lines 38-44/60")
        self.assertEqual(self.pos(["38g", "]"], "less q.txt"), "q.txt lines 10-16/60")

    def test_bracket_chosen_characters(self):
        self.write_brackets("a.txt", {10: "r 10 <", 40: "r 40 >"})
        self.assertEqual(self.pos(["10g", "\x1b\x06<>"], "less a.txt"), "a.txt lines 34-40/60")
        self.assertEqual(self.pos(["34g", "\x1b\x02<>"], "less a.txt"), "a.txt lines 10-16/60")

    def test_bracket_messages(self):
        self.write_brackets("n.txt", {10: "r 10 {"})
        text = run_less("less n.txt", ["10g", "{"], self.root)
        self.assertIn("No matching bracket", text)
        self.assertEqual(STATUS.findall(text)[-1], "n.txt lines 10-16/60")
        self.assertIn("No bracket in top line", run_less("less n.txt", ["11g", "{"], self.root))
        self.assertIn("No bracket in bottom line", run_less("less n.txt", ["11g", "}"], self.root))

    # r93-a2-013: M marks the bottom line, which the mark puts back at
    # the bottom.
    def test_mark_bottom_line(self):
        self.assertEqual(self.pos(["5g", "Ma", "G", "'a"]), "big.txt lines 5-11/60")

    def test_mark_bottom_line_at_end(self):
        self.assertEqual(self.pos(["G", "Ma", "1g", "'a"]), "big.txt lines 54-60/60")

    def test_mark_bottom_then_top(self):
        self.assertEqual(self.pos(["5g", "Ma", "20g", "ma", "1g", "'a"]), "big.txt lines 20-26/60")

    def test_mark_bottom_status_column(self):
        self.assertRegex(run_less("less -J big.txt", ["5g", "Mb"], self.root), r"b +line 11")

    # r93-a2-019: +CMD (and -p) is for the first file, ++CMD for every
    # file; +CMD typed in the session is for every file examined later.
    def test_plus_command_first_file_only(self):
        self.assertEqual(self.pos([":n"], "less +G s1.txt big.txt"),
                         "big.txt (file 2 of 2) lines 1-7/60")
        self.assertEqual(self.pos([], "less +30 big.txt s1.txt"),
                         "big.txt (file 1 of 2) lines 30-36/60")

    def test_plus_plus_command_every_file(self):
        self.assertEqual(self.pos([":n"], "less ++G s1.txt big.txt"),
                         "big.txt (file 2 of 2) lines 54-60/60")
        self.assertEqual(self.pos([":n"], "less ++/beta s1.txt s2.txt"),
                         "s2.txt (file 2 of 2) lines 2-2/2")

    def test_pattern_first_file_only(self):
        self.assertEqual(self.pos([":n"], "less -p beta s1.txt s2.txt"),
                         "s2.txt (file 2 of 2) lines 1-2/2")

    def test_plus_typed_in_session(self):
        self.assertEqual(self.pos(["+G\r", ":n"], "less s1.txt big.txt"),
                         "big.txt (file 2 of 2) lines 54-60/60")
        self.assertEqual(self.pos(["+30\r", ":n"], "less s1.txt big.txt"),
                         "big.txt (file 2 of 2) lines 30-36/60")

    def test_plus_typed_keeps_current_file(self):
        self.assertEqual(self.pos(["+G\r"], "less s1.txt big.txt"),
                         "s1.txt (file 1 of 2) lines 1-3/3")

    def test_plus_typed_on_going_back(self):
        self.assertEqual(self.pos(["+G\r", ":n", ":p"], "less big.txt s1.txt"),
                         "big.txt (file 1 of 2) lines 54-60/60")

    def test_plus_typed_replaces_plus_plus(self):
        self.assertEqual(self.pos(["+g\r", ":n"], "less ++G s1.txt big.txt"),
                         "big.txt (file 2 of 2) lines 1-7/60")

    # r93-a2-018: E and ^X^V are :e.
    def test_examine_E(self):
        self.assertEqual(self.pos(["Es3.txt\r"], "less s1.txt"), "s3.txt (file 2 of 2) lines 1-2/2")

    def test_examine_ctrl_x_ctrl_v(self):
        self.assertEqual(self.pos(["\x18\x16s3.txt\r"], "less s1.txt"),
                         "s3.txt (file 2 of 2) lines 1-2/2")

    def test_ctrl_x_other_key_does_nothing(self):
        self.assertEqual(self.pos(["\x18j"], "less big.txt"), "big.txt lines 1-7/60")

    # r94-a2-004: '^ and '$ go to the start and the end of the file.
    def test_mark_caret_goes_to_start(self):
        self.assertEqual(self.pos(["20g", "'^"]), "big.txt lines 1-7/60")

    def test_mark_dollar_goes_to_end(self):
        self.assertEqual(self.pos(["20g", "'$"]), "big.txt lines 54-60/60")

    def test_mark_dollar_sets_quote_quote(self):
        self.assertEqual(self.pos(["20g", "'$", "'", "'"]), "big.txt lines 20-26/60")

    # r94-a2-005: ^X^X is ', the next key the mark.
    def test_ctrl_x_ctrl_x_goes_to_mark(self):
        self.assertEqual(self.pos(["10g", "ma", "G", "\x18\x18a"]), "big.txt lines 10-16/60")
        self.assertEqual(self.pos(["10g", "mb", "G", "\x18\x18b"]), "big.txt lines 10-16/60")

    def test_ctrl_x_ctrl_x_special_marks(self):
        self.assertEqual(self.pos(["20g", "\x18\x18$"]), "big.txt lines 54-60/60")
        self.assertEqual(self.pos(["20g", "40g", "\x18\x18'"]), "big.txt lines 20-26/60")

    # r94-a2-006: ^G is =, the file information.
    def test_ctrl_g_shows_file_info(self):
        text = run_less("less big.txt", ["5g", "\x07"], self.root, finish=())
        self.assertIn("big.txt lines 5-11/60 byte 79/471 17%", text)
        self.assertEqual(run_less("less big.txt", ["5g"], self.root, finish=()).count("lines 5-11"), 0)

    # r93-a2-010: % and # in a ! command are the current and previous file.
    def shell_output(self, keys, command="less s1.txt"):
        run_less(command, keys + ["\r"], self.root)
        target = self.root / "out"
        return target.read_text() if target.exists() else None

    def test_shell_percent_is_current_file(self):
        self.assertEqual(self.shell_output(["!echo % > out\r"]), "s1.txt\n")

    def test_shell_hash_is_previous_file(self):
        self.assertEqual(self.shell_output([":n", "!echo # > out\r"], "less s1.txt s2.txt"),
                         "s1.txt\n")

    def test_shell_doubled_percent_is_one(self):
        self.assertEqual(self.shell_output(["!echo 50%% > out\r"]), "50%\n")

    def test_shell_percent_quotes_name(self):
        (self.root / "a b$c.txt").write_text("x\n")
        self.assertEqual(self.shell_output(["!echo % > out\r"], "less 'a b$c.txt'"), "a b$c.txt\n")

    # r93-a2-004: --show-preproc-errors reports a failed LESSOPEN "|" command.
    def preproc(self, options):
        script = self.root / "pre.sh"
        script.write_text('#!/bin/sh\necho "pre $1"\nexit 3\n')
        script.chmod(0o755)
        return run_less("less " + options + " s1.txt", [], self.root, {"LESSOPEN": "|./pre.sh %s"})

    def test_preproc_error_shown(self):
        text = self.preproc("--show-preproc-errors")
        self.assertIn("pre s1.txt", text)
        self.assertIn("Input preprocessor failed (status 3)", text)

    def test_preproc_error_needs_option(self):
        text = self.preproc("")
        self.assertIn("pre s1.txt", text)
        self.assertNotIn("Input preprocessor failed", text)

    # r93-a2-011: lesskey #line-edit bindings edit the command line.
    def test_line_edit_home(self):
        (self.root / "le.txt").write_text("#line-edit\n^A home\n")
        self.assertEqual(self.pos(["/ine 7$\x01l\r"], "less --lesskey-src=le.txt big.txt"),
                         "big.txt lines 7-13/60")

    def test_line_edit_escape_key(self):
        (self.root / "le.txt").write_text("#line-edit\n\\eb word-left\n^B left\n^D delete\n")
        self.assertEqual(self.pos(["/7$\x1bbline \r"], "less --lesskey-src=le.txt big.txt"),
                         "big.txt lines 7-13/60")
        self.assertEqual(self.pos(["/line 9X\x02\x04\r"], "less --lesskey-src=le.txt big.txt"),
                         "big.txt lines 9-15/60")

    def test_line_edit_abort(self):
        (self.root / "le.txt").write_text("#line-edit\n^G abort\n")
        self.assertEqual(self.pos(["5j", "/line 30\x07"], "less --lesskey-src=le.txt big.txt"),
                         "big.txt lines 6-12/60")

    def test_line_edit_binary_file(self):
        # lesskey(1) of less 668 writes ^A home as section 'e' entry 1 0 9.
        (self.root / "keys.bin").write_bytes(b"\0M+Gc\0\0e\3\0\1\0\x09v\0\0xEnd")
        self.assertEqual(self.pos(["/ine 7$\x01l\r"], "less big.txt",
                                  {"LESSKEY": str(self.root / "keys.bin")}),
                         "big.txt lines 7-13/60")

    # r93-a2-015: --lesskey-content and LESSKEY_CONTENT.
    def test_lesskey_content_option(self):
        self.assertEqual(self.pos(["Z"], "less --lesskey-content='#command\nZ goto-end' big.txt"),
                         "big.txt lines 54-60/60")

    def test_lesskey_content_semicolons(self):
        self.assertEqual(self.pos(["Z"], "less --lesskey-content='#command;Z goto-end' big.txt"),
                         "big.txt lines 54-60/60")

    def test_lesskey_content_variable(self):
        self.assertEqual(self.pos(["Z"], "less big.txt", {"LESSKEY_CONTENT": "#command\nZ goto-end"}),
                         "big.txt lines 54-60/60")

    def test_lesskey_content_over_source_file(self):
        (self.root / "lk.txt").write_text("#command\nZ goto-end\n")
        self.assertEqual(self.pos(["30g", "Z"],
                                  "less --lesskey-src=lk.txt --lesskey-content='#command;Z goto-line' big.txt"),
                         "big.txt lines 1-7/60")

    def test_lesskey_content_option_over_variable(self):
        self.assertEqual(self.pos(["Z"], "less --lesskey-content='#command;Z goto-end' big.txt",
                                  {"LESSKEY_CONTENT": "#command\nZ goto-line"}),
                         "big.txt lines 54-60/60")

    # The string of noaction is typed, that of invalid is not. Keys that begin
    # a binding and do not end it are dropped together, but for those with
    # which commands of two keys begin in less itself.
    def test_lesskey_string_and_dropped_keys(self):
        for source, keys, lines in (
                ("x noaction 10j", ["x"], "11-17"), ("x noaction 10j", ["x", "x"], "21-27"),
                ("x noaction 3y;y forw-line", ["x"], "4-10"), ("x invalid 10j", ["x", "j"], "2-8"),
                ("xy goto-end", ["x", "y"], "54-60"), ("xy goto-end", ["x", "q", "j"], "2-8"),
                ("xy goto-end", ["x", "j", "j"], "2-8"), ("xy goto-end", ["5", "x", "q", "j"], "2-8"),
                ("gg goto-end", ["j", "g", "q"], "2-8"), ("1x goto-end", ["1", "0", "j"], "2-8"),
                ("\\ex goto-end", ["30g", "\x1b", "<"], "1-7")):
            with self.subTest(source=source, keys=keys):
                self.assertEqual(self.pos(keys, f"less --lesskey-content='#command;{source}' big.txt"),
                                 f"big.txt lines {lines}/60")

    # r93-a2-014: ^O^N, ^O^P, ^O^L and ^O^O for OSC 8 hyperlinks.
    def osc(self):
        def link(uri, text):
            return f"\x1b]8;;{uri}\x1b\\{text}\x1b]8;;\x1b\\"
        lines = []
        for i in range(1, 31):
            if i == 3:
                lines.append(f"a {link('http://x.test/a', 'A')} b {link('http://x.test/b', 'B')}")
            elif i == 12:
                lines.append(f"c {link('#target', 'C')}")
            elif i == 25:
                lines.append(f"d \x1b]8;id=target;http://x.test/d\x1b\\D\x1b]8;;\x1b\\")
            else:
                lines.append(f"plain {i}")
        (self.root / "osc.txt").write_text("\n".join(lines) + "\n")
        return "less -R osc.txt"

    def test_osc8_next_link(self):
        command = self.osc()
        self.assertEqual(self.pos(["\x0f\x0e"], command), "osc.txt lines 3-9/30")
        self.assertEqual(self.pos(["\x0f\x0e", "\x0fn"], command), "osc.txt lines 3-9/30")
        self.assertEqual(self.pos(["\x0f\x0e", "\x0f\x0e", "\x0f\x0e"], command),
                         "osc.txt lines 12-18/30")
        self.assertEqual(self.pos(["4\x0f\x0e"], command), "osc.txt lines 25-30/30")

    def test_osc8_previous_link(self):
        command = self.osc()
        self.assertEqual(self.pos(["G", "\x0f\x10"], command), "osc.txt lines 25-30/30")
        self.assertEqual(self.pos(["G", "\x0f\x10", "\x0fp"], command), "osc.txt lines 12-18/30")

    def test_osc8_messages(self):
        command = self.osc()
        self.assertIn("Link: http://x.test/a", run_less(command, ["\x0f\x0e"], self.root))
        self.assertIn("OSC 8 link not found", run_less(command, ["9\x0f\x0e"], self.root))
        self.assertIn("No OSC8 link selected", run_less(command, ["\x0f\x0f"], self.root))
        self.assertIn('No handler for "http" link type',
                      run_less(command, ["\x0f\x0e", "\x0f\x0f"], self.root))

    def test_osc8_jump_to_selected(self):
        self.assertEqual(self.pos(["\x0f\x0e", "G", "\x0f\x0c"], self.osc()), "osc.txt lines 3-9/30")

    def test_osc8_open_runs_handler(self):
        run_less(self.osc(), ["\x0f\x0e", "\x0f\x0f", "\r"], self.root,
                 {"LESS_OSC8_http": 'echo "echo %o > out"'})
        self.assertEqual((self.root / "out").read_text(), "http://x.test/a\n")

    def test_osc8_open_id_link(self):
        self.assertEqual(self.pos(["3\x0f\x0e", "\x0f\x0f"], self.osc()), "osc.txt lines 25-30/30")

if __name__ == "__main__":
    unittest.main()
