#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""less pages piped input as it reads it, as less 668 does (r99-a2-018):
yes | less showed nothing and ignored q, as the builtin read the whole
input before the first page. Now the first page shows at once, commands
read only as far as they go (a line number, a search), G and other
commands that need the end can be interrupted, and the length of the
input is unknown (? in prompts) until less reaches its end.

Each case runs less from the bash-os binary (with an empty PATH, so the
builtin is used; the producers are shell loops) on a 40x8 pseudo-terminal.
The expected screens are those of less 668.

Usage: python3 tests/less-pipe-input.py [BASH]"""

import fcntl
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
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
            if m.group() == "\033M":  # reverse index when scrolling backwards
                pending = False
                if y:
                    y -= 1
                else:
                    grid = [[" "] * COLS] + grid[:-1]
                continue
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


def run_less(command, keys, root, rows=8):
    """The screen after running COMMAND and typing KEYS ("^C" is an
    interrupt), and the shell's exit status once q was typed (None when
    it did not leave)."""
    global ROWS
    ROWS = rows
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
    status = None
    try:
        read_quiet(master, out)
        for key in keys:
            os.write(master, b"\x03" if key == "^C" else key.encode("latin1"))
            read_quiet(master, out)
        shown = bytes(out)
        os.write(master, b"q")
        read_quiet(master, out)
        try:
            status = process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            status = None
    finally:
        kill_session(process)
        os.close(master)
    return screen(shown), status


def kill_session(process):
    """Stop this fixture's private process group, including its producer."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def run_steps(command, steps, root, rows=8, interactive=False):
    """Run COMMAND and return the screen after each step: a key to type
    ("^C" is an interrupt), or a number of seconds to wait. The shell's
    exit status, when it left within 3 seconds of the last step, comes
    last (else None). Every process of the session is killed at the end.
    INTERACTIVE runs an interactive shell and types COMMAND to it."""
    global ROWS
    ROWS = rows
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    env = {"PATH": "", "TERM": "xterm", "LC_ALL": "C.UTF-8",
           "HOME": str(root), "LESSHISTFILE": "-", "PS1": "$ "}

    def attach():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    argv = [BINARY, "--noprofile", "--norc"] + (["-i"] if interactive else ["-c", command])
    process = subprocess.Popen(argv, cwd=root, env=env, stdin=slave, stdout=slave,
                               stderr=slave, preexec_fn=attach)
    os.close(slave)
    out = bytearray()
    screens = []
    status = None
    try:
        if interactive:
            read_quiet(master, out)
            os.write(master, b"set +m; " + command.encode() + b"\r")
        read_quiet(master, out)
        screens.append(screen(bytes(out)))
        for step in steps:
            if isinstance(step, (int, float)):
                read_quiet(master, out, idle=step, limit=step + 0.5)
            else:
                os.write(master, b"\x03" if step == "^C" else step.encode("latin1"))
                read_quiet(master, out)
            screens.append(screen(bytes(out)))
        try:
            status = process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            status = None
    finally:
        kill_session(process)
        os.close(master)
    return screens, status


YES = "while :; do echo y; done"
# A wait in the shell alone (PATH is empty): a read that times out.
PAUSE = "read -t 20 <> <(:)"


def bottom(*lines):
    """The first page of input that does not fill the screen yet: its
    lines are just above the last row."""
    return [""] * (ROWS - 1 - len(lines)) + list(lines) + [""]


COUNT = "i=0; while :; do echo $((i+=1)); done"
FIFTY = "for ((i = 1; i <= 50; i++)); do echo $i; done"


class LessPipeInput(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-less-pipe-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_endless_input_shows_first_page_and_quits(self):
        rows, status = run_less(f"{YES} | less; echo LESS-EXIT=$?", [], self.root)
        self.assertEqual(rows, ["y"] * 7 + [":"])
        self.assertEqual(status, 0)

    def test_endless_input_pages_and_jumps(self):
        rows, status = run_less(f"{YES} | less", [" ", "j", "5j", "b"], self.root)
        self.assertEqual(rows, ["y"] * 7 + [":"])
        self.assertEqual(status, 0)
        rows, status = run_less(f"{COUNT} | less -P'%lt %L %D'", ["30g"], self.root)
        self.assertEqual(rows, [str(i) for i in range(30, 37)] + ["30 ? ?"])
        self.assertEqual(status, 0)

    def test_endless_input_search_reads_as_far_as_the_match(self):
        rows, status = run_less(f"{COUNT} | less -M", ["/^1234$\r"], self.root)
        self.assertEqual(rows, [str(i) for i in range(1234, 1241)] + ["lines 1234-1240"])
        self.assertEqual(status, 0)

    def test_interrupt_during_G_ends_the_input_there(self):
        # As in less 668, G interrupted goes to the last line read, and
        # that is then the end of the input, even when the producer
        # ignores the interrupt and goes on.
        # When it comes between two reads the input stays as it is, and less
        # says so; Debian's does that too, more often with a fast producer.
        for _ in range(5):
            screens, _ = run_steps(f"(trap '' INT; {COUNT}) | less -M", ["G", 0.5, "^C", "j"],
                                   self.root)
            rows = screens[3]
            if "Cannot seek to end of file" not in " ".join(rows):
                break
        match = re.fullmatch(r"lines (\d+)-(\d+)/(\d+) \(END\)", rows[-1])
        self.assertIsNotNone(match, rows)
        first, last, total = map(int, match.groups())
        self.assertEqual((last, total, last - first), (total, total, 6))
        self.assertEqual(rows[:-1], [str(i) for i in range(first, last + 1)])
        self.assertEqual(screens[4], rows)

    def test_a_key_only_ends_the_message_after_an_interrupt(self):
        # As in less 668, the first key typed at the message that an
        # interrupted command leaves is not a command, unlike at other
        # messages. When the input ends at the interrupt there is no
        # message for G and p; then the case is tried again.
        for command, text in (("G", "Cannot seek to end of file"), ("p", "Don't know length of file"),
                              ("99999999999g", "Cannot seek to line number")):
            with self.subTest(command=command):
                for _ in range(8):
                    screens, _ = run_steps("(trap '' INT; seq inf) | less", [command, 0.5, "^C", 0.3, "j", "j"],
                                           self.root)
                    if text in "".join(screens[4]):
                        break
                else:
                    self.skipTest("the input ended at every interrupt")
                self.assertEqual(screens[5], [str(i) for i in range(1, 8)] + [":"])
                self.assertEqual(screens[6], [str(i) for i in range(2, 9)] + [":"])
        rows, _ = run_less(f"{COUNT} | less", ["-Q", "j"], self.root)
        self.assertEqual(rows, [str(i) for i in range(2, 9)] + [":"])

    def test_interrupt_numbered_seek_on_flowing_pipe(self):
        # An interrupt between reads leaves the pipe open. The first j
        # dismisses the message and the second one scrolls.
        # Even a fast writer can stall at the interrupt. Retry only
        # that outcome, which is covered separately with a paused writer.
        for _ in range(5):
            screens, status = run_steps("(trap '' INT; seq inf) | less -M",
                                        ["99999999999g", "^C", "j", "j", "q"], self.root)
            self.assertIn("Cannot seek to line number 99999999999", "".join(screens[2]))
            if not re.fullmatch(r"lines 1-7/\d+ 0%", screens[3][-1]):
                break
        self.assertEqual(screens[3], [str(i) for i in range(1, 8)] + ["lines 1-7"])
        self.assertEqual(screens[4], [str(i) for i in range(2, 9)] + ["lines 2-8"])
        self.assertEqual(status, 0)

    def test_seek_past_eof_discovers_length(self):
        screens, status = run_steps(f"{FIFTY} | less -M", ["52g", "j", "q"], self.root)
        self.assertIn("Cannot seek to line number 52", "".join(screens[1]))
        self.assertEqual(screens[2], [str(i) for i in range(2, 9)] + ["lines 2-8/50 11%"])
        self.assertEqual(status, 0)

    def test_scroll_discovers_eof_only_past_full_page(self):
        for keys in (["43j", "j"], ["44j"], ["40g", " "]):
            with self.subTest(keys=keys):
                screens, status = run_steps(f"{FIFTY} | less -M", keys + ["k", "q"], self.root)
                if keys[0] == "43j":
                    self.assertEqual(screens[1][-1], "lines 44-50")
                self.assertEqual(screens[-3], [str(i) for i in range(44, 51)] + ["lines 44-50/50 (END)"])
                self.assertEqual(screens[-2], [str(i) for i in range(43, 50)] + ["lines 43-49/50 98%"])
                self.assertEqual(status, 0)

    def test_jump_one_line_beyond_eof(self):
        screens, status = run_steps(f"{FIFTY} | less -M", ["51g", "G", "51g", "k", "q"], self.root)
        self.assertEqual(screens[1], ["~"] * 7 + ["lines 50-50/50 (END)"])
        self.assertEqual(screens[3], ["50"] + ["~"] * 6 + ["lines 50-50/50 (END)"])
        self.assertEqual(screens[4], ["49", "50"] + ["~"] * 5 + ["lines 49-50/50 (END)"])
        self.assertEqual(status, 0)

    def test_wrapped_seek_messages_scroll_until_dismissed(self):
        screens, status = run_steps(f"{FIFTY} | less -M", ["90g", "90g", "=", "\r", "q"], self.root)
        self.assertEqual(screens[2][:-1], ["3", "4", "5", "6", "7"] +
                         ["Cannot seek to line number 90  (press RE"] * 2)
        self.assertEqual(screens[3][:4], ["4", "5", "6", "7"])
        self.assertEqual(screens[4], [str(i) for i in range(1, 8)] + ["lines 1-7/50 10%"])
        self.assertEqual(status, 0)

    def test_finite_pipe_prompts(self):
        expect = [("-M", [], "lines 1-7"), ("-M", ["20g"], "lines 20-26"),
                  ("-M", ["G"], "lines 44-50/50 (END)"),
                  ("-m", [], "byte 14"), ("", ["="], "lines 1-7 byte 14  (press RETURN)"),
                  ("-P'%l/%L ?e(e):(noe).'", ["44g"], "44/? (noe)"),
                  ("-P'%l/%L ?e(e):(noe).'", ["44g", "j"], "44/50 (e)"),
                  ("-P'%l/%L ?e(e):(noe).'", ["45g"], "45/50 (e)")]
        for flags, keys, prompt in expect:
            with self.subTest(flags=flags, keys=keys):
                rows, status = run_less(f"{FIFTY} | less {flags}", keys, self.root)
                self.assertEqual(rows[-1], prompt)
                self.assertEqual(status, 0)

    def test_search_discovers_closed_pipe_length(self):
        rows, status = run_less(f"{FIFTY} | less -M", ["/20\r"], self.root)
        self.assertEqual(rows[-1], "lines 20-26/50 49%")
        self.assertEqual(status, 0)

    def test_search_read_ahead_is_bounded_and_depends_on_highlighting(self):
        for producer, flags in ((FIFTY, "-Mg"), (FIFTY, "-MG"),
                                ("printf '%09d\\n' {1..800}", "-M")):
            with self.subTest(producer=producer, flags=flags):
                rows, status = run_less(f"{producer} | less {flags}", ["/2\r"], self.root)
                self.assertEqual(rows[-1], "lines 2-8")
                self.assertEqual(status, 0)

    def test_short_pipe_with_F_and_search(self):
        rows, status = run_less(f"{FIFTY} | less -M", ["/45\r"], self.root)
        self.assertEqual(rows, [str(i) for i in range(45, 51)] + ["~", "lines 45-50/50 (END)"])
        rows, status = run_less("printf 'a\\nb\\n' | less -F; echo F-EXIT=$?", [], self.root)
        self.assertEqual(rows[:3], ["a", "b", "F-EXIT=0"])



class LessSlowPipe(unittest.TestCase):
    """Input that comes slowly or stops for a while (r99-a2-018, fix 2):
    less drew nothing and ignored q until a screenful or the end of the
    input had come, and an interrupt before the first page was lost, so
    an interactive shell running less < <(producer ignoring SIGINT)
    hung. Now less draws what has come with less 668's "Waiting for
    data" message, and q, ^C and ^X are read while it waits."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-less-slow-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_slow_input_draws_at_once_and_q_quits(self):
        screens, _ = run_steps(f"{{ echo a; echo b; {PAUSE}; }} | (less; echo LESS-EXIT=$?)",
                               ["q"], self.root)
        self.assertEqual(screens[0], bottom("a", "b"))
        self.assertIn("LESS-EXIT=0", screens[1])

    def test_more_input_is_drawn_as_it_comes(self):
        screens, _ = run_steps(f"{{ echo a; read -t 1 <> <(:); echo b; {PAUSE}; }} | less -M",
                               [1.5], self.root)
        self.assertEqual(screens[:2], [bottom("a"), bottom("a", "b")])

    def test_tail_f_of_a_short_log(self):
        tail = shutil.which("tail")
        if not tail:
            self.skipTest("no tail")
        (self.root / "shortlog").write_text("one\ntwo\nthree\n")
        screens, _ = run_steps(f"{tail} -f shortlog | (less; echo LESS-EXIT=$?)", ["q"], self.root)
        self.assertEqual(screens[0], bottom("one", "two", "three"))
        self.assertIn("LESS-EXIT=0", screens[1])

    def test_interrupt_or_ctrl_x_ends_the_wait(self):
        for key in ("^C", "\x18"):
            with self.subTest(key=key):
                screens, _ = run_steps(f"(trap '' INT; echo a; echo b; {PAUSE}) "
                                       f"| (less -M; echo LESS-EXIT=$?)", [key, "j", "q"], self.root)
                self.assertEqual(screens[1], ["a", "b"] + ["~"] * 5 + ["lines 1-2/2 (END)"])
                self.assertEqual(screens[2], screens[1])
                self.assertIn("LESS-EXIT=0", screens[3])
        screens, _ = run_steps(f"(trap '' INT; echo a; {PAUSE}) | (less -K; echo LESS-EXIT=$?)",
                               ["^C"], self.root)
        self.assertIn("LESS-EXIT=2", screens[1])

    def test_interactive_shell_is_not_hung_by_a_producer_ignoring_interrupts(self):
        for keys in (["^C", "q"], ["q"]):
            with self.subTest(keys=keys):
                screens, _ = run_steps(f"less < <(trap '' INT; echo a; {PAUSE})",
                                       keys + ["echo ALIVE-$((6*7))\r"], self.root, interactive=True)
                self.assertEqual(screens[0][-2], "a")
                self.assertIn("ALIVE-42", screens[-1])

    def test_q_while_a_command_waits_for_input(self):
        for keys in (["G", "q"], ["/zzz\r", "q"], ["40j", "q"]):
            with self.subTest(keys=keys):
                screens, _ = run_steps(f"{{ echo a; {PAUSE}; }} | (less; echo LESS-EXIT=$?)",
                                       keys, self.root)
                self.assertIn("LESS-EXIT=0", screens[-1])

    def test_interrupt_during_stalled_seek_knows_the_length(self):
        cmd = f"less -M < <(trap '' INT; {FIFTY}; {PAUSE})"
        screens, status = run_steps(cmd, ["99999999999g", "^C", "j", "j", "q"], self.root)
        self.assertEqual(screens[1], [str(i) for i in range(1, 8)] + [""])
        self.assertIn("Cannot seek to line number 99999999999", "".join(screens[2]))
        self.assertEqual(screens[3][-1], "lines 1-7/50 10%")
        self.assertEqual(screens[4][-1], "lines 2-8/50 11%")
        self.assertEqual(status, 0)

    def test_stalled_scroll_displays_available_rows(self):
        cmd = f"less -M < <(trap '' INT; {FIFTY}; {PAUSE})"
        screens, status = run_steps(cmd, ["60j", "^C", "q"], self.root)
        last = [str(i) for i in range(44, 51)]
        self.assertEqual(screens[1], last + [""])
        self.assertEqual(screens[2], last + ["lines 44-50/50 (END)"])
        self.assertEqual(status, 0)

    def test_commands_use_lines_already_available(self):
        cmd = f"less -X < <(echo one; echo two; {PAUSE}); echo LESS-EXIT=$?"
        for keys, expected in (([":n"], "No next file"), (["/[\r"], "Invalid pattern"),
                               (["2G"], "two"), (["j"], "Waiting for data"), (["/two\r"], "two")):
            with self.subTest(keys=keys):
                screens, _ = run_steps(cmd, keys + ["q"], self.root)
                if expected == "two":
                    self.assertEqual(screens[1][0], expected)
                else:
                    self.assertIn(expected, "\n".join(screens[1]))
                self.assertIn("LESS-EXIT=0", screens[-1])

    def test_search_displays_a_new_match_before_eof(self):
        cmd = f"less -X < <(echo one; read -t 1 <> <(:); echo needle; {PAUSE}); echo LESS-EXIT=$?"
        screens, _ = run_steps(cmd, ["/needle\r", 1.5, "q"], self.root)
        self.assertEqual(screens[2][0], "needle")
        self.assertIn("LESS-EXIT=0", screens[-1])

    def test_startup_reads_only_the_requested_prefix(self):
        cmd = f"less --modelines=1 < <(echo one; echo two; {PAUSE}); echo LESS-EXIT=$?"
        screens, _ = run_steps(cmd, ["q"], self.root)
        self.assertEqual(screens[0], bottom("one", "two"))
        self.assertIn("LESS-EXIT=0", screens[-1])
        cmd = f"less -F -K < <(trap '' INT; echo one; {PAUSE}); echo LESS-EXIT=$?"
        screens, _ = run_steps(cmd, ["^C"], self.root)
        self.assertTrue(any(row.endswith("LESS-EXIT=2") for row in screens[-1]), screens[-1])

    def test_help_has_its_own_end(self):
        cmd = f"less -X < <(echo one; echo two; {PAUSE}); echo LESS-EXIT=$?"
        screens, _ = run_steps(cmd, ["h", "G", "q", "2G", "q"], self.root)
        self.assertEqual(screens[-2][0], "two")
        self.assertIn("LESS-EXIT=0", screens[-1])

    def test_non_blocking_input_is_waited_for(self):
        # An O_NONBLOCK pipe gave EAGAIN, and less left with status 1.
        nonblock = (f"{sys.executable} -c 'import fcntl, os; "
                    f"fcntl.fcntl(3, fcntl.F_SETFL, fcntl.fcntl(3, fcntl.F_GETFL) | os.O_NONBLOCK)'")
        screens, _ = run_steps(f"exec 3< <(echo a; read -t 1 <> <(:); echo b; {PAUSE}); {nonblock}; "
                               f"less -M <&3; echo LESS-EXIT=$?", [1.5, "q"], self.root)
        self.assertEqual(screens[:2], [bottom("a"), bottom("a", "b")])
        self.assertIn("LESS-EXIT=0", screens[2])


class LessEndlessCommands(unittest.TestCase):
    """Commands that read an endless pipe to its end without need (fix 2)."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-less-endless-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_numbered_G_reads_as_far_as_the_line(self):
        rows, status = run_less(f"{COUNT} | less -M", ["100G"], self.root)
        self.assertEqual(rows, [str(i) for i in range(100, 107)] + ["lines 100-106"])
        self.assertEqual(status, 0)

    def test_colon_commands_answer_at_once(self):
        rows, status = run_less(f"{COUNT} | less", [":n"], self.root)
        self.assertEqual(rows[-1], "No next file  (press RETURN)")
        self.assertEqual(status, 0)
        rows, status = run_less(f"{COUNT} | less", [":e"], self.root)
        self.assertEqual(rows[-1], "Examine:")

    def test_invalid_pattern_is_refused_at_once(self):
        rows, status = run_less(f"{COUNT} | less", ["/[\r"], self.root)
        self.assertEqual(rows, [str(i) for i in range(1, 8)] + ["Invalid pattern  (press RETURN)"])
        self.assertEqual(status, 0)

    def test_long_line_across_reads(self):
        # A line much longer than one read, then another line (as less 668).
        screens, _ = run_steps("{ printf '%0200000d' 0; echo END; echo second; } | less -S -M",
                               ["\x1b}"], self.root)
        # less 668 bottom-aligns the short initial page. Only a repaint
        # pads the remaining rows with tildes.
        self.assertEqual(screens[0], [""] * 5 + ["0" * 39 + ">", "second", "lines 1-2/2 (END)"])
        self.assertEqual(screens[1], ["0" * 37 + "END", ""] + ["~"] * 5 + ["lines 1-2/2 (END)"])


if __name__ == "__main__":
    unittest.main()
