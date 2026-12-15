#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""less on a terminal: $LESS prompt strings, the -P prompts, interrupts,
ESC-F and v, as in less 668.

Each case runs a command through the bash-os binary (`bash -c`) on an
80x24 pseudo-terminal (TERM=xterm, C.UTF-8), types the keys one at a
time and looks at what was painted. The expected values were taken
from Debian's less 668 on the same terminal. f50 holds the lines
1 .. 50, f60 the lines 1 .. 60.

Usage: python3 tests/less-env-keys.py [BASH]"""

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


def run(command, keys, root, env=(), wait=5.0):
    """(text written, exit status) while KEYS are typed into COMMAND;
    a key None waits a second."""
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    environ = {"PATH": f"{root}/bin:/usr/bin:/bin", "TERM": "xterm", "LC_ALL": "C.UTF-8",
               "HOME": str(root), "LESSHISTFILE": "-", **dict(env)}

    def attach():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    process = subprocess.Popen([BINARY, "--noprofile", "--norc", "-c", command], cwd=root,
                               env=environ, stdin=slave, stdout=slave, stderr=slave,
                               preexec_fn=attach)
    os.close(slave)
    out = bytearray()
    try:
        read_quiet(master, out)
        for key in keys:
            if key is None:   # a pause of a second
                read_quiet(master, out, idle=1.0, limit=1.0)
                continue
            os.write(master, key.encode() if isinstance(key, str) else key)
            read_quiet(master, out)
        deadline = time.monotonic() + wait
        while process.poll() is None and time.monotonic() < deadline:
            read_quiet(master, out, idle=0.1, limit=0.2)
        read_quiet(master, out, idle=0.1, limit=0.5)
    finally:
        if process.poll() is None:
            process.kill()
        status = process.wait(timeout=5)
        os.close(master)
    return bytes(out), status


CSI = re.compile(rb"\033\[[0-9;?]*[A-Za-z]|\033[()][0-9A-Za-z]|\033[=>]")


def text(raw):
    return CSI.sub(b"", raw).replace(b"\r", b"").decode("utf-8", "replace")


def prompts(raw):
    """Each text written after a move to the prompt row, up to the reset."""
    marker = b"\033[%d;1H\033[K" % ROWS
    return [CSI.sub(b"", part.split(b"\033[m", 1)[0]).decode("utf-8", "replace")
            for part in raw.split(marker)[1:]]


class LessCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-less-env-keys-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "bin").mkdir()
        (self.root / "bin" / "bash").symlink_to(BINARY)
        (self.root / "f50").write_text("".join(f"{i}\n" for i in range(1, 51)))
        (self.root / "f60").write_text("".join(f"{i}\n" for i in range(1, 61)))
        (self.root / "short").write_text("a\nb\n")


class LessEnvPrompts(LessCase):
    def test_less_env_prompt_strings(self):
        """r77-a2-002: in $LESS a string value runs, blanks included, to a
        '$', and options may follow the '$' directly."""
        for value, expect in [
                ("-RPshello %lt (press q)$PMbye$", "hello 1 (press q)"),
                ("-Psmy prompt$", "my prompt"),
                ("-Psmy prompt", "my prompt"),
                ("-Psa b$S", "a b"),
                ("Psx y$-PS", "S"),
                ("-P sp ace$", "p ace"),
                ("--prompt=sa b$-N", "a b"),
                ("FRX", "f50")]:
            with self.subTest(LESS=value):
                raw, status = run("less f50", ["q"], self.root, {"LESS": value})
                self.assertEqual(status, 0)
                self.assertNotIn("less [-", text(raw))
                self.assertEqual(prompts(raw)[0], expect)

    def test_less_custom_prompts(self):
        """r77-a2-003: -Pm with -m, -PM with -M, -P= for = and -Pw for F
        replace those prompts; -Ps alone leaves -m's prompt as it is."""
        pydoc = ("-RmPmhello ?ltline %lt?L/%L.:byte %bB?s/%s..?e (END):?pB %pB\\%.. "
                 "(press h for help or q to quit)$PMhello$")
        raw, _ = run("less f50", ["q"], self.root, {"LESS": pydoc})
        self.assertEqual(prompts(raw)[0], "hello line 1/50 43% (press h for help or q to quit)")
        for command, keys, expect in [
                ("less -m '-Pmline %lt of %L' f50", [], "line 1 of 50"),
                ("less -M '-PMLONG %lt-%lb/%L' f50", [], "LONG 1-23/50"),
                ("less -m -PsX f50", [], "f50 43%"),
                ("less -M -PmX f50", [], "f50 lines 1-23/50 43%"),
                ("less '-PsSHORT %lt' f50", [], "SHORT 1")]:
            with self.subTest(command=command):
                raw, status = run(command, keys + ["q"], self.root)
                self.assertEqual((prompts(raw)[0], status), (expect, 0))
        raw, _ = run("less '-P=EQ %lt' f50", ["=", "q"], self.root)
        self.assertIn("EQ 1  (press RETURN)", text(raw))
        raw, _ = run("less '-PwWAIT' f50", ["F", "\x18", "q"], self.root)
        self.assertIn("WAIT... (^X or interrupt to abort)", text(raw))


class LessInterrupts(LessCase):
    STTY = "; echo after=$?; stty -a | grep -o -- '-\\?icanon' | head -n 1"

    def test_interrupt_aborts_command(self):
        """r77-a2-009: ^C at the prompt, in a search or after a count
        cancels the command; less goes on, the shell that ran it (bash -c,
        a script) survives and the terminal is back in canonical mode."""
        (self.root / "s.sh").write_text('less f60\necho "script continued, less rc=$?"\n')
        for command, keys in [
                ("less f60", ["\x03", "q"]),
                ("less f60", ["/abc", "\x03", "q"]),
                ("less f60", ["/nomatch\r", "\x03", "q"]),
                ("less f60", ["5", "\x03", "j", "q"]),
                ("less +F f60", ["\x03", "q"]),
                ("bash s.sh", ["\x03", "q"])]:
            with self.subTest(command=command, keys=keys):
                raw, status = run(command + self.STTY, keys, self.root)
                out = text(raw)
                self.assertIn("after=0", out)
                self.assertIn("\nicanon", out)
                self.assertEqual(status, 0)
        raw, status = run("(read -t 0.5 <> <(:); kill -INT $$) & less f60" + self.STTY,
                          ["", "q"], self.root)
        self.assertIn("after=0", text(raw))
        raw, status = run("less f60; kill -INT $$; echo not-reached", ["q"], self.root)
        self.assertNotIn("not-reached", text(raw))

    def test_quit_on_intr(self):
        """r77-a2-010: with -K (--quit-on-intr) ^C quits with status 2, also
        from a search prompt and while F waits."""
        for command, keys in [
                ("less -K f60", ["\x03"]),
                ("less --quit-on-intr f60", ["\x03"]),
                ("less -K f60", ["/abc", "\x03"]),
                ("less -K +F f60", ["\x03"])]:
            with self.subTest(command=command, keys=keys):
                raw, status = run(command + self.STTY, keys, self.root)
                out = text(raw)
                self.assertIn("after=2", out)
                self.assertIn("\nicanon", out)


class LessKeys(LessCase):
    def test_esc_f(self):
        """r77-a2-011: ESC-F follows like F; q does not quit while it waits;
        a new line matching the last search ends it with a bell, that line
        at the bottom of the screen."""
        raw, status = run("less f50; echo after=$?", ["\x1bF", "q"], self.root, wait=1.0)
        self.assertIn("Waiting for data... (^X or interrupt to abort)", text(raw))
        self.assertNotIn("after=", text(raw))
        (self.root / "g").write_text("".join(f"x{i}\n" for i in range(1, 31)))
        grow = ("(read -t 2.5 <> <(:); echo x31 >> g; read -t 0.6 <> <(:); "
                "echo needle32 >> g; echo x33 >> g) & less g; echo after=$?")
        raw, status = run(grow, ["/needle\r", "\r", "\x1bF", None, None, None, None, "q"],
                          self.root)
        tail = raw[raw.rfind(b"Waiting for data"):]
        self.assertIn(b"\a", tail)
        lines = [line for line in text(tail).split("\n") if line]
        self.assertEqual(lines[-2:], ["needle32", ":after=0"])

    def test_v_lessedit(self):
        """r77-a2-012: v runs LESSEDIT, by default "%E ?lm+%lm. %g": the
        editor gets the middle line of the screen and the quoted name."""
        rec = self.root / "rec.sh"
        rec.write_text('#!/bin/sh\nfor a; do printf "[%s]" "$a"; done >> args\necho >> args\n')
        rec.chmod(0o755)
        (self.root / "a b'c").write_text((self.root / "f60").read_text())
        for command, keys, expect in [
                ("VISUAL=./rec.sh less f60", ["v"], "[+12][f60]"),
                ("VISUAL=./rec.sh less f60", ["30g", "v"], "[+41][f60]"),
                ("EDITOR=./rec.sh less f60", ["30g", "v"], "[+41][f60]"),
                ("VISUAL=./rec.sh less short", ["v"], "[+2][short]"),
                ("VISUAL=./rec.sh less \"a b'c\"", ["G", "v"], "[+49][a b'c]"),
                ("LESSEDIT='%E -L%lm %f' VISUAL=./rec.sh less f60", ["30g", "v"], "[-L41][f60]")]:
            with self.subTest(command=command, keys=keys):
                (self.root / "args").unlink(missing_ok=True)
                run(command, keys + ["q"], self.root)
                self.assertEqual((self.root / "args").read_text().strip(), expect)

    def test_shell_command_output(self):
        """r80-a2-011: the output of !command stays on the screen with
        "!done  (press RETURN)" under it; the page comes back after a key,
        and a key other than RETURN is the next command."""
        raw, status = run("less f60", ["!echo shell-$((6*7))\r", "G", "q"], self.root)
        after = raw[raw.index(b"shell-42"):]
        self.assertIn(b"!done  (press RETURN)", after)
        self.assertLess(after.index(b"!done  (press RETURN)"), after.index(b"\033[H\033[J"))
        self.assertIn("(END)", prompts(raw)[-1])
        # r80-a2-014: the file is opened again, so the prompt names it.
        raw, status = run("less f60", ["!echo shell-$((6*7))\r", "\r", "q"], self.root)
        self.assertEqual(prompts(raw)[-1], "f60")

    def test_first_and_delete_file(self):
        """r80-a2-012: :x goes back to the first file (N:x to the N-th);
        :d takes the current file off the list and shows the one before
        it, or the next one for the first file. A file before the last
        one ends with "- Next: NAME", as less 668's prompt does (r97-c-001)."""
        for name, body in [("a.txt", "alpha\nbeta\n"), ("b.txt", "gamma\ndelta\n"),
                           ("c.txt", "eps\n")]:
            (self.root / name).write_text(body)
        for keys, expect in [
                (":n:n:x", "a.txt (file 1 of 3) (END) - Next: b.txt"),
                ("2:x", "b.txt (file 2 of 3) (END) - Next: c.txt"),
                ("9:x", "No such file  (press RETURN)"),
                (":d", "b.txt (file 1 of 2) (END) - Next: c.txt"),
                (":n:n:d", "b.txt (file 2 of 2) (END)"),
                (":n:d:n", "c.txt (file 2 of 2) (END)"),
                (":d:d:d", "(END)")]:
            with self.subTest(keys=keys):
                raw, status = run("less a.txt b.txt c.txt", list(keys) + ["q"], self.root)
                self.assertEqual(prompts(raw)[-1], expect)

    def test_v_rereads_file(self):
        """r80-a2-014: after v the file is read again: what the editor
        wrote is shown at the same line, also when it replaced the file,
        and the prompt names the file again."""
        for name, script in [
                ("in-place", 'for a; do f=$a; done; printf "EDITED %s\\n" 1 2 3 4 5 6 > "$f"\n'),
                ("replaced", 'for a; do f=$a; done; seq 0 70 | sed "s/^/new /" > "$f.tmp"; mv "$f.tmp" "$f"\n')]:
            with self.subTest(name=name):
                editor = self.root / "edit.sh"
                editor.write_text("#!/bin/sh\n" + script)
                editor.chmod(0o755)
                (self.root / "f").write_text((self.root / "f60").read_text())
                raw, status = run("VISUAL=./edit.sh less f", ["5g", "v", "q"], self.root)
                page = text(raw[raw.rfind(b"\033[H\033[J"):]).split("\n")
                self.assertEqual(page[0], "EDITED 5" if name == "in-place" else "new 4")
                self.assertEqual(prompts(raw)[-1], "f (END)" if name == "in-place" else "f")

    def test_use_color(self):
        """r80-a2-015: --use-color draws the prompt, messages and search
        matches in their colours, by default or as -D sets."""
        raw, status = run("less --use-color f60", ["/5\r", "/nomatch\r", "q"], self.root)
        self.assertIn(b"\033[30m\033[106mf60", raw)
        self.assertIn(b"\033[30m\033[102m5\033[m\033[27m", raw)
        self.assertIn(b"\033[30m\033[103mPattern not found", raw)
        raw, status = run("less --use-color -DPg -DSr -DE-y f60", ["/5\r", "/nomatch\r", "q"],
                          self.root)
        self.assertIn(b"\033[32mf60", raw)
        self.assertIn(b"\033[31m5\033[m\033[27m", raw)
        self.assertIn(b"\033[43mPattern not found", raw)
        raw, status = run("less -DSr f60", ["/5\r", "q"], self.root)
        self.assertIn(b"\033[7m5\033[27m", raw)
        self.assertIn(b"\033[7mf60", raw)

    def page(self, raw):
        return text(raw[raw.rfind(b"\033[H\033[J"):]).split("\n")[0]

    def test_tags(self):
        """r81-a2-012: less -t TAG and :t TAG show the file and line the
        tags file names (a pattern or a line number), with less 668's
        messages when there is no tag, no tags file or a file too."""
        (self.root / "tags").write_text("t30\tf60\t/^30$/\nt12\tf60\t12\n"
                                        "tb\tshort\t/^b/\ntnone\tf60\t/^none/\n")
        for command, keys, top, prompt in [
                ("less -t t30", [], "30", "f60"),
                ("less -T tags -t t12", [], "12", "f60"),
                ("less f60", [":t", "t30\r"], "30", "f60"),
                ("less f60", [":t", "tb\r"], "b", "short (file 2 of 2) (END)"),
                ("less f60", [":t", "nope\r"], "1", "No such tag in tags file  (press RETURN)"),
                ("less f60", [":t", "tnone\r"], "1", "Tag not found  (press RETURN)")]:
            with self.subTest(command=command, keys=keys):
                raw, status = run(command, keys + ["q"], self.root)
                self.assertEqual((self.page(raw), prompts(raw)[-1]), (top, prompt))
        for command, message in [
                ("less -t nope", "No such tag in tags file"),
                ("less -t tnone", "Tag not found"),
                ("less -t t30 f60", "No filenames allowed with -t option"),
                ("less -T missing -t t30", "No tags file")]:
            with self.subTest(command=command):
                raw, status = run(command + "; echo rc=$?", [], self.root)
                self.assertIn(message + "\nrc=1", text(raw))

    def test_save_marks(self):
        """r81-a2-013: with --save-marks a mark goes to the history file as
        less 668 writes it, and a later less finds it there; without the
        option no mark is written."""
        history = self.root / "hist"
        env = {"LESSHISTFILE": str(history)}
        real = os.path.realpath(self.root / "f60")
        run("less --save-marks f60", ["25g", "mb", "q"], self.root, env)
        self.assertEqual(history.read_text().split(".mark\n")[1], f"m b 1 63 {real}\n")
        raw, status = run("less f60", ["'b", "q"], self.root, env)
        self.assertEqual(self.page(raw), "25")
        history.unlink()
        run("less f60", ["25g", "mb", "q"], self.root, env)
        self.assertFalse(history.exists())


if __name__ == "__main__":
    unittest.main()
