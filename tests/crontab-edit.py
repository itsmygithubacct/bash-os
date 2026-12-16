#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""crontab -e and the -i question on a terminal, as Debian's crontab has
them (r134-a5-053): the messages, the retry after a bad table, the editor
choice and what each answer leaves installed.

Every case has its own spool, home and scripted editor.

Usage: python3 tests/crontab-edit.py [BASH]"""

import getpass
import os
from pathlib import Path
import pty
import re
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else "out/bash").resolve())
USER = getpass.getuser()
GOOD = "0 1 * * * true\n"


class Edit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="bash-os-cron-edit-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = dict(PATH="/usr/bin:/bin", LC_ALL="C", HOME=tmp.name, TMPDIR=tmp.name,
                        USER=USER, BASHCRON_SPOOL_DIR=str(self.root / "spool"))

    def editor(self, body):
        """An editor: BODY sees the file as $1 and the run number as $n."""
        path = self.root / "ed"
        path.write_text('#!/bin/sh\nc=%s/count; n=$(cat $c 2>/dev/null); n=$((${n:-0}+1)); echo $n >$c\n%s\n'
                        % (self.root, body))
        path.chmod(0o755)
        self.env["VISUAL"] = str(path)

    def crontab(self, *args, stdin=None):
        r = subprocess.run([BINARY, "--noprofile", "--norc", "-c", 'crontab "$@"', "_", *args],
                           env=self.env, input=stdin, capture_output=True, text=True, timeout=20)
        return r.returncode, r.stdout, re.sub(r"_: line \d+: ", "", r.stderr)

    def table(self):
        return self.crontab("-l")[1]

    def terminal(self, command, answers):
        """COMMAND on a terminal; each (PROMPT, KEYS) waits for PROMPT."""
        pid, fd = pty.fork()
        if pid == 0:
            os.execve(BINARY, [BINARY, "--noprofile", "--norc", "-c", command + "; exit $?"], self.env)
        out, seen, end = "", 0, time.monotonic() + 20
        answers = list(answers)
        while time.monotonic() < end:
            if answers and answers[0][0] in out[seen:]:
                seen = len(out)
                os.write(fd, answers.pop(0)[1].encode())
            if select.select([fd], [], [], 0.1)[0]:
                try:
                    data = os.read(fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                out += data.decode()
        else:
            os.kill(pid, signal.SIGKILL)
        status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        os.close(fd)
        self.assertEqual(answers, [], out)
        return status, re.sub(r"bash: line \d+: ", "", out.replace("\r", ""))

    def test_new_table(self):
        self.editor("grep -c '^# m h' $1; echo '%s' >>$1" % GOOD.strip())
        rc, out, err = self.crontab("-e")
        self.assertEqual((rc, out), (0, "1\n"))
        self.assertIn(f"no crontab for {USER} - using an empty one\n", err)
        self.assertIn("crontab: installing new crontab\n", err)
        self.assertTrue(self.table().endswith(GOOD))

    def test_unchanged(self):
        self.crontab("-", stdin=GOOD)
        self.editor(":")
        self.assertEqual(self.crontab("-e"), (0, "", "No modification made\n"))
        self.assertEqual(self.table(), GOOD)

    def test_editor_failure(self):
        self.crontab("-", stdin=GOOD)
        self.editor("echo bad >$1; exit 3")
        rc, _, err = self.crontab("-e")
        self.assertEqual(rc, 1)
        self.assertIn('/ed" exited with status 3\n', err)
        self.assertEqual(self.table(), GOOD)

    def test_retry_yes(self):
        """A bad table can be edited again from where it was left."""
        self.editor("if [ $n = 1 ]; then echo bad >$1; else cat $1; echo '%s' >$1; fi" % GOOD.strip())
        status, out = self.terminal("crontab -e", [("same edit? (y/n) ", "what\n"), ("same edit? (y/n) ", "y\n")])
        self.assertEqual(status, 0, out)
        self.assertIn("errors in crontab file, can't install.\n", out)
        self.assertIn("Enter Y or N\n", out)
        self.assertIn("\nbad\n", out)   # the second edit saw the first one's text
        self.assertEqual(self.table(), GOOD)

    def test_retry_no(self):
        self.crontab("-", stdin=GOOD)
        self.editor("echo bad >$1")
        status, out = self.terminal("crontab -e", [("same edit? (y/n) ", "n\n")])
        self.assertEqual(status, 0, out)
        left = re.search(r"crontab: edits left in (\S+)", out)
        self.assertIsNotNone(left, out)
        self.assertEqual(Path(left.group(1)).read_text(), "bad\n")
        self.assertEqual(self.table(), GOOD)

    def test_retry_end_of_input(self):
        """No answer is a no: the command ends instead of asking forever."""
        self.editor("echo bad >$1")
        rc, _, err = self.crontab("-e", stdin="")
        self.assertEqual(rc, 0)
        self.assertIn("crontab: edits left in ", err)

    def test_confirm_remove(self):
        question = f"crontab: really delete {USER}'s crontab? (y/n) "
        self.crontab("-", stdin=GOOD)
        status, out = self.terminal("crontab -ri", [(question, "n\n")])
        self.assertEqual((status, self.table()), (0, GOOD), out)
        status, out = self.terminal("crontab -i -r", [(question, "x\n"), ("Please enter Y or N: ", "y\n")])
        self.assertEqual((status, self.table()), (0, ""), out)

    def test_editor_choice(self):
        """VISUAL comes before EDITOR; an empty EDITOR is not a command."""
        self.env["EDITOR"] = "false"
        self.editor("echo '%s' >$1" % GOOD.strip())
        self.assertEqual(self.crontab("-e")[0], 0)
        self.assertEqual(self.table(), GOOD)

    def test_standard_input(self):
        self.assertEqual(self.crontab(stdin=GOOD), (0, "", ""))
        self.assertEqual(self.table(), GOOD)


if __name__ == "__main__":
    unittest.main()
