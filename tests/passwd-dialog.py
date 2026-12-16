#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""passwd with no option asks for the password as Debian's does
(r134-a5-052): root names an account or changes its own, the new password
is typed twice, and a refusal leaves the old one with status 10.

The shell runs as namespace root under `unshare -r` on fixture account
files; no system account file is read or written.

Usage: python3 tests/passwd-dialog.py [BASH]"""

import os
from pathlib import Path
import pty
import pwd
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else "out/bash").resolve())
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "qx:x:4200:4200::/nonexistent:/bin/bash\n"
          "lock:x:4201:4201::/nonexistent:/bin/bash\n")
SHADOW = "root:!:19000:0:99999:7:::\nqx:OLD:20000:0:99999:7:::\nlock:OLD:20000:0:99999:7:::\n"
OK = "passwd: password updated successfully\n"
KEPT = "passwd: Authentication token manipulation error\npasswd: password unchanged\n"


def have_namespace():
    return shutil.which("unshare") and subprocess.run(
        ["unshare", "-r", "true"], capture_output=True).returncode == 0


@unittest.skipUnless(have_namespace(), "unshare -r unavailable")
class Dialog(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="bash-os-passwd-dialog-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "passwd").write_text(PASSWD)
        (self.root / "shadow").write_text(SHADOW)
        (self.root / "shadow").chmod(0o600)
        self.env = dict(PATH="/usr/bin:/bin", LC_ALL="C", TZ="UTC", BPW_LOCK_DIR=tmp.name,
                        PHCLIB_PASSWD=str(self.root / "passwd"), PHCLIB_SHADOW=str(self.root / "shadow"),
                        BPW_PASSWD_SOCKET=str(self.root / "no-service"))

    def argv(self, args, user=False):
        shell = [BINARY, "--noprofile", "--norc", "-c", 'passwd "$@"; exit $?', "_", *args]
        return shell if user else ["unshare", "-r", *shell]

    def hash(self, name):
        for line in (self.root / "shadow").read_text().splitlines():
            if line.startswith(name + ":"):
                return line.split(":")[1]

    def verifies(self, name, password):
        r = subprocess.run(["unshare", "-r", BINARY, "--noprofile", "--norc", "-c",
                            'passwd verify-fd "$1" 0', "_", name],
                           env=self.env, input=password, capture_output=True, text=True, timeout=30)
        return r.returncode == 0

    def terminal(self, args, answers):
        """passwd ARGS on a terminal; returns status and what was shown."""
        pid, fd = pty.fork()
        if pid == 0:
            argv = self.argv(args)
            os.execvpe(argv[0], argv, self.env)
        out, seen, end = "", 0, time.monotonic() + 30
        answers = list(answers)
        while time.monotonic() < end:
            if answers and answers[0][0] in out[seen:]:
                seen = len(out)
                time.sleep(0.1)   # echo is off once the prompt is out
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
        return status, out.replace("\r", "")

    def pipe(self, args, text):
        r = subprocess.run(self.argv(args), env=self.env, input=text, capture_output=True, text=True, timeout=30)
        return r.returncode, re.sub(r"^_: line \d+: ", "", r.stderr, flags=re.M)

    def test_change(self):
        """The typed words are never shown, and erasing works."""
        status, out = self.terminal(["qx"], [("New password: ", "s3cx\x7fret\n"),
                                             ("Retype new password: ", "s3cret\n")])
        self.assertEqual((status, out), (0, "New password: \nRetype new password: \n" + OK))
        self.assertTrue(self.verifies("qx", "s3cret"))

    def test_own_account(self):
        status, out = self.terminal([], [("New password: ", "pw one\n"), ("Retype new password: ", "pw one\n")])
        self.assertEqual(status, 0, out)
        self.assertTrue(self.hash("root").startswith("$"))
        self.assertEqual(self.hash("qx"), "OLD")

    def test_mismatch(self):
        status, out = self.terminal(["qx"], [("New password: ", "one\n"), ("Retype new password: ", "two\n")])
        self.assertEqual(status, 10)
        self.assertTrue(out.endswith("Sorry, passwords do not match.\n" + KEPT), out)
        self.assertEqual(self.hash("qx"), "OLD")

    def test_end_of_input(self):
        status, out = self.terminal(["qx"], [("New password: ", "\x04")])
        self.assertEqual(status, 10)
        self.assertTrue(out.endswith("Password change has been aborted.\n" + KEPT), out)

    def test_empty(self):
        status, err = self.pipe(["qx"], "\n\n\n\n\n\n")
        self.assertEqual(status, 10)
        self.assertEqual(err.count("No password has been supplied.\n"), 3, err)

    def test_length(self):
        """Root may choose a short password, but no one a very long one."""
        self.assertEqual(self.pipe(["qx"], "abc\nabc\n")[0], 0)
        long = "a" * 512 + "\n"
        status, err = self.pipe(["qx"], long * 6)
        self.assertEqual((status, err.count("You must choose a shorter password.\n")), (10, 3), err)
        self.assertEqual(self.pipe(["qx"], ("a" * 511 + "\n") * 2)[0], 0)

    def test_standard_input(self):
        self.assertEqual(self.pipe(["qx"], "pipe\npipe\n"), (0, "New password: Retype new password: " + OK))
        self.assertTrue(self.verifies("qx", "pipe"))

    def test_login_named_like_a_subcommand(self):
        self.assertEqual(self.pipe(["--", "lock"], "x1\nx1\n")[0], 0)
        self.assertTrue(self.verifies("lock", "x1"))

    def test_ordinary_user(self):
        """With neither the shadow file nor `passwd serve' nothing is asked
        for.  passwd-service.py tests the change through the service."""
        if os.getuid() == 0:
            self.skipTest("run as root")
        uid = os.getuid()
        me = pwd.getpwuid(uid).pw_name
        (self.root / "passwd").write_text(PASSWD + f"{me}:x:{uid}:{uid}::/nonexistent:/bin/bash\n")
        with open(self.root / "shadow", "a") as f:
            f.write(f"{me}:OLD:20000:0:99999:7:::\n")
        (self.root / "shadow").chmod(0)
        r = subprocess.run(self.argv([], user=True), env=self.env, input="", capture_output=True, text=True)
        self.assertEqual(r.returncode, 10, r.stderr)
        self.assertEqual(r.stderr, "passwd: cannot reach the password service: No such file or directory\n"
                                   "passwd: password unchanged\n")


if __name__ == "__main__":
    unittest.main()
