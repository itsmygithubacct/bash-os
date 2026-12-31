#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""An ordinary user changes their own password through `passwd serve`
(r134-a5-052): the dialog, whom the service accepts, Debian's rules for the
change, hostile clients and concurrency.

Everything runs in a user namespace on fixture account files, with the uids
of fixture accounts; no system account file is read or written.

Usage: python3 tests/passwd-service.py [BASH]"""

import ctypes
import fcntl
import os
import re
import select
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

import service_harness as harness
from service_harness import BUSY, CLOSED, as_user, result_of, start_as

BINARY = harness.enter_namespace(__file__)
(OK, DENIED, LOCKED, FAILED, _, EXPIRED, MUST_CHANGE, EARLY, NO_ANSWER,
 SAME, SHORT, LONG, INVALID, TOO_LONG, NO_USER, NOT_MEMBER) = range(16)
(CHECK, CHANGE, SHELL, FINGER, GROUP, GROUP_ADD, GROUP_DELETE, GROUP_PASSWORD, GROUP_REMOVE,
 GROUP_RESTRICT) = range(1, 11)
OLD, NEW = harness.PASSWORD, b"Fresh#word22"
ALICE, BOB, TWIN, BANG, EMPTY, STAR, NOBODY, MANY = 4200, 4201, 4202, 4203, 4204, 4205, 65534, 4300
CURRENT_MAX, NEW_MAX = 4096, 512
TODAY = int(time.time()) // 86400
UPDATED = "passwd: password updated successfully\n"
KEPT = "passwd: Authentication token manipulation error\npasswd: password unchanged\n"


def request(ask, current=b"", new=b"", group=b"", **over):
    f = dict(magic=0x32575042, fields=0, current_len=len(current), new_len=len(new)) | over
    return struct.pack("=5I", f["magic"], ask, f["fields"], f["current_len"], f["new_len"]) \
        + current.ljust(CURRENT_MAX, b"\0") + new.ljust(NEW_MAX, b"\0") + group.ljust(64, b"\0")


class Service(harness.ServiceTest):
    command, source = "passwd", BINARY

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(dir=self.tmp.name))
        self.root.chmod(0o755)
        rows = [("root", 0, self.hash), ("alice", ALICE, self.hash), ("bob", BOB, self.hash),
                ("twin1", TWIN, self.hash), ("twin2", TWIN, self.hash), ("bang", BANG, "!" + self.hash),
                ("empty", EMPTY, ""), ("star", STAR, "*"), ("nobody", NOBODY, self.hash)]
        rows += [(f"many{i}", MANY + i, self.hash) for i in range(10)]
        self.passwd, self.shadow = self.root / "etc/passwd", self.root / "etc/shadow"
        self.passwd.parent.mkdir()
        self.passwd.write_text("".join(f"{n}:x:{u}:{u}::/nonexistent:/bin/sh\n" for n, u, _ in rows))
        self.shadow.touch(0o600)
        self.shadow.write_text("".join(f"{n}:{h}:19000:0:99999:7:::\n" for n, _, h in rows))
        self.group, self.gshadow = self.root / "etc/group", self.root / "etc/gshadow"
        self.group.write_text("club:x:5000:bob,star\nother:x:5001:alice\nclubs:x:5002:\nplain:x:5003:alice\n")
        self.gshadow.touch(0o600)
        self.gshadow.write_text("club:!:alice,twin1:bob,star\nother:!:bob:alice\nclubs:!:bob:\n")
        (self.root / "shells").write_text("# shells\n/bin/sh\n/bin/bash\n/bin/nosuch\n")
        (self.root / "login.defs").write_text("#CHFN_RESTRICT frwh\nCHFN_RESTRICT\t\trwh\n")
        self.socket = self.root / "run/socket"
        self.env = dict(PATH="/usr/bin:/bin", LC_ALL="C", TZ="UTC", PHCLIB_PASSWD=str(self.passwd),
                        PHCLIB_GROUP=str(self.group), GSHADOW_FILE=str(self.gshadow),
                        SHELLS_FILE=str(self.root / "shells"), LOGIN_DEFS=str(self.root / "login.defs"),
                        PHCLIB_SHADOW=str(self.shadow), BPW_LOCK_DIR=str(self.root / "fail"),
                        BPW_PASSWD_SOCKET=str(self.socket), PHCLIB_M="1024", PHCLIB_T="1")
        self.log = open(self.root / "log", "w+")
        self.addCleanup(self.log.close)
        self.server = None
        self.addCleanup(self.check_log)
        self.addCleanup(self.stop)
        self.start()

    def check_log(self):
        text = (self.root / "log").read_text()
        self.assertNotRegex(text, "Sanitizer|runtime error")
        for word in (OLD, NEW):
            self.assertNotIn(word.decode(), text)

    def fields(self, name):
        rows = [r.split(":") for r in self.shadow.read_text().splitlines()]
        return next(r for r in rows if r[0] == name)

    def set_fields(self, name, **fields):
        names = "name hash last min max warn inactive expire".split()
        rows = [r.split(":") for r in self.shadow.read_text().splitlines()]
        for r in rows:
            if r[0] == name:
                for k, v in fields.items():
                    r[names.index(k)] = str(v)
        self.shadow.write_text("".join(":".join(r) + "\n" for r in rows))

    def verifies(self, name, password):
        env = self.env | dict(BPW_LOCK_DIR=str(self.root / "other"))
        return subprocess.run([self.binary, "--norc", "-c", 'passwd verify-fd "$1" 0', "_", name],
                              env=env, input=password, capture_output=True).returncode == 0

    def ask(self, uid, *args, **over):
        return as_user(uid, lambda: self.send(request(*args, **over)))

    def unchanged(self, text):
        self.assertEqual(self.shadow.read_text(), text)

    # The dialog

    CURRENT, FIRST, AGAIN = "Current password: ", "New password: ", "Retype new password: "
    ASKED = "Changing password for alice.\nCurrent password: \n"

    def test_dialog(self):
        before = self.shadow.read_text().splitlines()
        status, out = self.terminal(ALICE, ["alice"], [(self.CURRENT, OLD), (self.FIRST, NEW), (self.AGAIN, NEW)])
        self.assertEqual((status, out), (0, self.ASKED + "New password: \nRetype new password: \n" + UPDATED))
        self.assertTrue(self.verifies("alice", NEW))
        self.assertEqual(self.fields("alice")[2:], [str(TODAY), "0", "99999", "7", "", "", ""])
        after = self.shadow.read_text().splitlines()
        self.assertEqual([r for r in after if not r.startswith("alice:")],
                         [r for r in before if not r.startswith("alice:")])
        self.assertEqual(self.shadow.stat().st_mode & 0o7777, 0o600)

    def test_dialog_refusals(self):
        """Debian names the fault and asks again, up to three times."""
        twice = lambda word: [(self.FIRST, word), (self.AGAIN, word)]
        asked = "New password: \nRetype new password: \n"
        status, out = self.terminal(ALICE, ["alice"], [(self.CURRENT, OLD), *twice(OLD), *twice(b"abc"), *twice(b"a" * 512)])
        self.assertEqual((status, out), (10, self.ASKED + asked + "The password has not been changed.\n" + asked
                                         + "You must choose a longer password.\n" + asked
                                         + "You must choose a shorter password.\n" + KEPT))
        status, out = self.terminal(ALICE, ["alice"], [(self.CURRENT, OLD), *twice(b"abc"), *twice(NEW)])
        self.assertEqual(status, 0, out)

    def test_dialog_wrong_current(self):
        status, out = self.terminal(ALICE, ["alice"], [(self.CURRENT, b"nope")])
        self.assertEqual((status, out), (10, self.ASKED + KEPT))
        self.set_fields("alice", last=TODAY, min=10)
        status, out = self.terminal(ALICE, ["alice"], [(self.CURRENT, OLD)])
        self.assertEqual((status, out), (10, self.ASKED + "You must wait longer to change your password.\n" + KEPT))

    def test_dialog_quiet_and_other_account(self):
        answers = [(self.CURRENT, OLD), (self.FIRST, NEW), (self.AGAIN, NEW)]
        status, out = self.terminal(ALICE, ["-q", "alice"], answers)
        self.assertEqual((status, out.startswith("Current password: ")), (0, True), out)
        self.assertEqual(self.terminal(ALICE, ["bob"], []),
                         (1, "passwd: You may not view or modify password information for bob.\n"))

    def test_service_down(self):
        self.stop()
        before = self.shadow.read_text()
        status, out = self.terminal(ALICE, ["alice"], [])
        self.assertEqual((status, out), (10, "passwd: cannot reach the password service: No such file or directory\n"
                                         "passwd: password unchanged\n"))
        self.unchanged(before)

    def test_imposter(self):
        """A listener that is not root is never sent a password."""
        self.stop()
        fake = self.root / "fake"
        fake.mkdir()
        os.chown(fake, BOB, BOB)
        self.env["BPW_PASSWD_SOCKET"] = str(fake / "socket")
        ready, pid = os.pipe(), os.fork()
        if pid == 0:
            os.setresuid(BOB, BOB, BOB)
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(str(fake / "socket"))
            os.chmod(fake / "socket", 0o666)
            s.listen()
            os.write(ready[1], b"x")
            c, _ = s.accept()
            os._exit(1 if c.recv(1) else 0)
        os.read(ready[0], 1)
        status, out = self.terminal(ALICE, ["alice"], [])
        self.assertEqual(status, 10)
        self.assertIn("cannot reach the password service: Operation not permitted", out)
        self.assertEqual(os.waitpid(pid, 0)[1], 0)

    # Who is accepted

    def test_requests(self):
        self.assertEqual(self.ask(ALICE, CHECK, OLD), OK)
        self.assertEqual(self.ask(ALICE, CHECK, b"wrong"), DENIED)
        self.assertEqual(self.ask(ALICE, CHANGE, b"wrong", NEW), DENIED)
        self.assertEqual(self.ask(ALICE, CHANGE, OLD, OLD), SAME)
        self.assertEqual(self.ask(ALICE, CHANGE, OLD, b"five5"), SHORT)
        self.assertEqual(self.ask(ALICE, CHANGE, OLD, b"a" * 512), DENIED)
        self.assertEqual(self.fields("alice")[1:3], [self.hash, "19000"])
        self.assertEqual(self.ask(ALICE, CHANGE, OLD, b"a" * 511), OK)
        self.assertTrue(self.verifies("alice", b"a" * 511))
        self.assertEqual(self.ask(ALICE, CHANGE, b"a" * 511, b"sixsix"), OK)

    def test_refused_peers(self):
        before = self.shadow.read_text()
        for uid in (0, TWIN, BANG, EMPTY, STAR, NOBODY, 4299):
            for current in (OLD, b"", b"!", b"*"):
                with self.subTest(uid=uid, current=current):
                    self.assertEqual(self.ask(uid, CHECK, current), DENIED)
                    self.assertEqual(self.ask(uid, CHANGE, current, NEW), DENIED)
        self.unchanged(before)

    def test_name_with_two_uids(self):
        """The shadow file is keyed by name, so the first entry owns it."""
        with open(self.passwd, "a") as f:
            f.write("bob:x:4299:4299::/nonexistent:/bin/sh\n")
        self.assertEqual(self.ask(4299, CHANGE, OLD, NEW), DENIED)
        with open(self.shadow, "a") as f:
            f.write(f"alice:{self.hash}:19000:0:99999:7:::\n")
        self.assertEqual(self.ask(ALICE, CHANGE, OLD, NEW), DENIED)

    def test_borrowed_identity(self):
        def effective_only():
            os.seteuid(ALICE)
            return self.send(request(CHECK, OLD))

        def other_namespace():
            os.unshare(os.CLONE_NEWUSER)
            return self.send(request(CHECK, OLD))

        self.assertEqual(as_user(0, effective_only), DENIED)
        self.assertEqual(as_user(ALICE, other_namespace), DENIED)

    def test_aging(self):
        """Rules, order and edges as Debian 13's pam_unix applies them."""
        t = TODAY
        for code, f in [
                (OK, dict(last=t + 50, min=10)), (EARLY, dict(last=t - 9, min=10)), (OK, dict(last=t - 10, min=10)),
                (EARLY, dict(last=t, min=1)), (MUST_CHANGE, dict(last=0, min=10)), (OK, dict(last="", min=10)),
                (EXPIRED, dict(last=t - 7, max=5, inactive=2)), (EXPIRED, dict(last=t - 5, max=5, inactive=0)),
                (MUST_CHANGE, dict(last=t - 6, max=5, inactive=2)), (OK, dict(last=t - 600, max="", inactive=2)),
                (EXPIRED, dict(expire=t)), (OK, dict(expire=t + 1)), (EXPIRED, dict(expire=0)),
                (EXPIRED, dict(last=0, expire=t - 1)), (EXPIRED, dict(last=t + 50, expire=t - 3)),
                (MUST_CHANGE, dict(last=t - 15, min=20, max=10)), (EARLY, dict(last=t - 5, min=20, max=10)),
                (OK, dict(last="", min="", max="", warn="")), (DENIED, dict(min="1x"))]:
            with self.subTest(**f):
                self.set_fields("alice", **(dict(hash=self.hash, last=19000, min=0, max=99999, warn=7,
                                                 inactive="", expire="") | f))
                before = self.fields("alice")
                self.assertEqual(self.ask(ALICE, CHECK, OLD), code)
                code = OK if code == MUST_CHANGE else code   # that is how to change it
                self.assertEqual(self.ask(ALICE, CHANGE, OLD, NEW), code)
                after = self.fields("alice")
                self.assertEqual(after[3:], before[3:])
                self.assertEqual(after[2], str(t) if code == OK else before[2])

    def test_lockout(self):
        """Guesses are counted, also parallel ones, and stop the right word."""
        def burst():
            got = []
            threads = [threading.Thread(target=lambda: got.append(self.send_once(request(CHECK, b"guess")))) for _ in range(4)]
            for th in threads:
                th.start()
            for th in threads:
                th.join()
            return got

        seen = []
        while LOCKED not in seen:
            seen += as_user(ALICE, burst)
            self.assertLess(len(seen), 200)
        self.assertEqual(seen.count(DENIED), 5, seen)
        self.assertEqual(self.ask(ALICE, CHANGE, OLD, NEW), LOCKED)
        self.assertEqual(self.ask(BOB, CHECK, OLD), OK)
        status, out = self.terminal(ALICE, ["alice"], [(self.CURRENT, OLD)])
        self.assertEqual(status, 10)
        self.assertRegex(out, r"passwd: account locked; try again in \d+ seconds\n" + re.escape(KEPT))

    # chsh, chfn and gpasswd

    def row(self, file, name):
        return next(r for r in file.read_text().splitlines() if r.startswith(name + ":"))

    def others(self, name="alice"):
        """Every account file without the entry NAME."""
        return [[r for r in f.read_text().splitlines() if not r.startswith(name + ":")]
                for f in (self.passwd, self.shadow, self.group, self.gshadow)]

    PASSWORD, SHELL_IS = "Password: ", "\tLogin Shell [/bin/sh]: "
    SHELL_ASKED = "Password: \nChanging the login shell for alice\nEnter the new value, or press ENTER for the default\n"

    def test_chsh(self):
        before = self.others()
        for args, answers, code, text, shell in [
                (["/bin/bash"], [], 0, "Password: \n", "/bin/bash"),
                (["/bin/sh"], [], 0, "Password: \n", "/bin/sh"),
                ([], [(self.SHELL_IS, b"")], 0, self.SHELL_ASKED + self.SHELL_IS + "\n", "/bin/sh"),
                (["/bin/cat"], [], 1, "Password: \nchsh: /bin/cat is an invalid shell\n", "/bin/sh"),
                (["/bin/nosuch"], [], 1, "Password: \nchsh: /bin/nosuch is an invalid shell\n", "/bin/sh"),
                (["sh"], [], 1, "Password: \nchsh: sh is an invalid shell\n", "/bin/sh"),
                (["/bin/a:b"], [], 1, "Password: \nchsh: Invalid entry: /bin/a:b\n", "/bin/sh"),
                ([], [(self.SHELL_IS, b"  /bin/bash ")], 0, self.SHELL_ASKED + self.SHELL_IS + "  /bin/bash \n", "/bin/bash")]:
            with self.subTest(args=args, answers=answers):
                got = self.terminal(ALICE, ["chsh", *args], [(self.PASSWORD, OLD), *answers])
                self.assertEqual(got, (code, text))
                self.assertEqual(self.row(self.passwd, "alice"), f"alice:x:4200:4200::/nonexistent:{shell}")
        self.assertEqual(self.terminal(ALICE, ["chsh"], [(self.PASSWORD, b"no")]),
                         (1, "Password: \nchsh: PAM: Authentication failure\n"))
        self.assertEqual(self.others(), before)
        self.assertEqual(self.passwd.stat().st_mode & 0o777, 0o644)

    def test_chsh_refusals(self):
        """The service does not rely on the dialog's checks."""
        before = self.others(), self.row(self.passwd, "alice")
        for shell in (b"/bin/cat", b"sh", b"/bin/sh\nroot2:x:0:0::/:/bin/sh", b"/bin/sh:", b"# shells", b"/bin/bash "):
            self.assertEqual(self.ask(ALICE, SHELL, OLD, shell), INVALID, shell)
        self.assertEqual(self.ask(ALICE, SHELL, b"no", b"/bin/bash"), DENIED)
        self.assertEqual(self.ask(TWIN, SHELL, OLD, b"/bin/bash"), DENIED)
        for code, f in ((EXPIRED, dict(expire=1)), (MUST_CHANGE, dict(expire="", last=0)), (OK, dict(last=TODAY, min=9))):
            self.set_fields("alice", **f)
            self.assertEqual(self.ask(ALICE, SHELL, OLD, b"/bin/sh"), code)
        self.set_fields("alice", last=19000, min=0)
        self.assertEqual((self.others(), self.row(self.passwd, "alice")), before)
        self.passwd.write_text(self.passwd.read_text().replace("alice:x:4200:4200::/nonexistent:/bin/sh",
                                                               "alice:x:4200:4200::/nonexistent:/bin/false"))
        self.assertEqual(self.ask(ALICE, SHELL, OLD, b"/bin/sh"), DENIED)
        self.assertEqual(self.terminal(ALICE, ["chsh", "/bin/sh"], []), (1, "You may not change the shell for 'alice'.\n"))

    def gecos(self, value=None):
        if value is not None:
            rows = [r.split(":") for r in self.passwd.read_text().splitlines()]
            for r in rows:
                if r[0] == "alice":
                    r[4] = value
            self.passwd.write_text("".join(":".join(r) + "\n" for r in rows))
        return self.row(self.passwd, "alice").split(":")[4]

    def test_chfn(self):
        self.gecos("Al,1,2,3,x=1,o")
        before = self.others()
        asked = "Password: \nChanging the user information for alice\nEnter the new value, or press ENTER for the default\n"
        prompts = ["\tRoom Number [1]: ", "\tWork Phone [2]: ", "\tHome Phone [3]: "]
        got = self.terminal(ALICE, ["chfn"], [(self.PASSWORD, OLD), (prompts[0], b" 11 "), (prompts[1], b""), (prompts[2], b"33")])
        self.assertEqual(got, (0, asked + "\tFull Name: Al\n" + prompts[0] + " 11 \n" + prompts[1] + "\n" + prompts[2] + "33\n"))
        self.assertEqual(self.gecos(), "Al,11,2,33,x=1,o")
        self.terminal(ALICE, ["chfn"], [(self.PASSWORD, OLD), (prompts[0].replace("1", "11"), b""), (prompts[1], b" "), ("[33]: ", b"")])
        self.assertEqual(self.gecos(), "Al,11,,33,x=1,o")
        self.gecos("Al,11,2,33,x=1,o")
        before = self.others()
        for args, code, text, result in [
                (["r", "5", "h", "6"], 0, "", "Al,5,2,6,x=1,o"), (["w", ""], 0, "", "Al,5,,6,x=1,o"),
                (["r", "a,b"], 1, "chfn: invalid room number: 'a,b'\n", "Al,5,,6,x=1,o"),
                (["h", "a=b"], 1, "chfn: invalid home phone: 'a=b'\n", "Al,5,,6,x=1,o"),
                (["w", "a" * 80], 1, "chfn: fields too long\n", "Al,5,,6,x=1,o"),
                (["w", "\u00e9"], 1, "chfn: invalid work phone: '\u00e9'\n", "Al,5,,6,x=1,o"),
                (["r", "\u00e9"], 0, "chfn: room number with non-ASCII characters: '\u00e9'\n", "Al,\u00e9,,6,x=1,o")]:
            with self.subTest(args=args):
                got = self.terminal(ALICE, ["chfn", *args], [(self.PASSWORD, OLD)])
                self.assertEqual(got, (code, "Password: \n" + text))
                self.assertEqual(self.gecos(), result)
        self.assertEqual(self.terminal(ALICE, ["chfn", "f", "New"], []), (1, "chfn: Permission denied.\n"))
        self.assertEqual(self.others(), before)

    def test_chfn_refusals(self):
        self.gecos("Al,1,2,3,o")
        for code, fields, value in [
                (DENIED, 1, b"x,,,"), (DENIED, 3, b"x,y,,"), (DENIED, 16, b",,,"), (DENIED, 0, b",,,"),
                (DENIED, 2, b",y"), (DENIED, 2, b",y,,,z"), (INVALID, 2, b",a:b,,"), (INVALID, 2, b",a\nb,,"),
                (INVALID, 8, b",,,\x7f"), (TOO_LONG, 2, b"," + b"y" * 200 + b",,")]:
            with self.subTest(fields=fields, value=value):
                self.assertEqual(self.ask(ALICE, FINGER, OLD, value, fields=fields), code)
        self.assertEqual(self.ask(ALICE, FINGER, b"no", b",y,,", fields=2), DENIED)
        self.assertEqual(self.gecos(), "Al,1,2,3,o")
        for setting, allowed in (("frwh", 15), ("yes", 14), ("no", 15), ("", 0), ("r", 2)):
            (self.root / "login.defs").write_text(f"CHFN_RESTRICT {setting}\n" if setting else "")
            for bit in (1, 2, 4, 8):
                self.assertEqual(self.ask(ALICE, FINGER, OLD, b"a,b,c,d", fields=bit), OK if bit & allowed else DENIED)

    def test_gpasswd(self):
        before = self.others("club")
        run = lambda uid, *args: self.terminal(uid, ["gpasswd", *args], [])
        self.assertEqual(run(ALICE, "add", "club", "many1"), (0, "Adding user many1 to group club\n"))
        self.assertEqual(run(ALICE, "add", "club", "many1"), (0, "Adding user many1 to group club\n"))
        self.assertEqual(run(ALICE, "delete", "club", "bob"), (0, "Removing user bob from group club\n"))
        self.assertEqual(run(ALICE, "delete", "club", "bob"),
                         (3, "Removing user bob from group club\ngpasswd: user 'bob' is not a member of 'club'\n"))
        self.assertEqual(run(ALICE, "add", "club", "ghost"), (3, "gpasswd: user 'ghost' does not exist\n"))
        self.assertEqual(self.row(self.group, "club"), "club:x:5000:star,many1")
        self.assertEqual(self.row(self.gshadow, "club"), "club:!:alice,twin1:star,many1")
        self.assertEqual(run(ALICE, "remove", "club"), (0, ""))
        self.assertEqual(self.row(self.gshadow, "club"), "club::alice,twin1:star,many1")
        self.assertEqual(run(ALICE, "restrict", "club"), (0, ""))
        first, again = ("New Password: ", b"g1"), "Re-enter new password: "
        asked = "Changing the password for group club\n" + "New Password: \nRe-enter new password: \n"
        self.assertEqual(self.terminal(ALICE, ["gpasswd", "password", "club"], [first, (again, b"g1")]), (0, asked))
        self.assertRegex(self.row(self.gshadow, "club"), r"^club:\$argon2id\$[^:]+:alice,twin1:star,many1$")
        kept, wrong = self.gshadow.read_text(), "They don't match; try again\n"
        rest = asked.split("\n", 1)[1]
        self.assertEqual(self.terminal(ALICE, ["gpasswd", "password", "club"], [first, (again, b"g2")] * 3),
                         (1, asked + wrong + rest + wrong + rest + "gpasswd: Try again later\n"))
        self.assertEqual(self.gshadow.read_text(), kept)
        self.assertEqual(self.others("club"), before)
        self.assertEqual(self.gshadow.stat().st_mode & 0o777, 0o600)

    def test_gpasswd_refusals(self):
        """Only an administrator in gshadow: not a member, nor a look-alike."""
        before = [f.read_text() for f in (self.group, self.gshadow)]
        asks = [(GROUP, b""), (GROUP_ADD, b"alice"), (GROUP_DELETE, b"bob"), (GROUP_PASSWORD, b"x"), (GROUP_REMOVE, b""), (GROUP_RESTRICT, b"")]
        for uid, group in ((BOB, b"club"), (STAR, b"club"), (TWIN, b"club"), (ALICE, b"other"), (ALICE, b"clubs"), (ALICE, b"plain"),
                           (ALICE, b"ghost"), (ALICE, b"club:!"), (ALICE, b"clu"), (MANY, b"club"), (0, b"club")):
            for ask, new in asks:
                with self.subTest(uid=uid, group=group, ask=ask):
                    self.assertEqual(self.ask(uid, ask, b"", new, group), DENIED)
        for name in (b"ghost", b"a:b", b"", b"bob,root", b"bob\nx:y", b"-x"):
            self.assertEqual(self.ask(ALICE, GROUP_ADD, b"", name, b"club"), NO_USER, name)
            self.assertEqual(self.ask(ALICE, GROUP_DELETE, b"", name, b"club"), NOT_MEMBER, name)
        self.assertEqual([f.read_text() for f in (self.group, self.gshadow)], before)
        self.assertEqual(self.terminal(BOB, ["gpasswd", "password", "club"], []), (1, "gpasswd: Permission denied.\n"))

    def test_lockout_is_shared(self):
        for ask, new in ((SHELL, b"/bin/sh"), (FINGER, b",1,,"), (CHECK, b""), (CHANGE, NEW), (SHELL, b"/bin/sh")):
            self.assertEqual(self.ask(ALICE, ask, b"guess", new, fields=2 * (ask == FINGER)), DENIED)
        for ask, new in ((SHELL, b"/bin/sh"), (FINGER, b",1,,"), (CHECK, b""), (CHANGE, NEW)):
            self.assertEqual(self.ask(ALICE, ask, OLD, new, fields=2 * (ask == FINGER)), LOCKED)

    # Hostile clients

    def test_malformed(self):
        before = self.shadow.read_text()
        good = request(CHANGE, OLD, NEW)
        bad = [request(CHANGE, OLD, NEW, magic=1), request(0, OLD), request(11, OLD, NEW), request(2 ** 32 - 1, OLD),
               request(CHECK, OLD, NEW), request(CHECK, OLD, fields=1), request(CHECK, OLD, group=b"club"),
               request(GROUP), request(GROUP, OLD, group=b"club"), request(GROUP, group=b"club\0x"),
               request(GROUP, group=b"c" * 64), request(GROUP_REMOVE, new=b"x", group=b"club"),
               request(CHECK, OLD, current_len=CURRENT_MAX + 1), request(CHECK, OLD, current_len=2 ** 32 - 1),
               request(CHANGE, OLD, NEW, new_len=NEW_MAX + 1), request(CHANGE, OLD, NEW, new_len=2 ** 32 - 1),
               request(CHANGE, OLD, NEW, current_len=0), request(CHANGE, OLD, NEW, new_len=len(NEW) - 1),
               good[:20] + os.urandom(len(good) - 20), b"\xff" * len(good), b"\0" * len(good)]
        bad += [os.urandom(len(good)) for _ in range(20)]
        for data in bad:
            self.assertEqual(as_user(ALICE, lambda: self.send(data)), DENIED, data[:32])
        for size in (0, 1, 15, 16, 4000, len(good) - 1):
            self.assertEqual(as_user(ALICE, lambda: self.send(good[:size])), CLOSED, size)
        self.unchanged(before)
        self.assertEqual(self.ask(ALICE, CHECK, OLD), OK)

    def test_early_close_and_long_input(self):
        def rude():
            for size in (0, 5, 3000):
                with self.connect() as s:
                    try:
                        s.sendall(request(CHECK, OLD)[:size])
                    except BrokenPipeError:
                        pass   # the one before is still being served
            self.send_once(request(CHECK, OLD) + b"x" * 1000000)
        self.assertIsNone(as_user(ALICE, rude))
        self.assertEqual(self.ask(ALICE, CHECK, OLD), OK)

    def test_pieces(self):
        def dribble():
            data = request(CHANGE, OLD, NEW)
            with self.connect() as s:
                for i in range(0, len(data), 200):
                    s.sendall(data[i:i + 200])
                    time.sleep(0.01)
                return self.reply(s)
        self.assertEqual(as_user(ALICE, dribble), OK)

    def hold(self, uids):
        """Processes that connect as UIDS, send a little and then nothing.
        Each returned descriptor ends when the service has hung up."""
        pids = []
        for uid in uids:
            r, w = os.pipe()
            pid = os.fork()
            if pid == 0:
                try:
                    os.setresgid(uid, uid, uid)
                    os.setresuid(uid, uid, uid)
                    s = self.connect()
                    try:
                        s.sendall(b"BPW2")
                    except BrokenPipeError:
                        pass   # already refused
                    os.write(w, b"x")
                    self.reply(s)
                    os.close(w)
                    signal.pause()
                finally:
                    os._exit(1)
            os.close(w)
            self.addCleanup(lambda p=pid: (os.kill(p, signal.SIGKILL), os.waitpid(p, 0)))
            self.assertEqual(os.read(r, 1), b"x")
            pids.append(r)
            self.addCleanup(os.close, r)
        return pids

    def once(self, uid):
        return as_user(uid, lambda: self.send_once(request(CHECK, OLD)))

    def test_silent_client(self):
        """A client that stops blocks its own uid only, and not for long."""
        start = time.monotonic()
        ended, = self.hold([ALICE])
        self.assertEqual(self.once(ALICE), BUSY)
        self.assertEqual(self.ask(BOB, CHANGE, OLD, NEW), OK)
        child, = self.children(1)
        self.assertRegex(Path(f"/proc/{child}/limits").read_text(), r"Max core file size +0 +0 ")
        self.assertEqual(os.read(ended, 1), b"")
        self.assertLess(time.monotonic() - start, 20)
        self.assertEqual(self.ask(ALICE, CHECK, OLD), OK)

    def test_places(self):
        self.hold(range(MANY, MANY + 8))
        self.children(8)
        self.assertEqual(self.once(ALICE), BUSY)
        self.children(8)
        time.sleep(11)
        self.assertEqual(self.ask(ALICE, CHECK, OLD), OK)

    def test_uids_without_account_take_no_place(self):
        self.hold([4299, 5000, 5001, 5002, 5003, 5004, 5005, 5006, TWIN])
        self.children(0)

    def change_during_update(self, path, account, column, value):
        """Simulate an administrator replacing the file while a change waits."""
        replacement = self.root / "replacement"
        replacement.touch(path.stat().st_mode & 0o777)
        rows = [row.split(":") for row in path.read_text().splitlines()]
        next(row for row in rows if row[0] == account)[column] = str(value)
        replacement.write_text("".join(":".join(row) + "\n" for row in rows))
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, directory)
        fcntl.flock(directory, fcntl.LOCK_EX)
        libc = ctypes.CDLL(None)
        events = libc.inotify_init1(os.O_CLOEXEC)
        self.assertGreaterEqual(events, 0)
        self.addCleanup(os.close, events)
        # IN_OPEN on the directory itself marks the start of the transaction.
        self.assertGreaterEqual(libc.inotify_add_watch(events, os.fsencode(path.parent), 0x20), 0)
        client = start_as(ALICE, lambda: self.send(request(CHANGE, OLD, NEW)))
        try:
            opened = False
            while not opened:
                self.assertTrue(select.select([events], [], [], 10)[0], "no account directory open")
                buf = os.read(events, 4096)
                pos = 0
                while pos < len(buf):
                    _, mask, _, length = struct.unpack_from("=iIII", buf, pos)
                    opened |= bool(mask & 0x40000000)  # IN_ISDIR
                    pos += 16 + length
            replacement.replace(path)
        finally:
            fcntl.flock(directory, fcntl.LOCK_UN)
            result = result_of(client)
        return result

    def test_unrelated_replacement(self):
        self.assertEqual(self.change_during_update(self.shadow, "bob", 3, 3), OK)
        self.assertTrue(self.verifies("alice", NEW))
        self.assertEqual(self.fields("bob")[3], "3")

    def test_recheck_policy(self):
        self.set_fields("alice", last=TODAY)
        self.assertEqual(self.change_during_update(self.shadow, "alice", 3, 1), EARLY)
        self.assertEqual(self.fields("alice")[1:4], [self.hash, str(TODAY), "1"])

    def test_recheck_lock(self):
        self.assertEqual(self.change_during_update(self.shadow, "alice", 1, "!" + self.hash), DENIED)
        self.assertEqual(self.fields("alice")[1], "!" + self.hash)

    def test_recheck_owner(self):
        before = self.shadow.read_text()
        self.assertEqual(self.change_during_update(self.passwd, "alice", 2, 4900), DENIED)
        self.unchanged(before)

    def test_wait_for_writer(self):
        """A busy writer leaves the account untouched and the request retryable."""
        before = self.shadow.read_text()
        directory = os.open(self.shadow.parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, directory)
        fcntl.flock(directory, fcntl.LOCK_EX)
        try:
            code = as_user(ALICE, lambda: self.send_once(request(CHANGE, OLD, NEW)))
            self.assertEqual(code, BUSY)
            self.unchanged(before)
        finally:
            fcntl.flock(directory, fcntl.LOCK_UN)
        self.assertEqual(self.ask(ALICE, CHANGE, OLD, NEW), OK)
        self.assertTrue(self.verifies("alice", NEW))

    def test_concurrent_changes(self):
        """Every change survives the others, also next to a busy user."""
        stop = self.root / "stop"

        def busy():
            words, codes = [OLD, NEW], set()
            while not stop.exists():
                codes.add(self.send(request(CHANGE, *words)))
                words.reverse()
            return codes

        noise = start_as(BOB, busy)
        users = [start_as(MANY + i, lambda: self.send(request(CHANGE, OLD, b"pw-of-%d" % i))) for i in range(10)]
        results = [result_of(u) for u in users]
        stop.touch()
        self.assertEqual(result_of(noise), {OK})
        self.assertEqual(results, [OK] * 10)
        for i in range(10):
            self.assertTrue(self.verifies(f"many{i}", b"pw-of-%d" % i))
        self.assertEqual(len(self.shadow.read_text().splitlines()), 19)
        self.assertEqual(sorted(p.name for p in self.shadow.parent.iterdir()), ["group", "gshadow", "passwd", "shadow"])

    def test_no_password_left_in_the_listener(self):
        self.assertEqual(self.ask(ALICE, CHANGE, OLD, NEW), OK)
        pid = self.server.pid
        with open(f"/proc/{pid}/mem", "rb", 0) as mem:
            for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
                span, mode = line.split()[:2]
                low, high = (int(x, 16) for x in span.split("-"))
                if mode.startswith("rw") and high - low < 1 << 28:
                    mem.seek(low)
                    try:
                        data = mem.read(high - low)
                    except OSError:
                        continue
                    self.assertNotIn(NEW, data)
                    self.assertNotIn(OLD, data)

    # The service itself

    def test_modes(self):
        run, sock = self.socket.parent.stat(), self.socket.stat()
        self.assertEqual((run.st_uid, run.st_mode & 0o7777), (0, 0o755))
        self.assertEqual((sock.st_uid, sock.st_mode & 0o7777), (0, 0o666))

    def test_stop_and_restart(self):
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            self.assertEqual(self.stop(sig), 0)
            self.assertFalse(self.socket.exists())
            self.start()
        self.stop(signal.SIGKILL)
        self.assertTrue(self.socket.exists())
        self.start()
        self.assertEqual(self.ask(ALICE, CHECK, OLD), OK)

    def test_one_service(self):
        other = self.spawn()
        self.assertEqual(other.wait(20), 1)
        self.assertIn("already running", (self.root / "log").read_text())
        self.assertEqual(self.ask(ALICE, CHECK, OLD), OK)

    def test_unsafe_directory(self):
        self.stop()
        run = self.socket.parent
        for spoil in (lambda: run.chmod(0o777), lambda: (run.chmod(0o755), os.chown(run, ALICE, ALICE)),
                      lambda: (run.rmdir(), run.symlink_to(self.root))):
            spoil()
            self.assertEqual(self.spawn().wait(20), 1)
            self.assertFalse(self.socket.exists())

    def test_stop_at_start(self):
        """A signal just after the socket appeared leaves none behind."""
        self.stop()
        for _ in range(25):
            self.server = self.spawn()
            while not self.socket.exists() and self.server.poll() is None:
                pass
            self.assertEqual(self.stop(), 0)
            self.assertFalse(self.socket.exists())

    def test_only_root_serves(self):
        self.stop()
        r = subprocess.run([self.binary, "--norc", "-c", "passwd serve"], env=self.env, user=ALICE, group=ALICE,
                           extra_groups=[], cwd="/", capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (1, "passwd: Permission denied.\n"))


if __name__ == "__main__":
    unittest.main()
