#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""An ordinary user changes their own password through `passwd serve`
(r134-a5-052): the dialog, whom the service accepts, Debian's rules for the
change, hostile clients and concurrency.

Everything runs in a user namespace on fixture account files, with the uids
of fixture accounts; no system account file is read or written.

Usage: python3 tests/passwd-service.py [BASH]"""

import os
import pickle
import pty
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import unittest
from pathlib import Path

BINARY = os.path.abspath(sys.argv.pop(1) if len(sys.argv) > 1 else "out/bash")
if os.environ.get("PASSWD_SERVICE_INNER") != "1":
    enter = ["unshare", "-r", "--map-auto"]
    if not shutil.which("unshare") or subprocess.run([*enter, "true"], capture_output=True).returncode:
        print("passwd-service: skipped, no user namespace with several uids")
        sys.exit(0)
    os.environ["PASSWD_SERVICE_INNER"] = "1"
    os.execvp(enter[0], [*enter, sys.executable, os.path.abspath(__file__), BINARY, *sys.argv[1:]])

OK, DENIED, LOCKED, EARLY, SAME, SHORT, LONG, FAILED, BUSY = range(9)
CHECK, CHANGE = 1, 2
CLOSED = "closed"          # the connection ended without an answer
OLD, NEW = b"Old-secret1", b"Fresh#word22"
ALICE, BOB, TWIN, BANG, EMPTY, STAR, NOBODY, MANY = 4200, 4201, 4202, 4203, 4204, 4205, 65534, 4300
CURRENT_MAX, NEW_MAX = 4096, 512
TODAY = int(time.time()) // 86400
UPDATED = "passwd: password updated successfully\n"
KEPT = "passwd: Authentication token manipulation error\npasswd: password unchanged\n"


def request(ask, current, new=b"", **over):
    f = dict(magic=0x31575042, current_len=len(current), new_len=len(new)) | over
    return struct.pack("=4I", f["magic"], ask, f["current_len"], f["new_len"]) \
        + current.ljust(CURRENT_MAX, b"\0") + new.ljust(NEW_MAX, b"\0")


def start_as(uid, action):
    """Run action() in a child that is UID in every respect."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setresgid(uid, uid, uid)
            os.setresuid(uid, uid, uid)
            result = action()
        except BaseException:
            result = traceback.format_exc()
        with os.fdopen(w, "wb") as f:
            pickle.dump(result, f)
        os._exit(0)
    os.close(w)
    return pid, r


def result_of(child):
    pid, r = child
    with os.fdopen(r, "rb") as f:
        result = pickle.load(f)
    os.waitpid(pid, 0)
    return result


def as_user(uid, action):
    return result_of(start_as(uid, action))


class Service(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="bash-os-passwd-service-")
        cls.addClassCleanup(cls.tmp.cleanup)
        top = Path(cls.tmp.name)
        top.chmod(0o755)
        cls.binary = str(top / "bash")
        shutil.copy(BINARY, cls.binary)
        os.chmod(cls.binary, 0o755)
        seed = top / "seed"
        seed.mkdir()
        (seed / "passwd").write_text("a:x:1:1::/:/bin/sh\n")
        (seed / "shadow").write_text("a:!:1:0:99999:7:::\n")
        (seed / "shadow").chmod(0o600)
        env = dict(PATH="/usr/bin:/bin", LC_ALL="C", PHCLIB_PASSWD=str(seed / "passwd"),
                   PHCLIB_SHADOW=str(seed / "shadow"), PHCLIB_M="1024", PHCLIB_T="1")
        subprocess.run([cls.binary, "--norc", "-c", "passwd set-fd a 0"], env=env, input=OLD, check=True)
        cls.old = (seed / "shadow").read_text().split(":")[1]

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(dir=self.tmp.name))
        self.root.chmod(0o755)
        rows = [("root", 0, self.old), ("alice", ALICE, self.old), ("bob", BOB, self.old),
                ("twin1", TWIN, self.old), ("twin2", TWIN, self.old), ("bang", BANG, "!" + self.old),
                ("empty", EMPTY, ""), ("star", STAR, "*"), ("nobody", NOBODY, self.old)]
        rows += [(f"many{i}", MANY + i, self.old) for i in range(10)]
        self.passwd, self.shadow = self.root / "etc/passwd", self.root / "etc/shadow"
        self.passwd.parent.mkdir()
        self.passwd.write_text("".join(f"{n}:x:{u}:{u}::/nonexistent:/bin/sh\n" for n, u, _ in rows))
        self.shadow.touch(0o600)
        self.shadow.write_text("".join(f"{n}:{h}:19000:0:99999:7:::\n" for n, _, h in rows))
        self.socket = self.root / "run/socket"
        self.env = dict(PATH="/usr/bin:/bin", LC_ALL="C", TZ="UTC", PHCLIB_PASSWD=str(self.passwd),
                        PHCLIB_SHADOW=str(self.shadow), BPW_LOCK_DIR=str(self.root / "fail"),
                        BPW_PASSWD_SOCKET=str(self.socket), PHCLIB_M="1024", PHCLIB_T="1")
        self.log = open(self.root / "log", "w+")
        self.addCleanup(self.log.close)
        self.server = None
        self.addCleanup(self.check_log)
        self.addCleanup(self.stop)
        self.start()

    def spawn(self):
        return subprocess.Popen([self.binary, "--norc", "-c", "passwd serve; exit $?"], env=self.env,
                                stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log)

    def start(self):
        self.server = self.spawn()
        end = time.monotonic() + 20
        while time.monotonic() < end and self.server.poll() is None:
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.connect(str(self.socket))
                return
            except OSError:
                time.sleep(0.02)
        self.fail("the service did not start: " + (self.root / "log").read_text())

    def stop(self, sig=signal.SIGTERM):
        if self.server and self.server.poll() is None:
            self.server.send_signal(sig)
            return self.server.wait(20)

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

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(30)
        s.connect(str(self.socket))
        return s

    def reply(self, s):
        data = b""
        try:
            while len(data) < 8:
                part = s.recv(8 - len(data))
                if not part:
                    return CLOSED
                data += part
        except ConnectionResetError:
            return CLOSED
        return struct.unpack("=2I", data)[0]

    def send_once(self, data):
        """Send DATA and end the input; the answer, also an early one."""
        with self.connect() as s:
            try:
                s.sendall(data)
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            return self.reply(s)

    def send(self, data):
        """The same, waiting out BUSY."""
        while True:
            code = self.send_once(data)
            if code != BUSY:
                return code
            time.sleep(0.02)

    def ask(self, uid, *args, **over):
        return as_user(uid, lambda: self.send(request(*args, **over)))

    def children(self, count):
        """The service's children, once there are COUNT of them."""
        pid, end = self.server.pid, time.monotonic() + 5
        while True:
            found = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
            if len(found) == count or time.monotonic() > end:
                self.assertEqual(len(found), count)
                return found
            time.sleep(0.02)

    def unchanged(self, text):
        self.assertEqual(self.shadow.read_text(), text)

    def terminal(self, uid, args, answers):
        pid, fd = pty.fork()
        if pid == 0:
            os.setgroups([])
            os.setresgid(uid, uid, uid)
            os.setresuid(uid, uid, uid)
            os.chdir("/")
            os.execve(self.binary, [self.binary, "--norc", "-c", 'passwd "$@"; exit $?', "_", *args], self.env)
        out, seen, answers, end = "", 0, list(answers), time.monotonic() + 40
        while time.monotonic() < end:
            if answers and answers[0][0] in out[seen:]:
                seen = len(out)
                time.sleep(0.1)   # echo is off once the prompt is out
                os.write(fd, answers.pop(0)[1] + b"\n")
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
        self.assertEqual(self.ask(ALICE, CHANGE, OLD, b"a" * 512), LONG)
        self.assertEqual(self.fields("alice")[1:3], [self.old, "19000"])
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
            f.write(f"alice:{self.old}:19000:0:99999:7:::\n")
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
                (EARLY, dict(last=t, min=1)), (OK, dict(last=0, min=10)), (OK, dict(last="", min=10)),
                (DENIED, dict(last=t - 7, max=5, inactive=2)), (DENIED, dict(last=t - 5, max=5, inactive=0)),
                (OK, dict(last=t - 6, max=5, inactive=2)), (OK, dict(last=t - 600, max="", inactive=2)),
                (DENIED, dict(expire=t)), (OK, dict(expire=t + 1)), (DENIED, dict(expire=0)),
                (DENIED, dict(last=0, expire=t - 1)), (DENIED, dict(last=t + 50, expire=t - 3)),
                (OK, dict(last=t - 15, min=20, max=10)), (EARLY, dict(last=t - 5, min=20, max=10)),
                (OK, dict(last="", min="", max="", warn="")), (DENIED, dict(min="1x"))]:
            with self.subTest(**f):
                self.set_fields("alice", **(dict(hash=self.old, last=19000, min=0, max=99999, warn=7,
                                                 inactive="", expire="") | f))
                before = self.fields("alice")
                self.assertEqual(self.ask(ALICE, CHECK, OLD), code)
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

    # Hostile clients

    def test_malformed(self):
        before = self.shadow.read_text()
        good = request(CHANGE, OLD, NEW)
        bad = [request(CHANGE, OLD, NEW, magic=1), request(0, OLD), request(3, OLD, NEW), request(2 ** 32 - 1, OLD),
               request(CHECK, OLD, NEW), request(CHANGE, OLD),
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
                        s.sendall(b"BPW1")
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
        self.assertEqual(sorted(p.name for p in self.shadow.parent.iterdir()), ["passwd", "shadow"])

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

    def test_only_root_serves(self):
        self.stop()
        r = subprocess.run([self.binary, "--norc", "-c", "passwd serve"], env=self.env, user=ALICE, group=ALICE,
                           extra_groups=[], cwd="/", capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (1, "passwd: Permission denied.\n"))


if __name__ == "__main__":
    unittest.main()
