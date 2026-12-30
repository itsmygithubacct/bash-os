# SPDX-License-Identifier: MIT
"""What passwd-service.py and su-service.py share: a user namespace with
several uids, a service in it, and clients with the uid of an account."""

import os
import pickle
import pty
import resource
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time
import traceback
import unittest
from pathlib import Path

CLOSED = "closed"          # the connection ended without an answer
BUSY = 4
PASSWORD = b"Old-secret1"


def enter_namespace(script):
    """Run SCRIPT again as root of a new user namespace; returns the bash to
    test, the script's first argument."""
    binary = os.path.abspath(sys.argv.pop(1) if len(sys.argv) > 1 else "out/bash")
    # Not the caller's: the accounts must be able to read what is made here, and
    # a namespace's root cannot give a client's higher limit to its session.
    os.umask(0o022)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if os.environ.get("SERVICE_TEST_INNER") != "1":
        enter = ["unshare", "-r", "--map-auto"]
        if not shutil.which("unshare") or subprocess.run([*enter, "true"], capture_output=True).returncode:
            print(f"{Path(script).name}: skipped, no user namespace with several uids")
            sys.exit(0)
        os.environ["SERVICE_TEST_INNER"] = "1"
        os.execvp(enter[0], [*enter, sys.executable, os.path.abspath(script), binary, *sys.argv[1:]])
    return binary


def start_as(uid, action, groups=()):
    """Run action() in a child that is UID in every respect."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups(groups)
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


def as_user(uid, action, groups=()):
    return result_of(start_as(uid, action, groups))


class ServiceTest(unittest.TestCase):
    """setUp of a subclass sets root, env, socket, log and server; the class
    has the command's name and SOURCE, the bash to test."""

    serve = "serve"

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="bash-os-service-")
        cls.addClassCleanup(cls.tmp.cleanup)
        top = Path(cls.tmp.name)
        top.chmod(0o755)
        cls.binary = str(top / "bash")
        shutil.copy(cls.source, cls.binary)
        os.chmod(cls.binary, 0o755)
        seed = top / "seed"
        seed.mkdir()
        (seed / "passwd").write_text("a:x:1:1::/:/bin/sh\n")
        (seed / "shadow").write_text("a:!:1:0:99999:7:::\n")
        (seed / "shadow").chmod(0o600)
        env = dict(PATH="/usr/bin:/bin", LC_ALL="C", PHCLIB_PASSWD=str(seed / "passwd"),
                   PHCLIB_SHADOW=str(seed / "shadow"), PHCLIB_M="1024", PHCLIB_T="1")
        subprocess.run([cls.binary, "--norc", "-c", "passwd set-fd a 0"], env=env, input=PASSWORD, check=True)
        cls.hash = (seed / "shadow").read_text().split(":")[1]

    def spawn(self):
        return subprocess.Popen([self.binary, "--norc", "-c", f"{self.command} {self.serve}; exit $?"], env=self.env,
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

    def children(self, count):
        """The service's children, once there are COUNT of them."""
        pid, end = self.server.pid, time.monotonic() + 5
        while True:
            found = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
            if len(found) == count or time.monotonic() > end:
                self.assertEqual(len(found), count)
                return found
            time.sleep(0.02)

    def terminal(self, uid, args, answers, groups=(), shell=()):
        """Run the command, or bash with the words SHELL, on a new terminal.
        Each of ANSWERS is a prompt to wait for and the line, or keys that
        end with a control character, to type then."""
        ready, go = os.pipe()
        pid, fd = pty.fork()
        if pid == 0:
            os.read(ready, 1)   # a prompt turns the echo off: not before the modes are read
            os.setgroups(groups)
            os.setresgid(uid, uid, uid)
            os.setresuid(uid, uid, uid)
            os.chdir("/")
            os.execve(self.binary, [self.binary, "--norc",
                                    *(shell or ["-c", self.command + ' "$@"; exit $?', "_", *args])], self.env)
        modes = termios.tcgetattr(fd)
        os.write(go, b"x")
        os.close(ready)
        os.close(go)
        out, seen, answers, end = "", 0, list(answers), time.monotonic() + 40
        while time.monotonic() < end:
            if answers and answers[0][0] in out[seen:]:
                seen = len(out)
                time.sleep(0.1)   # echo is off once the prompt is out
                line = answers.pop(0)[1]
                os.write(fd, line if line and line[-1] < 32 else line + b"\n")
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
            os.waitpid(pid, 0)
            self.fail(f"no end after {out!r}, with {answers} left")
        status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        self.assertEqual(termios.tcgetattr(fd), modes, "the terminal's modes were not restored")
        os.close(fd)
        self.assertEqual(answers, [], out)
        return status, out.replace("\r", "")
