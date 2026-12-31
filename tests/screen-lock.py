#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""screen waits for the lock of its layout, 15 s and by the clock: screen-lock.py BASH.

Each case has a state directory of its own, and all run at once. A signal is
sent when the shell is seen to have the lock file open.
"""
import fcntl
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time

BASH = str(Path(sys.argv[1]).resolve())
# Started with & by a script, this would ignore SIGINT, and a shell cannot trap
# what it was told to ignore.
signal.signal(signal.SIGINT, signal.default_int_handler)
SLOW = 40                       # for whatever the machine does besides
BUSY = "another layout operation is in progress"


def until(what, question, seconds=SLOW):
    end = time.monotonic() + seconds
    while not (answer := question()):
        assert time.monotonic() < end, f"no {what} after {seconds} s"
        time.sleep(0.01)
    return answer


class Case:
    def __init__(self, root):
        self.state = root / "state"
        self.lock = self.state / ".layout.lock"
        self.env = dict(PATH="/usr/bin:/bin", LC_ALL="C", TERM="dumb", HOME=str(root), HISTFILE="",
                        BASHSCREEN_STATE_DIR=str(self.state))
        assert self.start('screen run -n first --metadata').wait(SLOW) == 0

    def start(self, script, **more):
        return subprocess.Popen([BASH, "--norc", "-c", script], env=self.env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **more)

    def hold(self):
        held = open(self.lock)
        fcntl.flock(held, fcntl.LOCK_EX)
        return held

    def waits(self, pid):
        """PID has the lock file open; returns the time."""
        def opened():
            for fd in Path(f"/proc/{pid}/fd").iterdir():
                try:
                    if os.readlink(fd) == str(self.lock):
                        return time.monotonic()
                except FileNotFoundError:
                    pass
        return until("command at the lock", opened)

    def has(self, name):
        return (self.state / name).is_dir()


def held_5_s(case):
    held = case.hold()
    shell = case.start("screen run -n second --metadata")
    since = case.waits(shell.pid)
    time.sleep(5)
    assert shell.poll() is None, ("gave up", shell.communicate())
    held.close()
    out, _ = shell.communicate(timeout=SLOW)
    assert (shell.returncode, case.has("second")) == (0, True), (shell.returncode, out)
    return f"waited {time.monotonic() - since:.1f} s"


def holder_killed(case):
    code = "import fcntl,sys,time; f=open(sys.argv[1]); fcntl.flock(f,fcntl.LOCK_EX); print(1,flush=True); time.sleep(100)"
    holder = subprocess.Popen([sys.executable, "-c", code, str(case.lock)], stdout=subprocess.PIPE)
    try:
        holder.stdout.readline()
        shell = case.start("screen run -n second --metadata")
        case.waits(shell.pid)
        time.sleep(4)
        assert shell.poll() is None, ("gave up", shell.communicate())
    finally:
        holder.kill()
        holder.wait()
    since = time.monotonic()
    out, _ = shell.communicate(timeout=SLOW)
    assert (shell.returncode, case.has("second")) == (0, True), (shell.returncode, out)
    took = time.monotonic() - since
    assert took < 8, took
    return f"{took:.1f} s after its end"


def never_free(case):
    with case.hold():
        shell = case.start("screen run -n second --metadata")
        since = case.waits(shell.pid)
        out, _ = shell.communicate(timeout=15 + SLOW)
        took = time.monotonic() - since
    assert shell.returncode == 1 and BUSY in out and not case.has("second"), (shell.returncode, out)
    assert took > 14, took
    return f"gave up after {took:.1f} s"


def other_trap(case):
    held = case.hold()
    shell = case.start("trap 'echo usr1' USR1; trap 'echo winch' WINCH; screen run -n second --metadata; echo $?")
    case.waits(shell.pid)
    for sig in (signal.SIGUSR1, signal.SIGWINCH):
        shell.send_signal(sig)
    time.sleep(1)
    assert shell.poll() is None, ("gave up", shell.communicate())
    held.close()
    out, _ = shell.communicate(timeout=SLOW)
    assert sorted(out.split()) == ["0", "second", "usr1", "winch"] and case.has("second"), out


def trap_on_int(case):
    with case.hold():
        shell = case.start("trap 'echo int' INT; screen run -n second --metadata; echo $?")
        case.waits(shell.pid)
        since = time.monotonic()
        shell.send_signal(signal.SIGINT)
        out, _ = shell.communicate(timeout=SLOW)
        took = time.monotonic() - since
    assert sorted(out.split()) == ["130", "int"] and not case.has("second"), out
    assert took < 8, took
    return f"{took:.1f} s after the signal"


def control_c(case):
    pid, terminal = pty.fork()
    if not pid:
        os.execve(BASH, [BASH, "--norc", "--noprofile", "-i"], case.env)
    out = b""

    def shows(text):
        nonlocal out
        if select.select([terminal], [], [], 0)[0]:
            out += os.read(terminal, 4096)
        return text in out
    try:
        with case.hold():
            os.write(terminal, b"PS1='ready> '\n")
            until("prompt", lambda: shows(b"\nready> "))
            os.write(terminal, b"screen run -n second --metadata\n")
            case.waits(pid)
            since = time.monotonic()
            os.write(terminal, b"\x03")
            until("prompt after ^C", lambda: shows(b"^C") and out.rstrip(b" ").endswith(b"ready>"))
            took = time.monotonic() - since
            os.write(terminal, b"echo status=$?\n")
            until("status 130", lambda: shows(b"status=130"))
        os.write(terminal, b"screen run -n third --metadata; echo then=$?\n")
        until("next command", lambda: shows(b"then=0"))
    except AssertionError as e:
        raise AssertionError(f"{e}: {out!r}") from None
    finally:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        os.close(terminal)
    assert took < 8 and BUSY.encode() not in out and not case.has("second"), (took, out)
    return f"{took:.1f} s after the key"


CASES = held_5_s, holder_killed, never_free, other_trap, trap_on_int, control_c
bad = []


def run(function, root):
    try:
        root.mkdir()
        print("ok  ", function.__name__, function(Case(root)) or "", flush=True)
    except Exception as e:
        bad.append(function)
        print("FAIL", function.__name__, repr(e), flush=True)


with tempfile.TemporaryDirectory(prefix="screen-lock-") as d:
    threads = [threading.Thread(target=run, args=(f, Path(d) / f.__name__)) for f in CASES]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
print(f"screen-lock: {len(CASES) - len(bad)} passed, {len(bad)} failed")
sys.exit(bool(bad))
