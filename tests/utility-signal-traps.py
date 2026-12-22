#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""An external-style builtin follows the signal behavior of a child program."""
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import sys
import tempfile
import time


SHELL = os.path.abspath(sys.argv[1])
# The test runner may start Python as an asynchronous shell job.
signal.signal(signal.SIGINT, signal.SIG_DFL)


def interrupt(code, sig, expected_status, expected_output, *, shell_only=False, summary=False):
    env = dict(os.environ, LC_ALL="C.UTF-8")
    env.pop("BASH_ENV", None)
    proc = subprocess.Popen(
        [SHELL, "-c", "echo ready; " + code],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True, env=env,
    )
    try:
        assert select.select([proc.stdout], [], [], 5)[0], code
        assert proc.stdout.readline() == b"ready\n", code
        children = Path(f"/proc/{proc.pid}/task/{proc.pid}/children")
        deadline = time.monotonic() + 5
        while len(children.read_text().split()) < (2 if " | " in code else 1):
            assert time.monotonic() < deadline, code
            time.sleep(0.02)
        time.sleep(0.3)
        if shell_only:
            proc.send_signal(sig)
            assert not select.select([proc.stdout], [], [], 0.2)[0], code
            proc.stdin.write(b"one\n")
            proc.stdin.flush()
        else:
            os.killpg(proc.pid, sig)
            # Keep stdin open until a blocked reader has handled the signal.
            proc.wait(timeout=5)
        out, err = proc.communicate(timeout=5)
        assert (proc.returncode, out) == (expected_status, expected_output), (code, proc.returncode, out, err)
        if summary:
            assert b"records in" in err and b"records out" in err and b"copied" in err, err
        elif not shell_only and sig in (signal.SIGTERM, signal.SIGHUP):
            assert err.startswith(b"Terminated" if sig == signal.SIGTERM else b"Hangup"), (code, err)
        else:
            assert err == b"", (code, err)
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()


for command in ("tail -f /dev/null", "cat", "grep needle", "sort", "wc -c", "tr a b"):
    interrupt("trap 'echo caught' INT; " + command + '; echo "status $?"',
              signal.SIGINT, 0, b"caught\nstatus 130\n")
for sig in (signal.SIGTERM, signal.SIGHUP):
    interrupt("trap 'echo caught' " + sig.name + '; cp /dev/zero /dev/null; echo "status $?"',
              sig, 0, f"caught\nstatus {128 + sig}\n".encode())
interrupt("trap 'echo caught' TERM; sort; echo \"status $?\"",
          signal.SIGTERM, 0, b"one\ncaught\nstatus 0\n", shell_only=True)
for command in ("cat /dev/zero | wc -c", "gzip -c /dev/zero | cat >/dev/null",
                "cat /dev/zero | gzip >/dev/null"):
    interrupt(command + "; echo unreachable", signal.SIGINT, -signal.SIGINT, b"")
interrupt("dd if=/dev/zero of=/dev/null; echo unreachable",
          signal.SIGINT, -signal.SIGINT, b"", summary=True)

# A final command in bash -c can replace the shell. The caller must see
# death by signal even though a shell's $? would also be 128 + SIGXFSZ.
with tempfile.TemporaryDirectory() as directory:
    Path(directory, "input").write_bytes(b"x" * 4096)
    for command in ("cp input copied", "truncate -s 4096 extended"):
        result = subprocess.run(
            [SHELL, "--noprofile", "--norc", "-c", "ulimit -c 0; ulimit -f 1; " + command],
            cwd=directory, env={"PATH": "", "LC_ALL": "C"}, capture_output=True, timeout=5,
        )
        assert result.returncode == -signal.SIGXFSZ, (command, result)


def dash_terminal_interrupt(command, expected):
    pid, fd = pty.fork()
    if pid == 0:
        env = dict(os.environ, PS1="> ", ENV="", TERM="dumb")
        os.execve(SHELL, ["sh", "-i"], env)
    out = b""

    def read_until(marker):
        nonlocal out
        deadline = time.monotonic() + 5
        while marker not in out:
            assert time.monotonic() < deadline, out
            if select.select([fd], [], [], 0.05)[0]:
                out += os.read(fd, 4096)
        return out

    try:
        read_until(b"> ")
        os.write(fd, b"trap 'echo caug'ht INT; echo arm'ed'\n")
        # Let the shell print its prompt before the terminal echoes the
        # next command. Otherwise that prompt can prefix the started line.
        read_until(b"\r\narmed\r\n> ")
        os.write(fd, b"echo star'ted'; " + command + b"\n")
        read_until(b"\r\nstarted\r\n")
        time.sleep(0.3)
        os.write(fd, b"\x03")
        read_until(expected)
        assert b"caught\r\n" in out, out
        os.write(fd, b"exit\n")
    finally:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            waited, status = os.waitpid(pid, os.WNOHANG)
            if waited:
                break
            time.sleep(0.02)
        else:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.close(fd)


dash_terminal_interrupt(b"for i in 1 2; do sleep 1; echo step-$i; done", b"step-2\r\n")
dash_terminal_interrupt(b"read answer; echo status:$?", b"status:1\r\n")
print("utility-signal-traps: pass")
