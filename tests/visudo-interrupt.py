#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Interrupt each policy reader while it waits and check the calling shell."""
import fcntl
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time


def controlling_tty():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def interrupt(binary, command, directory):
    master, slave = pty.openpty()
    script = "trap 'echo caught' INT; " + command + "; echo survived"
    proc = subprocess.Popen([binary, "--norc", "--noprofile", "-c", script],
                            stdin=slave, stdout=slave, stderr=slave,
                            cwd=directory, preexec_fn=controlling_tty)
    try:
        # Wait for the command child to block before delivering terminal input.
        children = Path(f"/proc/{proc.pid}/task/{proc.pid}/children")
        deadline = time.monotonic() + 10
        while proc.poll() is None and time.monotonic() < deadline:
            if any("State:\tS" in Path(f"/proc/{pid}/status").read_text()
                   for pid in children.read_text().split()):
                break
            time.sleep(0.01)
        else:
            raise AssertionError(f"{command} failed to block")
        os.write(master, b"\x03")
        proc.wait(timeout=10)
        # With no other end left, the terminal gives all it has and then an error.
        os.close(slave)
        slave = -1
        data = b""
        while select.select([master], [], [], 10)[0]:
            try:
                data += os.read(master, 8192)
            except OSError:
                break
        if proc.returncode or b"survived" not in data or b"caught" not in data:
            raise AssertionError((command, proc.returncode, data))
        print(command, "Ctrl-C passed")
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        os.close(master)
        if slave >= 0:
            os.close(slave)


if __name__ == "__main__":
    shell = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as work:
        os.mkfifo(Path(work) / "fifo")
        for reader in ("visudo -cf -", "doas -C fifo"):
            interrupt(shell, reader, work)
