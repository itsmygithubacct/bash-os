#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Send the terminal interrupt character while each filter waits for input."""
import fcntl
import os
from pathlib import Path
import pty
import resource
import signal
import subprocess
import sys
import termios
import tempfile
import time


def check(binary, command):
    master, slave = pty.openpty()

    def terminal():
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        resource.setrlimit(resource.RLIMIT_CPU, (8, 8))
        resource.setrlimit(resource.RLIMIT_AS, (768 << 20, 768 << 20))
        resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))

    script = """trap 'echo interrupted' INT
type -t "$1" >kind
read -r kind <kind
[[ $kind == builtin ]] || exit 1
"$@" >output
echo survived
"""
    with tempfile.TemporaryDirectory() as directory:
        proc = subprocess.Popen([binary, "--norc", "-c", script, "check", *command.split()],
                                cwd=directory, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=slave, preexec_fn=terminal)
        try:
            # pigz runs apart. Wait for the reader itself, including when
            # the parent is waiting for its child to complete.
            deadline = time.monotonic() + 8
            while proc.poll() is None and time.monotonic() < deadline:
                try:
                    task = Path(f"/proc/{proc.pid}/task/{proc.pid}")
                    readers = [str(proc.pid), *(task / "children").read_text().split()]
                    if any("pipe_read" in Path(f"/proc/{pid}/wchan").read_text() for pid in readers):
                        break
                except FileNotFoundError:
                    pass
                time.sleep(.01)
            else:
                raise AssertionError(f"{command} did not wait for pipe input")
            os.write(master, b"\x03")
            proc.wait(timeout=8)
            assert proc.returncode == 0 and proc.stdout.read() == b"interrupted\nsurvived\n", command
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            proc.stdin.close()
            proc.stdout.close()
            os.close(master)
            os.close(slave)


if __name__ == "__main__":
    for cmd in ["pigz -c", "unpigz -c", "gzip -c", "gunzip -c", "zcat", "zlib -e"]:
        check(Path(sys.argv[1]).resolve(), cmd)
