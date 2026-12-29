#!/usr/bin/env python3
"""Interrupt playback after its first byte, during a delay or a timing pipe read."""
import fcntl
import os
import pty
import select
import signal
import subprocess
import sys
import tempfile
import termios
from pathlib import Path


def controlling_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


shell = os.path.abspath(sys.argv[1])
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    (root / "log").write_bytes(b"head\nXY")
    first = b"O 0.000000 1\n"
    (root / "times").write_bytes(first + b"O 300.000000 1\n")
    os.mkfifo(root / "pipe")
    with open(root / "pipe", "r+b", buffering=0) as stream:
        stream.write(first)
        for name in ("times", "pipe"):
            master, slave = pty.openpty()
            try:
                before = termios.tcgetattr(slave)
                proc = subprocess.Popen([shell, "--noprofile", "--norc", "-c",
                                         'builtin scriptreplay "$1" log', "_", name],
                                        stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        preexec_fn=controlling_terminal, cwd=work)
                try:
                    assert select.select([proc.stdout], [], [], 5)[0], name
                    assert os.read(proc.stdout.fileno(), 1) == b"X"
                    assert not termios.tcgetattr(slave)[3] & termios.ICANON
                    os.write(master, b"\x03")
                    proc.wait(timeout=5)
                    assert proc.returncode in (-signal.SIGINT, 128 + signal.SIGINT), proc.returncode
                    assert termios.tcgetattr(slave) == before
                finally:
                    if proc.poll() is None:
                        os.killpg(proc.pid, signal.SIGKILL)
                    proc.communicate(timeout=5)
            finally:
                os.close(slave)
                os.close(master)
print("scriptreplay terminal restoration passed")
