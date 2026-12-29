#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise entr with a controlling terminal and a separate list of files."""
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


def controlling_terminal():
    os.setsid()
    fcntl.ioctl(1, termios.TIOCSCTTY, 0)


def exercise(shell, key):
    master, slave = pty.openpty()
    saved = termios.tcgetattr(slave)
    proc = subprocess.Popen([shell, "-c", "entr -p /bin/echo changed < names"],
                            preexec_fn=controlling_terminal, stdout=slave,
                            stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 5
        while termios.tcgetattr(slave)[3] & termios.ICANON:
            assert proc.poll() is None and time.monotonic() < deadline
            time.sleep(.01)
        os.write(master, b" ")
        assert select.select([master], [], [], 5)[0]
        assert os.read(master, 512).strip() == b"changed"
        while termios.tcgetattr(slave)[3] & termios.ICANON:
            assert proc.poll() is None and time.monotonic() < deadline
            time.sleep(.01)
        os.write(master, key)
        assert proc.wait(timeout=5) in (0, 130, -signal.SIGINT)
        assert termios.tcgetattr(slave) == saved
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        os.close(master)
        os.close(slave)


shell = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as folder:
    os.chdir(folder)
    Path("names").write_text("watched\n")
    Path("watched").touch()
    for key in (b"q", b"\x03"):
        exercise(shell, key)
