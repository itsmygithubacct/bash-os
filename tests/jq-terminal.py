#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check jq's terminal defaults and overrides on a private pseudo-terminal."""
import fcntl
import os
from pathlib import Path
import pty
import resource
import select
import signal
import subprocess
import sys
import tempfile
import termios

shell = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()
resource.setrlimit(resource.RLIMIT_AS, (512 << 20,) * 2)
resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20,) * 2)
plain = b'true\r\n'
color = b'\x1b[0;39mtrue\x1b[0m\r\n'
green = b'\x1b[32mtrue\x1b[0m\r\n'
with tempfile.TemporaryDirectory() as root:
    for args, env, expected in [
        ([], {}, color),
        ([], {'NO_COLOR': ''}, color),
        ([], {'NO_COLOR': '0'}, plain),
        (['-C'], {'NO_COLOR': 'yes'}, color),
        (['-MC'], {}, plain),
        ([], {'JQ_COLORS': '31:31:32'}, green),
        (['-M'], {'JQ_COLORS': '31:31:32'}, plain),
    ]:
        master, slave = pty.openpty()
        try:
            proc = subprocess.run([shell, '-c', 'jq "$@"', 'test', *args],
                                  input=b'true\n', stdout=slave, stderr=subprocess.PIPE,
                                  cwd=root, timeout=5,
                                  env=dict(PATH='', LC_ALL='C', HOME=root, **env))
            # With no other end left, the terminal gives all it has and then an error.
            os.close(slave)
            slave = -1
            output = b''
            while select.select([master], [], [], 10)[0]:
                try:
                    output += os.read(master, 4096)
                except OSError:
                    break
            assert (proc.returncode, output, proc.stderr) == (0, expected, b''), (
                args, env, proc.returncode, output, proc.stderr)
        finally:
            os.close(master)
            if slave >= 0:
                os.close(slave)


def attach_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


# The first result tells us that jq has installed its input callback.
# Deliver an actual terminal interrupt while it waits for the second.
with tempfile.TemporaryDirectory() as root:
    master, slave = pty.openpty()
    try:
        script = """
trap 'echo caught' INT
jq -nr --unbuffered '"waiting", input'
echo "status $?"
jq -n 42
"""
        with subprocess.Popen([shell, '-c', script], stdin=slave, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, preexec_fn=attach_terminal,
                              cwd=root, env=dict(PATH='', LC_ALL='C', HOME=root)) as proc:
            try:
                assert select.select([proc.stdout], [], [], 5)[0], 'missing first result'
                assert os.read(proc.stdout.fileno(), 64) == b'waiting\n'
                os.write(master, b'\x03')
                out, err = proc.communicate(timeout=5)
                assert (proc.returncode, out, err) == (0, b'caught\nstatus 130\n42\n', b''), (
                    proc.returncode, out, err)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
    finally:
        os.close(master)
        os.close(slave)
