#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Refuse binary terminal I/O and restore the input mode between pages."""
import bz2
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

shell = str(Path(sys.argv[1]).resolve())
env = {'PATH': '', 'TERM': 'dumb', 'LC_ALL': 'C'}
resource.setrlimit(resource.RLIMIT_AS, (768 << 20, 768 << 20))
resource.setrlimit(resource.RLIMIT_FSIZE, (8 << 20, 8 << 20))


def terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def check(master, slave):
    for cmd in ('bzip2 -c', 'bzip2 -t', 'bunzip2', 'bzcat', 'bzmore', 'bzless'):
        tool = cmd.split()[0]
        output = slave if cmd == 'bzip2 -c' else subprocess.PIPE
        p = subprocess.run([shell, '-c', cmd], stdin=slave, stdout=output, stderr=subprocess.PIPE,
                           env=env, timeout=5)
        if tool in ('bzmore', 'bzless'):
            assert (p.returncode, p.stdout, p.stderr) == (0, f'usage: {tool} files...\n'.encode(), b'')
        else:
            action = 'write compressed data to' if output == slave else 'read compressed data from'
            message = (f"{tool}: I won't {action} a terminal.\n"
                       f"{tool}: For help, type: `{tool} --help'.\n")
            assert p.returncode == 1 and p.stderr == message.encode(), (cmd, p.stderr)

    Path('a').write_bytes(bz2.compress(b'first\n'))
    Path('b').write_bytes(bz2.compress(b'next\n'))
    for tool in ('bzmore', 'bzless'):
        for key in (b'q', b's', b' ', b'\x03'):
            saved = termios.tcgetattr(slave)
            with subprocess.Popen([shell, '-c', f"{tool} a b"], env=env, stdin=slave,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=terminal) as p:
                try:
                    data = b''
                    while not data.endswith(b'--More--(Next file: b)'):
                        assert select.select([p.stdout], [], [], 5)[0], (tool, data)
                        buf = os.read(p.stdout.fileno(), 1024)
                        assert buf and len(data) < 4096, (tool, data)
                        data += buf
                    assert data.startswith(b'------> a <------\nfirst\n')
                    os.write(master, key)
                    out, err = p.communicate(timeout=5)
                    if key == b'\x03':
                        assert p.returncode in (-signal.SIGINT, 130), (tool, p.returncode)
                    else:
                        assert not p.returncode and not err and (b'next\n' in out) == (key == b' ')
                finally:
                    if p.poll() is None:
                        p.kill()
            assert termios.tcgetattr(slave) == saved, tool


with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    master, slave = pty.openpty()
    try:
        check(master, slave)
    finally:
        os.close(master)
        os.close(slave)
print('bzip2 terminal checks passed')
