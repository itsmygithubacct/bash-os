#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Bounded stream, signal and terminal checks for the compression builtins."""
import fcntl
import lzma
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
resource.setrlimit(resource.RLIMIT_FSIZE, (8 << 20, 8 << 20))
resource.setrlimit(resource.RLIMIT_AS, (768 << 20, 768 << 20))


def start(command, **kwargs):
    return subprocess.Popen([shell, '--norc', '-c', command], env={'LC_ALL': 'C', 'PATH': ''},
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)


def receive(fd):
    assert select.select([fd], [], [], 5)[0], 'stream did not become ready'
    return os.read(fd.fileno(), 8192)


def controlling_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def interrupt(command):
    master, slave = pty.openpty()
    try:
        with start('echo ready; ' + command, stdin=slave, preexec_fn=controlling_terminal) as p:
            try:
                assert receive(p.stdout) == b'ready\n'
                os.write(master, b'\x03')
                p.wait(timeout=5)
                assert p.returncode in (-signal.SIGINT, 130), (command, p.returncode)
            finally:
                if p.poll() is None:
                    p.kill()
    finally:
        os.close(master)
        os.close(slave)


def stream():
    with start('xz -T1 -0 --flush-timeout=25', stdin=subprocess.PIPE) as p:
        try:
            p.stdin.write(b'first')
            p.stdin.flush()
            decoder = lzma.LZMADecompressor()
            assert decoder.decompress(receive(p.stdout)) == b'first'
            p.send_signal(signal.SIGUSR1)
            assert b'MiB' in receive(p.stderr)
            rest, err = p.communicate(input=b'second', timeout=5)
            assert p.returncode == 0 and not err, (p.returncode, err)
            assert decoder.decompress(rest) == b'second' and decoder.eof
        finally:
            if p.poll() is None:
                p.kill()


with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    stream()
    for command in ['xz -0 -T1', 'lzma -0', 'bzip2 -1', 'xzdec', 'lzmainfo']:
        interrupt(command)
    plain = bytes(262144)
    Path('a.xz').write_bytes(lzma.compress(plain, preset=0))
    with start('xz -dk a.xz && xz -dc --no-sparse a.xz > dense') as p:
        out, err = p.communicate(timeout=5)
        assert p.returncode == 0 and not out and not err
    assert Path('a').read_bytes() == plain == Path('dense').read_bytes()
    assert Path('a').stat().st_blocks < Path('dense').stat().st_blocks
    for command in ['xz -0 -T1 -c a', 'xzdec a.xz', 'bzip2 -1c a', 'lzma -0c a']:
        with start('set +e; ' + command + ' >&-; echo status=$?') as p:
            out, err = p.communicate(timeout=5)
            assert out == b'status=1\n' and err, (command, out, err)
print('xz streams, SIGUSR1, Ctrl-C, sparse and closed output passed')
