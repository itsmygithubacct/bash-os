#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Trace a private pseudo-terminal and a local socket pair. Run with BASH."""
import fcntl
import os
from pathlib import Path
import pty
import re
import resource
import signal
import struct
import subprocess
import sys
import tempfile
import termios

shell = str(Path(sys.argv[1]).resolve())


def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2**20, 2**20))
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def trace(*options, program):
    with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryFile() as log:
        Path(folder, "sample").touch()
        master, slave = pty.openpty()
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('4H', 23, 71, 0, 0))
            p = subprocess.Popen([shell, '--norc', '-c', 'builtin strace "$@"', 'strace',
                                  *options, '--', sys.executable, '-I', '-S', '-c', program],
                                 cwd=folder, stdin=slave, stdout=slave, stderr=log,
                                 env={'LC_ALL': 'C'}, start_new_session=True, preexec_fn=limits)
            try:
                p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()
                raise
        finally:
            os.close(master)
            os.close(slave)
        log.seek(0)
        output = log.read().decode()
        assert p.returncode == 0, (p.returncode, output)
        return output


tty = trace('-qq', '-e', 'trace=ioctl', '--trace-fds=0', program='''
import os
assert tuple(os.get_terminal_size(0)) == (71, 23)
''')
assert 'ioctl(0, TIOCGWINSZ, {ws_row=23, ws_col=71, ws_xpixel=0, ws_ypixel=0}) = 0' in tty, tty

pair = '''
import socket
a, b = socket.socketpair()
assert a.sendmsg([b"tea", b"pot"]) == 6
assert b.recvmsg(12)[0] == b"teapot"
a.shutdown(socket.SHUT_WR)
a.close()
b.close()
'''
trace_set = 'sendmsg,recvmsg,shutdown'
messages = trace('-qq', '-e', trace_set, program=pair)
assert 'msg_iov=[{iov_base="tea", iov_len=3}, {iov_base="pot", iov_len=3}]' in messages, messages
assert 'msg_iov=[{iov_base="teapot", iov_len=12}]' in messages, messages
assert 'SHUT_WR' in messages, messages
table = trace('-c', '-U', 'calls', '-S', 'name', '-e', trace_set, program=pair)
assert table.splitlines() == ['    calls syscall', '--------- ----------------',
                              '        1 recvmsg', '        1 sendmsg', '        1 shutdown',
                              '--------- ----------------', '        3 total'], table

# A regular file is always ready, so poll can finish without a timer.
ready = trace('-qqq', '-P', 'sample', '-e', 'poll,ppoll', program='''
import select
with open("sample", "w+") as f:
    poller = select.poll()
    poller.register(f, select.POLLIN)
    assert poller.poll(0)
''')
assert re.search(r'p?poll\(\[\{fd=\d+, events=POLLIN\}', ready), ready
print('strace: terminal, socket vectors, summary and poll checks passed')
