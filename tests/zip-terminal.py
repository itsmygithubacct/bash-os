#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check password prompts, terminal restoration and interrupts in the ZIP tools."""
import fcntl
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time


def foreground():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def prompt(command, answers, interrupted=False):
    master, slave = os.openpty()
    saved = termios.tcgetattr(slave)
    p = subprocess.Popen([shell, '--norc', '--noprofile', '-c', command],
                         stdin=slave, stdout=slave, stderr=slave, preexec_fn=foreground)
    try:
        output = b''
        limit = time.monotonic() + 12
        for question, answer in answers:
            while question not in output:
                if len(output) > 8192 or not select.select([master], [], [], max(0, limit - time.monotonic()))[0]:
                    raise AssertionError((command, question, output))
                output += os.read(master, 1024)
            assert not termios.tcgetattr(slave)[3] & termios.ECHO
            os.write(master, answer)
            output = b''
        status = p.wait(8)
        assert (status != 0 if interrupted else status == 0), (command, status)
        assert termios.tcgetattr(slave) == saved, command
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        os.close(slave)
        os.close(master)


shell = os.path.abspath(sys.argv[1])
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    Path('a').write_bytes(b'line\n')
    enter = (b'Enter password: ', b'test\n')
    verify = (b'Verify password: ', b'test\n')
    prompt('zip -e z a', [enter, verify])
    prompt('unzip -t z', [(b'password: ', b'test\n')])
    prompt('funzip z.zip', [enter])
    prompt('zipcloak -d z', [enter])
    prompt('zipcloak z', [enter, verify])
    # ^Z must not stop the command at the prompt: the shell would wait for ever.
    prompt('unzip -t z', [(b'password: ', b'\x1a'), (b'', b'test\n')])
    for cmd in ['zip -e other a', 'zipcloak -d z', 'unzip -t z', 'funzip z.zip']:
        prompt(cmd, [(b'password: ', b'\x03')], interrupted=True)
    assert sorted(os.listdir()) == ['a', 'z.zip']
    assert subprocess.check_output([shell, '-c', 'unzip -P test -p z'], timeout=8) == b'line\n'
print('zip-terminal: password round trips and interrupts passed')
