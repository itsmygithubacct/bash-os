#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check ssh forwarding, escapes and window changes against a private server."""

import fcntl
import os
from pathlib import Path
import pty
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import termios
import time

binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash').resolve())
address = socket.inet_ntoa(socket.INADDR_LOOPBACK.to_bytes(4, 'big'))


def expect(fd, token):
    data = bytearray()
    end = time.monotonic() + 15
    while token not in data:
        if not select.select([fd], [], [], max(0, end - time.monotonic()))[0]:
            break
        chunk = os.read(fd, 8192)
        if not chunk or len(data) > 65536:
            break
        data.extend(chunk)
    assert token in data, (token, data[-1024:])
    return data


def stop(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=5)


def controlling_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def check_host_key(env, port):
    # With strict checking off, a refused forward must still stop the session.
    for marker, key in [('', 'id.pub'), ('@revoked ', 'host.pub')]:
        Path('changed').write_text(marker + '[' + address + ']:' + port + ' ' + Path(key).read_text())
        args = ['ssh', '-F', 'none', '-p', port, '-i', 'id', '-T',
                '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
                '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=changed',
                '-o', 'GlobalKnownHostsFile=none', '-o', 'ExitOnForwardFailure=yes',
                '-L', './refused:./destination', address, 'exit 7']
        result = subprocess.run([binary, '-c', '"$@"', '_', *args], env=env,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
        assert result.returncode == 255 and not result.stdout, result
        assert b'Port forwarding is disabled to avoid man-in-the-middle attacks.' in result.stderr
        assert result.stderr.endswith(b'Error: forwarding disabled due to host key check failure\r\n')
        assert not Path('refused').exists()


def session(env, port, escape, enabled):
    master, slave = pty.openpty()
    termios.tcsetwinsize(slave, (38, 102))
    before = termios.tcgetattr(slave)
    args = ['ssh', '-F', 'none', '-p', port, '-i', 'id', '-tt', '-e', escape,
            '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=known',
            '-o', 'GlobalKnownHostsFile=none', '-o', 'StreamLocalBindMask=0177']
    if enabled:
        args += ['-o', 'EnableEscapeCommandline=yes']
    args += [address, 'stty size; echo READY; read line; stty size; echo RESIZED; cat']
    proc = subprocess.Popen([binary, '-c', '"$@"', '_', *args], stdin=slave,
                            stdout=slave, stderr=slave, env=env, preexec_fn=controlling_terminal)
    try:
        assert b'38 102' in expect(master, b'READY')
        termios.tcsetwinsize(slave, (43, 117))
        os.killpg(proc.pid, signal.SIGWINCH)
        os.write(master, (escape + '?').encode())
        help_text = expect(master, b'newline.)')
        assert (b'open a command line' in help_text) == enabled
        os.write(master, b'ok\n')
        assert b'43 117' in expect(master, b'RESIZED')
        if enabled:
            for command, reply in [(b'-L./listener:./destination', b'Forwarding port.'),
                                   (b'-KL./listener', b'Canceled forwarding.')]:
                os.write(master, (escape + 'C').encode())
                expect(master, b'ssh> ')
                os.write(master, command + b'\n')
                expect(master, reply)
                if command.startswith(b'-L'):
                    mode = os.stat('listener').st_mode
                    assert stat.S_ISSOCK(mode) and stat.S_IMODE(mode) == 0o600
                else:
                    assert not Path('listener').exists()
        else:
            os.write(master, (escape + 'C').encode())
            expect(master, b'commandline disabled')
        os.write(master, (escape + '.').encode())
        assert proc.wait(timeout=10) == 255
        assert termios.tcgetattr(slave) == before
    finally:
        stop(proc)
        os.close(master)
        os.close(slave)


with tempfile.TemporaryDirectory() as directory:
    os.chdir(directory)
    env = dict(HOME=directory, TERM='xterm', LC_ALL='C', PATH='/usr/bin:/bin',
               BASHSSHD_RUN_DIR=directory + '/run', BASHSSHD_AUTHORIZED_KEYS=directory + '/id.pub')
    for key in ['id', 'host']:
        subprocess.run([binary, '-c', 'ssh-keygen -qt ed25519 -N "" -f "$1"', '_', key],
                       timeout=10, check=True, env=env)
    with socket.socket() as sock:
        sock.bind((address, 0))
        port = str(sock.getsockname()[1])
    Path('known').write_text('[' + address + ']:' + port + ' ' + Path('host.pub').read_text())
    server = subprocess.Popen([binary, '-c', 'sshd run --encrypted -a "$1" -p "$2" -k "$3"',
                               '_', address, port, directory + '/host'], env=env,
                              start_new_session=True, stderr=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    try:
        expect(server.stderr.fileno(), b'listening')
        check_host_key(env, port)
        session(env, port, '~', False)
        session(env, port, '\\', True)
    finally:
        stop(server)
print('ssh terminal escapes and resize passed')
