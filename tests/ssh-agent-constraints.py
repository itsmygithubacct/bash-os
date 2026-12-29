#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check framing, socket cleanup and the handling of a restricted identity."""
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash').resolve())


def builtin(*words):
    return [binary, '--norc', '--noprofile', '-c', 'builtin "$@"', '_', *words]


def check_agent(external):
    with tempfile.TemporaryDirectory() as d:
        path = str(Path(d) / 'socket')
        env = dict(os.environ, SSH_AUTH_SOCK=path, LC_ALL='C')
        def call(status, *words):
            r = subprocess.run(builtin(*words), env=env, cwd=d, input=b'', capture_output=True, timeout=10)
            assert r.returncode == status, (words, r.returncode, r.stdout, r.stderr)
            return r.stdout, r.stderr

        command = ['ssh-agent', '-D', '-a', path]
        agent = subprocess.Popen(command if external else builtin(*command), env=env, cwd=d,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            import select
            assert select.select([agent.stdout], [], [], 10)[0]
            assert b'SSH_AUTH_SOCK=' in agent.stdout.readline()
            for size in (0, 262145, 1):
                with socket.socket(socket.AF_UNIX) as client:
                    client.settimeout(5)
                    client.connect(path)
                    client.sendall(struct.pack('>IB', size, 11))
                    reply = client.recv(9, socket.MSG_WAITALL)
                    assert reply == (struct.pack('>IBI', 5, 12, 0) if size == 1 else b''), reply
            call(0, 'ssh-keygen', '-q', '-t', 'ed25519', '-f', 'k', '-C', 'tag', '-N', '')
            Path(d, 'known').write_bytes(b'* ' + Path(d, 'k.pub').read_bytes())
            assert call(1, 'ssh-add', '-h', '*', '-H', 'known', '-l')[0] == b'The agent has no identities.\n'
            assert call(255, 'ssh-add', '-h', '*', '-H', 'absent', '-T', 'k.pub')[1] == (
                b'No host keys found for destination "*"\r\n')
            for rule in ('*', '*>*'):
                call(0 if external else 1, 'ssh-add', '-H', 'known', '-h', rule, '-k', 'k')
                call(1, 'ssh-add', '-T', 'k.pub')
                call(0, 'ssh-add', '-D')
            call(1, 'ssh-add', '-M', '2', 'k')
            call(1, 'ssh-add', '-m', '1', '-l')
            call(0, 'ssh-add', '-k', 'k')
            call(0, 'ssh-add', '-T', 'k.pub')
        finally:
            if agent.poll() is None:
                os.killpg(agent.pid, signal.SIGTERM)
            agent.communicate(timeout=5)
        assert not Path(path).exists()


check_agent(False)
if shutil.which('ssh-agent'):
    check_agent(True)
print('ssh-agent framing and constraint checks passed')
