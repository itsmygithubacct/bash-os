#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Input for a command that has closed its output.

Usage: python3 tests/ssh-closed-output.py [BINARY]

`ssh HOST 'exec cat > FILE 2>&1' < DATA` leaves a command that has nothing to
say any more, but still reads. All of the data has to get there, with our
server for any client and with our client for any server; an answer of 0 for
half a file would be the worst of all.

Everything is on 127.0.0.1. ssh looks into ~/.ssh of the account whatever HOME
says, so all of it runs in a namespace where that folder is an empty one.
"""

import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
binary = Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash')
if not binary.is_absolute():
    binary = (ROOT/binary).resolve()
account = pwd.getpwuid(os.getuid())
folder = Path(account.pw_dir)/'.ssh'

INSIDE = ('mount --make-rprivate / && mount -t tmpfs -o mode=700 none "$1" && '
          'ip link set lo up || exit 77; shift; exec "$@"')
if os.environ.get('SSH_CLOSED_INSIDE') != '1' and folder.is_dir():
    apart = ['unshare', '-Umnpf', '--map-current-user', '--keep-caps', '--mount-proc',
             '--kill-child', 'sh', '-c', INSIDE, 'sh', str(folder)]
    if subprocess.run([*apart, 'true'], capture_output=True).returncode:
        print('ssh-closed-output: skipped, no namespace of its own can be had here')
        sys.exit(0)
    sys.exit(subprocess.run([*apart, sys.executable, __file__, str(binary)],
                            env={**os.environ, 'SSH_CLOSED_INSIDE': '1'}).returncode)
assert not folder.is_dir() or not os.listdir(folder), 'the real ~/.ssh is in sight'

SIZE = 6_000_000
# command, status, whether it reads all of its input
CASES = (
    ('exec cat > {} 2>&1', 0, True),
    ('exec >&- 2>&-; cat > {}; exit 3', 3, True),
    ('exec >&- 2>&-; sleep 1; cat > {}; exit 4', 4, True),
    ('exec >&- 2>&-; head -c 9 > {}; exit 5', 5, False),
    ('exec >&- 2>&- <&-; sleep .3; exit 6', 6, False),
    ('cat > {}; echo said; exit 7', 7, True),
)
checks = 0


def check(condition, *context):
    global checks
    assert condition, context
    checks += 1


with tempfile.TemporaryDirectory(prefix='ssh-closed-',
                                 dir=folder if folder.is_dir() else None) as name:
    tmp = Path(name)
    tmp.chmod(0o700)
    data = (b'0123456789abcde\n'*(SIZE//16 + 1))[:SIZE]
    (tmp/'in').write_bytes(data)
    for key in ('id', 'host'):
        subprocess.run([shutil.which('ssh-keygen') or 'ssh-keygen', '-q', '-t', 'ed25519',
                        '-N', '', '-f', str(tmp/key)], check=True, timeout=60)
    env = {'LC_ALL': 'C', 'PATH': '/usr/bin:/bin', 'HOME': name,
           'BASHSSH_KNOWN_HOSTS': str(tmp/'known')}
    servers = {'ours': lambda port: [
        str(binary), '--noprofile', '--norc', '-c',
        'sshd run --encrypted -a 127.0.0.1 -p "$1" -k "$2"', '_', port, str(tmp/'host')]}
    if os.access('/usr/sbin/sshd', os.X_OK):
        def theirs(port):
            (tmp/'config').write_text(
                f'Port {port}\nListenAddress 127.0.0.1\nHostKey {tmp}/host\n'
                f'PidFile {tmp}/pid\nAuthorizedKeysFile {tmp}/id.pub\nStrictModes no\n'
                'UsePAM no\nPasswordAuthentication no\n')
            return ['/usr/sbin/sshd', '-D', '-e', '-f', str(tmp/'config')]
        servers['theirs'] = theirs
    clients = {'ours': [str(binary), '--noprofile', '--norc', '-c',
                        'ssh run 127.0.0.1 "$4" -p "$1" -l "$2" -i "$3"', '_']}
    if os.access('/usr/bin/ssh', os.X_OK):
        clients['theirs'] = [
            '/bin/sh', '-c', 'exec /usr/bin/ssh -F none -o LogLevel=ERROR '
            f'-o UserKnownHostsFile={tmp}/hosts -o StrictHostKeyChecking=no '
            '-p "$1" -l "$2" -i "$3" 127.0.0.1 "$4"', '_']
    for server, command in servers.items():
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            port = str(reserve.getsockname()[1])
        running = subprocess.Popen(
            command(port), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=open(tmp/'said', 'wb'), start_new_session=True,
            env={**env, 'BASHSSHD_RUN_DIR': str(tmp/'run'),
                 'BASHSSHD_AUTHORIZED_KEYS': str(tmp/'id.pub')})
        try:
            deadline = time.monotonic() + 20
            while b'istening' not in (tmp/'said').read_bytes():
                assert time.monotonic() < deadline and running.poll() is None, \
                    (tmp/'said').read_bytes()
                time.sleep(.05)
            for client, start in clients.items():
                if server == client == 'theirs':
                    continue
                for words, status, whole in CASES:
                    context = (f'client {client}, server {server}', words)
                    far = tmp/'far'
                    far.unlink(missing_ok=True)
                    try:
                        with open(tmp/'in', 'rb') as given:
                            got = subprocess.run(
                                [*start, port, account.pw_name, str(tmp/'id'),
                                 words.format(far)],
                                env=env, stdin=given, capture_output=True, timeout=30)
                    except subprocess.TimeoutExpired:
                        check(False, *context, 'does not come to its end')
                    check(got.returncode == status, *context, got.returncode, got.stderr[-300:])
                    if whole:
                        check(far.read_bytes() == data, *context, far.stat().st_size, 'of', SIZE)
        finally:
            os.killpg(running.pid, signal.SIGTERM)
            try:
                running.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(running.pid, signal.SIGKILL)
                running.wait()

print(f'ssh-closed-output: {checks} checks passed')
