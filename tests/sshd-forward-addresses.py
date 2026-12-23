#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Where sshd listens for ssh -R, and who may have that.

Usage: python3 tests/sshd-forward-addresses.py [BINARY]

A client asks for an address, GatewayPorts decides: without it every port stays
on loopback, whatever the client says. The expected sockets are those that the
sshd of Debian 13 opens. All of it runs in a network of its own, which has one
address besides loopback, and with an empty ~/.ssh.
"""

import os
from pathlib import Path
import pwd
import re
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
for tool in ('ssh', 'ssh-keygen', 'ss', 'ip', 'unshare'):
    if not shutil.which(tool, path='/usr/bin:/bin:/usr/sbin:/sbin'):
        print(f'sshd-forward-addresses: skipped, no {tool}')
        sys.exit(0)

INSIDE = ('PATH=$PATH:/usr/sbin:/sbin; mount --make-rprivate / || exit 77; '
          '[ ! -d "$1" ] || mount -t tmpfs -o mode=700 none "$1" || exit 77; '
          'ip link set lo up && ip link add d0 type dummy && '
          'ip addr add 10.9.8.7/24 dev d0 && ip link set d0 up || exit 77; shift; exec "$@"')
if os.environ.get('SSHD_FORWARD_INSIDE') != '1':
    apart = ['unshare', '-Umnpf', '--map-current-user', '--keep-caps', '--mount-proc',
             '--kill-child', 'sh', '-c', INSIDE, 'sh', str(folder)]
    if subprocess.run([*apart, 'test', '-e', '/proc/net/if_inet6'],
                      capture_output=True).returncode:
        print('sshd-forward-addresses: skipped, no network of its own can be had here')
        sys.exit(0)
    sys.exit(subprocess.run([*apart, sys.executable, __file__, str(binary)],
                            env={**os.environ, 'SSHD_FORWARD_INSIDE': '1'}).returncode)
assert not folder.is_dir() or not os.listdir(folder), 'the real ~/.ssh is in sight'

LOOP = ['127.0.0.1', '[::1]']
ALL = ['0.0.0.0', '[::]']
# what the client asks for, and where that is by GatewayPorts no, clientspecified, yes
CASES = (
    ('', LOOP, LOOP, ALL),
    ('localhost:', LOOP, LOOP, ALL),
    ('127.0.0.1:', LOOP[:1], LOOP[:1], ALL),
    ('[::1]:', LOOP[1:], LOOP[1:], ALL),
    ('*:', LOOP, ALL, ALL),
    ('0.0.0.0:', LOOP, ALL[:1], ALL),
    ('[::]:', LOOP, ALL[1:], ALL),
    ('10.9.8.7:', LOOP, ['10.9.8.7'], ALL),
)
checks = 0


def check(condition, *context):
    global checks
    assert condition, context
    checks += 1


def listening():
    told = subprocess.run(['ss', '-Hltn'], capture_output=True, text=True, check=True).stdout
    return sorted(line.split()[3] for line in told.splitlines()
                  if not line.split()[3].endswith(':2222'))


def until(condition):
    end = time.monotonic() + 10
    while not condition():
        if time.monotonic() > end:
            return False
        time.sleep(.03)
    return True


with tempfile.TemporaryDirectory(prefix='sshd-forward-',
                                 dir=folder if folder.is_dir() else account.pw_dir) as name:
    tmp = Path(name)
    tmp.chmod(0o700)
    for key in ('id', 'host'):
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(tmp/key)],
                       check=True, timeout=60)
    env = {'LC_ALL': 'C', 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': name}
    ssh = ['ssh', '-F', 'none', '-o', f'UserKnownHostsFile={tmp}/known', '-o', 'LogLevel=ERROR',
           '-o', 'StrictHostKeyChecking=no', '-o', 'ExitOnForwardFailure=yes',
           '-p', '2222', '-l', account.pw_name, '-i', str(tmp/'id'), '127.0.0.1']

    def forward(*asked):
        """The sockets that such a client has, and the client's status."""
        client = subprocess.Popen([*ssh[:-1], *asked, ssh[-1], 'read x; exit 3'], env=env,
                                  stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        until(lambda: listening() or client.poll() is not None)
        time.sleep(.05)
        there = listening()
        client.communicate(b'\n', timeout=20)
        assert until(lambda: not listening()), 'a port stays open'
        return there, client.returncode

    settings = (('AllowTcpForwarding yes', 1), ('GatewayPorts clientspecified', 2),
                ('GatewayPorts yes', 3), ('AllowTcpForwarding local', 0),
                ('AllowTcpForwarding remote', 1))
    for line, column in settings:
        (tmp/'config').write_text(f'{line}\nAllowTcpForwarding yes\n')
        server = subprocess.Popen(
            [str(binary), '--noprofile', '--norc', '-c',
             'sshd run --encrypted -a 127.0.0.1 -p 2222 -k "$1" -F "$2"', '_',
             str(tmp/'host'), str(tmp/'config')],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
            env={**env, 'BASHSSHD_RUN_DIR': str(tmp/'run'),
                 'BASHSSHD_AUTHORIZED_KEYS': str(tmp/'id.pub')})
        try:
            def up():
                with socket.socket() as probe:
                    return probe.connect_ex(('127.0.0.1', 2222)) == 0
            assert until(up), 'sshd does not start'
            for case in CASES if column > 1 or line.endswith('yes') else CASES[:1]:
                want = sorted(f'{a}:8001' for a in case[column]) if column else []
                got = forward('-R', f'{case[0]}8001:127.0.0.1:9')
                check(got == (want, 3 if want else 255), line, case[0], got, want)
            if column == 1 and line.endswith('yes'):
                got = forward('-R', '0:127.0.0.1:9')[0]
                ports = {re.sub('.*:', '', one) for one in got}
                check(len(got) == 2 and len(ports) == 1, 'any port, the same for both', got)
                for taken in (('127.0.0.1',), ('::1',), ('127.0.0.1', '::1')):
                    held = [socket.create_server((a, 8001), family=socket.AF_INET6 if ':' in a
                                                 else socket.AF_INET) for a in taken]
                    client = subprocess.run([*ssh[:-1], '-R', '8001:127.0.0.1:9', ssh[-1],
                                             'exit 3'], env=env, stdin=subprocess.DEVNULL,
                                            capture_output=True, timeout=20)
                    for one in held:
                        one.close()
                    check(client.returncode == (3 if len(taken) == 1 else 255), 'taken', taken)
                    assert until(lambda: not listening()), 'a port stays open'
                got = forward(*(w for i in range(20) for w in ('-R', f'{8100+i}:127.0.0.1:9')))
                check(got[1] == 3 and len(got[0]) == 40, 'twenty forwards', got)
        finally:
            os.killpg(server.pid, signal.SIGTERM)
            server.wait(timeout=10)

print(f'sshd-forward-addresses: {checks} checks passed')
