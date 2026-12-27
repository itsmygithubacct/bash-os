#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Input that ssh sends to a command which does not read it all.

Usage: python3 tests/ssh-input.py [BINARY]

Three ways lead to a command on another machine: `ssh run`, `ssh exec` on a
handle, and `ssh exec` through a master. With each, a command that ends
without reading its input is no failure of ours: its output and its status
count. And one that writes as much as it reads must not wait for us while we
wait for it.

Both ends are this build, on 127.0.0.1. ssh looks into ~/.ssh of the account
whatever HOME says, so all of it runs where that folder is an empty one.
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
if os.environ.get('SSH_INPUT_INSIDE') != '1':
    if folder.is_dir():
        apart = ['unshare', '-Umnpf', '--map-current-user', '--keep-caps',
                 '--mount-proc', '--kill-child', 'sh', '-c', INSIDE, 'sh', str(folder)]
    else:
        apart = []
    done = subprocess.run([*apart, sys.executable, __file__, str(binary)],
                          env={**os.environ, 'SSH_INPUT_INSIDE': '1'})
    if apart and done.returncode in (1, 77) and subprocess.run(
            [*apart, 'true'], capture_output=True).returncode:
        print('ssh-input: skipped, no namespace of its own can be had here')
        sys.exit(0)
    sys.exit(done.returncode)
assert not folder.is_dir() or not os.listdir(folder), 'the real ~/.ssh is in sight'

checks = 0


def lives(pid):
    """A process that has ended may still wait to be asked for."""
    try:
        return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[0] != 'Z'
    except (FileNotFoundError, ProcessLookupError):   # gone, or going during the read
        return False


def check(condition, *context):
    global checks
    assert condition, context
    checks += 1


BIG = 6_000_000
# command, bytes of input, status, output, errors
CASES = (
    ('echo said; echo so >&2; exit 3', BIG, 3, b'said\n', b'so\n'),
    ('exit 0', BIG, 0, b'', b''),
    ('head -c 5; exit 4', BIG, 4, b'01234', b''),
    ('exec <&-; echo a; sleep .2; echo b; exit 5', BIG, 5, b'a\nb\n', b''),
    ('cat', BIG, 0, None, b''),
    ('cat >&2; exit 6', BIG, 6, b'', None),
    ('head -c 3000000 /dev/zero; cat > /dev/null; exit 7', BIG, 7, bytes(3000000), b''),
    ('exec >&- 2>&-; cat > THERE; exit 2', BIG, 2, b'', b''),
    ('exec >&- 2>&-; sleep 1.5; exit 1', BIG, 1, b'', b''),
    ('cat; exit 8', 100, 8, None, b''),
    ('cat; exit 9', 0, 9, b'', b''),
)

# In a namespace /tmp has an owner sshd does not trust, so the files go into
# the folder that was made for this.
with tempfile.TemporaryDirectory(prefix='ssh-input-',
                                 dir=folder if folder.is_dir() else None) as name:
    tmp = Path(name)
    tmp.chmod(0o700)
    for key in ('id', 'host'):
        subprocess.run([shutil.which('ssh-keygen') or 'ssh-keygen', '-q', '-t', 'ed25519',
                        '-N', '', '-f', str(tmp/key)], check=True, timeout=60)
    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1', 0))
        port = str(reserve.getsockname()[1])
    env = {'LC_ALL': 'C', 'PATH': '/usr/bin:/bin', 'HOME': name,
           'BASHSSH_KNOWN_HOSTS': str(tmp/'known')}
    server = subprocess.Popen(
        [str(binary), '--noprofile', '--norc', '-c',
         'sshd run --encrypted -a 127.0.0.1 -p "$1" -k "$2"', '_', port, str(tmp/'host')],
        env={**env, 'BASHSSHD_RUN_DIR': str(tmp/'run'),
             'BASHSSHD_AUTHORIZED_KEYS': str(tmp/'id.pub')},
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        start_new_session=True)
    try:
        said = bytearray()
        deadline = time.monotonic() + 20
        while b'listening' not in said:
            assert time.monotonic() < deadline and server.poll() is None, said
            said.extend(os.read(server.stderr.fileno(), 4096))

        def shell(script, *args, its_env=None, **more):
            return subprocess.run(
                [str(binary), '--noprofile', '--norc', '-c', script, '_', port,
                 account.pw_name, str(tmp/'id'), *map(str, args)],
                env=its_env or env, capture_output=True, timeout=30, **more)

        got = shell('ssh master 127.0.0.1 -p "$1" -l "$2" -i "$3" -S "$4" --persist yes',
                    tmp/'master')
        check(got.returncode == 0, 'a master', got.stderr)
        both = '"$4" -i "$5" -o "$6" -e "$7" -R rc; exit $rc'
        ways = {
            'run': 'ssh run 127.0.0.1 "$4" -p "$1" -l "$2" -i "$3" < "$5" > "$6" 2> "$7"',
            'exec': 'ssh connect --encrypted 127.0.0.1 -p "$1" -l "$2" -i "$3" -h h '
                    '> /dev/null && ssh exec "$h" ' + both,
            'master': f'ssh exec -S "{tmp}/master" -o ControlMaster=yes ' + both,
        }
        for way, script in ways.items():
            for command, size, status, out, err in CASES:
                data = (b'0123456789abcde\n'*(size//16 + 1))[:size]
                (tmp/'in').write_bytes(data)
                for file in ('out', 'err'):
                    (tmp/file).unlink(missing_ok=True)
                try:
                    got = shell(script, command.replace('THERE', f"'{tmp}/there'"),
                                tmp/'in', tmp/'out', tmp/'err')
                except subprocess.TimeoutExpired:
                    check(False, way, command, 'does not come to its end')
                check(got.returncode == status, way, command, got.returncode, got.stderr[-300:])
                for file, wanted in (('out', out), ('err', err)):
                    text = (tmp/file).read_bytes()
                    check(text == (data if wanted is None else wanted),
                          way, command, file, len(text), text[:60])
                if 'THERE' in command:
                    check((tmp/'there').read_bytes() == data, way, command, 'what arrived')
                    (tmp/'there').unlink()
        shell('ssh -O exit -S "$4"', tmp/'master')

        # A relay that goes on after the end of its input, as nc does. What
        # ends it is the end of the connection at the server, so ssh has to
        # say that it goes, and must not wait for one that is not ended by a
        # signal. HERE is written once the relay has come to its end.
        (tmp/'relay').write_text("""import os, select, socket, sys
s = socket.create_connection(('127.0.0.1', int(sys.argv[1])))
ways = {0: (lambda: os.read(0, 65536), s.sendall), s: (lambda: s.recv(65536), lambda d: os.write(1, d))}
while s in ways:
    for f in select.select(list(ways), [], [])[0]:
        data = ways[f][0]()
        ways[f][1](data) if data else ways.pop(f)
open(sys.argv[2], 'w').close()
""")
        relay = f"'{sys.executable}' -I '{tmp}/relay' %p '{tmp}/here'"
        (tmp/'script').write_text(f"#!/bin/sh\n{relay.replace('%p', '$1')}\n")
        (tmp/'script').chmod(0o700)
        big = BIG//2
        through = ('ssh -F none -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o IdentitiesOnly=yes '
                   '-o LogLevel=ERROR -o ProxyCommand="$4" -i "$3" -p "$1" -l "$2" 127.0.0.1 "$5"')
        # Which of them has to come to its end by itself, as no signal reaches it
        for command, itself in (
                (relay, False), (f'env A=b {relay}', False),
                (f'nohup {relay}', True), (f'sh -c "trap \'\' HUP; {relay}; :"', True),
                (f'sh -c "{relay}; :"', True), (f'{relay} | cat', True), (f"'{tmp}/script' %p", True)):
            for its_shell in (None, '/bin/sh', '/bin/bash'):
                (tmp/'here').unlink(missing_ok=True)
                its_env = {**env, **({'SHELL': its_shell} if its_shell else {})}
                try:
                    got = shell(through, command, f'head -c {big} /dev/zero; exit 3', its_env=its_env,
                                stdin=subprocess.DEVNULL)
                    check(got.returncode == 3 and got.stdout == bytes(big), 'ProxyCommand', command, its_shell,
                          got.returncode, len(got.stdout), got.stderr[-300:])
                except subprocess.TimeoutExpired:
                    check(False, 'ssh does not end before its ProxyCommand', command, its_shell)
                if itself:
                    deadline = time.monotonic() + 10
                    while not (tmp/'here').exists() and time.monotonic() < deadline:
                        time.sleep(.02)
                    check((tmp/'here').exists(), 'a ProxyCommand is left running', command, its_shell)
        # The last bytes that go there arrive
        data = b'0123456789abcde\n'*(big//16)
        (tmp/'in').write_bytes(data)
        with open(tmp/'in', 'rb') as given:
            got = shell(through, f'nohup {relay}', f"cat > '{tmp}/there'; exit 5", stdin=given)
        check(got.returncode == 5 and (tmp/'there').read_bytes() == data, 'input through a ProxyCommand',
              got.returncode, got.stderr[-300:])
        # Much both ways at once: the relay writes to us while we write to it
        for _ in range(8):
            try:
                with open(tmp/'in', 'rb') as given:
                    got = shell(through, relay, 'cat; exit 6', stdin=given)
                check(got.returncode == 6 and got.stdout == data, 'both ways through a ProxyCommand',
                      got.returncode, len(got.stdout), got.stderr[-300:])
            except subprocess.TimeoutExpired:
                check(False, 'ssh and its ProxyCommand wait for each other')
        # A relay that closes one of its ends in the middle and stays: that
        # is the end of the connection, not something to wait for
        (tmp/'half').write_text("""import os, select, socket, sys, time
s = socket.create_connection(('127.0.0.1', int(sys.argv[1])))
gone, seen = int(sys.argv[2]), 0
while seen < 1000000:
    for f in select.select([0, s], [], [])[0]:
        data = os.read(0, 65536) if f == 0 else s.recv(65536)
        if f == 0:
            s.sendall(data)
        else:
            os.write(1, data)
        if (f == 0) == (gone == 0):
            seen += len(data)
os.close(gone)
time.sleep(60)
""")
        for end, command in ((1, f'head -c {big} /dev/zero; exit 3'), (0, 'cat > /dev/null; exit 3')):
            try:
                with open(tmp/'in', 'rb') as given:
                    got = shell(through, f"'{sys.executable}' -I '{tmp}/half' %p {end}", command, stdin=given)
                check(got.returncode == 255, 'a ProxyCommand that closed', end, got.returncode, got.stderr[-300:])
            except subprocess.TimeoutExpired:
                check(False, 'ssh waits for a ProxyCommand that closed', end)
        # A master that was told to stop takes no more sessions, brings those
        # that it has to their end, and ends with the last
        there = ('-F none -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o IdentitiesOnly=yes '
                 '-o LogLevel=ERROR -i "$3" -p "$1" -l "$2" -S "$4"')
        for start in ('-M -fN', '-M -o ControlPersist=yes'):
            path = tmp/'stopped'
            got = shell(f'ssh {there} {start} 127.0.0.1 {"" if "N" in start else "true"} < /dev/null > /dev/null 2>&1; '
                        f'ssh {there} -O check h 2>&1', path)
            check(b'pid=' in got.stdout, start, 'runs', got.stdout, got.stderr[-300:])
            master = int(got.stdout.split(b'pid=')[1].split(b')')[0])
            got = shell(f'ssh {there} h "echo a; sleep 1.5; echo b; exit 4" < /dev/null & sleep .7; '
                        f'ssh {there} -O stop h 2> /dev/null; echo "stop $?"; wait $!; echo "end $?"', path)
            check(got.stdout == b'a\nstop 0\nb\nend 4\n', start, 'and -O stop', got.stdout, got.stderr[-300:])
            deadline = time.monotonic() + 10
            while (left := lives(master)) and time.monotonic() < deadline:
                time.sleep(.02)
            if left:
                os.kill(master, signal.SIGTERM)
            check(not left, start, 'stays after -O stop and its last session')
        # In the background it holds nobody up who reads its output, and with a
        # command that comes first
        path = tmp/'behind'
        for more, script in (
                ('', 'x=$(ssh {} -M -fN 127.0.0.1); echo "[$x]"'), ('|', 'ssh {} -M -fN 127.0.0.1 | cat; echo "[]"'),
                ('2>', 'x=$(ssh {} -M -fN 127.0.0.1 2> /dev/null); echo "[$x]"'),
                ('command', 'x=$(ssh {} -M -f 127.0.0.1 "echo a; sleep .3; echo b"); echo "[$x]"')):
            try:
                got = shell(script.format(there), path)
                check(got.stdout == (b'[a\nb]\n' if more == 'command' else b'[]\n'), 'in the background', more,
                      got.stdout, got.stderr[-300:])
            except subprocess.TimeoutExpired:
                check(False, 'ssh in the background holds the output', more)
            shell(f'ssh {there} -O exit h', path)
        # Closed input, output or errors do not come to stand for the connection
        for closed in ('<&-', '>&-', '2>&-', '<&- >&- 2>&-'):
            for begin in ('', f'exec {closed}; '):
                got = shell(f'{begin}ssh {there} 127.0.0.1 "echo o; echo e >&2; exit 4" {"" if begin else closed}; '
                            'echo $? > "$5"', '/none', tmp/'status')
                said = (tmp/'status').read_text(), got.stdout, got.stderr
                check(said == ('4\n', b'' if ' >' in ' ' + closed.replace('2>', '2') else b'o\n',
                               b'' if '2>' in closed else b'e\n'), 'closed', begin, closed, said)
    finally:
        if server.poll() is None:
            os.killpg(server.pid, signal.SIGTERM)
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(server.pid, signal.SIGKILL)
                server.wait()

print(f'ssh-input: {checks} checks passed')
