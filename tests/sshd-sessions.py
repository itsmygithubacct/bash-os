#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Several commands, terminals and forwards at one time on one connection.

Usage: python3 tests/sshd-sessions.py [BINARY]

The server is this build. The clients are this build's `ssh master` and, where
it is installed, OpenSSH's ssh with a ControlMaster. None of what runs on the
connection may hold up the rest: not a command that writes and is not read,
one that does not read, nor a forward whose peer is silent.

Everything is on 127.0.0.1. ssh looks into ~/.ssh of the account whatever HOME
says, so all of it runs where that folder is an empty one.
"""

from concurrent.futures import ThreadPoolExecutor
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
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
binary = Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash')
if not binary.is_absolute():
    binary = (ROOT/binary).resolve()
account = pwd.getpwuid(os.getuid())
folder = Path(account.pw_dir)/'.ssh'

INSIDE = ('mount --make-rprivate / && mount -t tmpfs -o mode=700 none "$1" && '
          'ip link set lo up || exit 77; shift; exec "$@"')
if os.environ.get('SSHD_SESSIONS_INSIDE') != '1':
    if folder.is_dir():
        apart = ['unshare', '-Umnpf', '--map-current-user', '--keep-caps',
                 '--mount-proc', '--kill-child', 'sh', '-c', INSIDE, 'sh', str(folder)]
    else:
        apart = []
    done = subprocess.run([*apart, sys.executable, __file__, str(binary)],
                          env={**os.environ, 'SSHD_SESSIONS_INSIDE': '1'})
    if apart and done.returncode in (1, 77) and subprocess.run(
            [*apart, 'true'], capture_output=True).returncode:
        print('sshd-sessions: skipped, no namespace of its own can be had here')
        sys.exit(0)
    sys.exit(done.returncode)
assert not folder.is_dir() or not os.listdir(folder), 'the real ~/.ssh is in sight'

checks = 0


def check(condition, *context):
    global checks
    assert condition, context
    checks += 1


DATA = b'0123456789abcde\n'*125_000


def free_port():
    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1', 0))
        return reserve.getsockname()[1]


# In a namespace /tmp has an owner sshd does not trust, so the files go into
# the folder that was made for this.
with tempfile.TemporaryDirectory(prefix='sshd-sessions-',
                                 dir=folder if folder.is_dir() else None) as name:
    tmp = Path(name)
    tmp.chmod(0o700)
    for key in ('id', 'host'):
        subprocess.run([shutil.which('ssh-keygen') or 'ssh-keygen', '-q', '-t', 'ed25519',
                        '-N', '', '-f', str(tmp/key)], check=True, timeout=60)
    (tmp/'in').write_bytes(DATA)
    (tmp/'config').write_text('AllowTcpForwarding yes\nAllowAgentForwarding yes\nAcceptEnv WHO\nSubsystem sftp internal-sftp\n')
    port = str(free_port())
    env = {'LC_ALL': 'C', 'PATH': '/usr/bin:/bin', 'HOME': name,
           'BASHSSH_KNOWN_HOSTS': str(tmp/'known')}
    server = subprocess.Popen(
        [str(binary), '--noprofile', '--norc', '-c',
         'sshd run --encrypted -F "$3" -a 127.0.0.1 -p "$1" -k "$2"', '_', port,
         str(tmp/'host'), str(tmp/'config')],
        env={**env, 'BASHSSHD_RUN_DIR': str(tmp/'run'),
             'BASHSSHD_AUTHORIZED_KEYS': str(tmp/'id.pub')},
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        start_new_session=True)
    started = []

    def start(*command, **more):
        process = subprocess.Popen(command, env={**env, **more.pop('env', {})}, **more)
        started.append(process)
        return process

    try:
        said = bytearray()
        deadline = time.monotonic() + 20
        while b'listening' not in said:
            assert time.monotonic() < deadline and server.poll() is None, said
            said.extend(os.read(server.stderr.fileno(), 4096))
        threading.Thread(target=server.stderr.read, daemon=True).start()

        def run(command, data=b'', status=0, out=b'', **more):
            """COMMAND, a list, with DATA as input; compare what it gives."""
            try:
                got = subprocess.run(command, input=data, capture_output=True, timeout=30,
                                     env={**env, **more})
            except subprocess.TimeoutExpired:
                return command[-1], 'does not come to its end'
            if got.returncode == status and got.stdout == out:
                return None
            return command[-1], got.returncode, len(got.stdout), got.stdout[:60], got.stderr[-200:]

        def rests(pid, *what):
            """The master PID takes next to no time of the processor."""
            def used():
                fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
                return (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')
            time.sleep(.5)
            before = used()
            time.sleep(1)
            check(used() - before < .3, 'a master without work is busy', used() - before, *what)

        def together(jobs, at_once):
            with ThreadPoolExecutor(at_once) as pool:
                for wrong in pool.map(lambda job: run(*job[0], **job[1]), jobs):
                    check(wrong is None, wrong)

        # The clients of this build.
        shell = [str(binary), '--noprofile', '--norc', '-c']
        got = subprocess.run([*shell, 'ssh master 127.0.0.1 -p "$1" -l "$2" -i "$3" -S "$4" --persist yes',
                              '_', port, account.pw_name, str(tmp/'id'), str(tmp/'own')],
                             env=env, capture_output=True, timeout=30)
        check(got.returncode == 0, 'a master', got.stderr)
        told = subprocess.run([*shell, 'ssh -O check -S "$1"', '_', str(tmp/'own')], env=env,
                              capture_output=True, text=True, timeout=30)
        master = int(re.search(r'pid=?\s*(\d+)', told.stdout + told.stderr)[1])
        own = [*shell, 'ssh exec -S "$1" -o ControlMaster=yes "$3" -i "$2" -o /dev/stdout -R rc; exit $rc',
               '_', str(tmp/'own'), str(tmp/'in')]
        together([(([*own, f'cat; exit {n}'],), {'status': n, 'out': DATA}) for n in range(1, 13)], 5)

        # Beside clients that take nothing, give nothing, or whose command stays without any output.
        idle = [start(*own, command, **more) for command, more in (
            ('head -c 20000000 /dev/zero', {'stdout': subprocess.PIPE}),
            ('exec >&- 2>&-; sleep 60', {}), ('exec <&-; sleep 60', {}))]
        stopped = start(*shell, 'ssh exec -S "$1" -o ControlMaster=yes "cat /dev/zero"', '_', str(tmp/'own'),
                        stdout=subprocess.DEVNULL)
        time.sleep(.3)
        stopped.send_signal(signal.SIGSTOP)
        rests(master, 'beside a client that takes nothing')
        since = time.monotonic()
        together([(([*own, f'cat; exit {n}'],), {'status': n, 'out': DATA}) for n in range(1, 5)], 2)
        check(time.monotonic() - since < 12, 'at once')
        for one in (*idle, stopped):
            check(one.poll() is None, 'is still there', one.args)
            one.kill()
            one.wait()
        # What was still on its way to them has nobody to read it.
        rests(master, 'after they have gone')
        for _ in range(3):
            leaves = start(*own, 'cat /dev/zero', stdout=subprocess.DEVNULL)
            time.sleep(.3)
            leaves.kill()
            leaves.wait()
        rests(master, 'after one that left in the middle')
        together([(([*own, f'cat; exit {n}'],), {'status': n, 'out': DATA}) for n in range(1, 4)], 3)

        client = shutil.which('ssh')
        if client and b'OpenSSH' in subprocess.run([client, '-V'], capture_output=True).stderr:
            common = [client, '-F', 'none', '-q', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
                      '-o', f'UserKnownHostsFile={tmp}/theirs', '-o', 'StrictHostKeyChecking=no',
                      '-i', str(tmp/'id'), '-p', port, '-S', str(tmp/'mux')]
            there = f'{account.pw_name}@127.0.0.1'
            # An agent of our own, forwarded.
            agent = start(shutil.which('ssh-agent') or 'ssh-agent', '-D', '-a', str(tmp/'agent'),
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
            env['SSH_AUTH_SOCK'] = str(tmp/'agent')
            deadline = time.monotonic() + 10
            while not (tmp/'agent').exists():
                assert time.monotonic() < deadline and agent.poll() is None, 'an agent'
                time.sleep(.02)
            subprocess.run(['ssh-add', '-q', str(tmp/'id')], env=env, check=True, timeout=20)
            public = (tmp/'id.pub').read_bytes()
            check(subprocess.run([*common, '-A', '-M', '-f', '-N', '-o', 'ControlPersist=yes', '-o', 'SendEnv=WHO',
                                  there], env=env,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, timeout=30).returncode == 0, 'a ControlMaster')
            ssh = [*common, '-o', 'ControlMaster=no']

            # Beside the others: one that writes and is not read, one that reads
            # nothing, one that waits for the end of its input.
            unread = start(*ssh, there, 'cat /dev/zero', stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
            deaf = start(*ssh, there, 'read -t 60 < <(sleep 60)', stdin=subprocess.PIPE)
            os.set_blocking(deaf.stdin.fileno(), False)
            try:
                while deaf.stdin.write(DATA):
                    time.sleep(.01)
            except BlockingIOError:
                pass
            waits = start(*ssh, there, 'cat; echo end', stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            time.sleep(.3)
            jobs = [(([*ssh, there, f'cat; exit {n}'], DATA), {'status': n, 'out': DATA}) for n in range(1, 13)]
            jobs.append((([*ssh, there, 'cat; kill -9 $$'], DATA), {'status': 255, 'out': DATA}))
            jobs.append((([*ssh, '-tt', there, 'stty -opost; echo t; exit 5'],), {'status': 5, 'out': b't\n'}))
            for who in 'ab':
                jobs.append((([*ssh, '-o', 'SendEnv=WHO', there, 'sleep .2; echo $WHO'],),
                             {'out': who.encode() + b'\n', 'WHO': who}))
            jobs.append((([*ssh, '-s', there, 'sftp'],), {}))
            for terminal in ('-T', '-tt'):
                jobs.append((([*ssh, '-A', terminal, there, 'stty -opost 2> /dev/null; ssh-add -L'],), {'out': public}))
            together(jobs, 5)
            check(waits.poll() is None, 'a command that waits for its input')
            check(waits.communicate(b'last\n', timeout=20)[0] == b'last\nend\n', 'its input comes late')

            # No more than ten at one time; the next is refused and the rest go on.
            crowd = [start(*ssh, there, 'cat', stdin=subprocess.PIPE, stdout=subprocess.PIPE) for _ in range(8)]
            for one in crowd:
                one.stdin.write(b'here\n')
                one.stdin.flush()
                check(one.stdout.readline() == b'here\n', 'one of ten')
            refused = subprocess.run([*ssh, '-o', 'ProxyCommand=false', there, 'echo in'], env=env,
                                     capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
            check(refused.returncode == 255 and not refused.stdout, 'an eleventh', refused)
            for one in crowd:
                check(one.communicate(b'done\n', timeout=20)[0] == b'done\n' and one.returncode == 0, 'after it')

            # A client that goes takes its command along and nobody else.
            for one in (unread, deaf):
                one.kill()
                one.wait()

            # Also when it had sent input that the command never reads.
            over = tmp/'over'
            leaves = start(*ssh, there, f'head -c 20000000 /dev/zero; echo over > "{over}"',
                           stdin=(tmp/'in').open('rb'), stdout=subprocess.PIPE)
            time.sleep(.5)
            leaves.kill()
            leaves.wait()
            deadline = time.monotonic() + 15
            while not over.exists() and time.monotonic() < deadline:
                time.sleep(.05)
            check(over.exists(), 'a command whose client has gone')

            # Forwards: one whose peer reads nothing, beside others and a command.
            with socket.socket() as target:
                target.bind(('127.0.0.1', 0))
                target.listen(8)
                accepted = []

                def answer():
                    while True:
                        try:
                            peer = target.accept()[0]
                        except OSError:
                            return
                        accepted.append(peer)
                        if len(accepted) > 1:
                            threading.Thread(target=echo, args=(peer,), daemon=True).start()

                def echo(peer):
                    with peer:
                        while data := peer.recv(65536):
                            peer.sendall(data)

                threading.Thread(target=answer, daemon=True).start()
                here = free_port()
                far = free_port()
                for option in (f'-L127.0.0.1:{here}:127.0.0.1:{target.getsockname()[1]}',
                               f'-R127.0.0.1:{far}:127.0.0.1:{target.getsockname()[1]}'):
                    check(subprocess.run([*ssh, '-O', 'forward', option, there], env=env,
                                         capture_output=True, timeout=30).returncode == 0, option)
                silent = socket.create_connection(('127.0.0.1', here), 10)
                silent.settimeout(1)
                try:
                    while True:
                        silent.sendall(DATA)
                except TimeoutError:
                    pass

                def through(number):
                    with socket.create_connection(('127.0.0.1', here if number % 2 else far), 10) as s:
                        s.settimeout(30)
                        threading.Thread(target=lambda: (s.sendall(DATA), s.shutdown(socket.SHUT_WR)),
                                         daemon=True).start()
                        got = bytearray()
                        while data := s.recv(65536):
                            got.extend(data)
                        return bytes(got) == DATA

                with ThreadPoolExecutor(4) as pool:
                    passed = [pool.submit(through, n) for n in range(4)]
                    check(run([*ssh, there, 'cat'], DATA, out=DATA) is None, 'a command beside forwards')
                    for one in passed:
                        check(one.result(), 'a forward')
                silent.close()

                # A host that does not answer: its queue is full, so a connection stays under way.
                with socket.socket() as full:
                    full.bind(('127.0.0.1', 0))
                    full.listen(0)
                    queue = []
                    for _ in range(4):
                        queue.append(socket.socket())
                        queue[-1].setblocking(False)
                        queue[-1].connect_ex(full.getsockname())
                    nowhere = free_port()
                    check(subprocess.run([*ssh, '-O', 'forward',
                                          f'-L127.0.0.1:{nowhere}:127.0.0.1:{full.getsockname()[1]}', there],
                                         env=env, capture_output=True, timeout=30).returncode == 0, 'nowhere')
                    with socket.create_connection(('127.0.0.1', nowhere), 10) as waiting:
                        waiting.sendall(b'anybody?')
                        time.sleep(.2)
                        since = time.monotonic()
                        check(run([*ssh, there, 'cat'], DATA, out=DATA) is None, 'beside a host that does not answer')
                        check(time.monotonic() - since < 15, 'at once')
                    for one in queue:
                        one.close()
            subprocess.run([*ssh, '-O', 'exit', there], env=env, capture_output=True, timeout=30)
        else:
            print('sshd-sessions: without OpenSSH, only with the clients of this build')
        # The master ends with its connection, also when no client is there.
        for served in Path(f'/proc/{server.pid}/task/{server.pid}/children').read_text().split():
            os.kill(int(served), signal.SIGKILL)
        deadline = time.monotonic() + 10
        while (tmp/'own').exists() and time.monotonic() < deadline:
            time.sleep(.05)
        check(not (tmp/'own').exists(), 'a master stays without its connection')
        subprocess.run([*shell, 'ssh -O exit -S "$1"', '_', str(tmp/'own')], env=env,
                       capture_output=True, timeout=30)
    finally:
        for process in started:
            if process.poll() is None:
                process.kill()
            process.wait()
        if server.poll() is None:
            os.killpg(server.pid, signal.SIGTERM)
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(server.pid, signal.SIGKILL)
                server.wait()

print(f'sshd-sessions: {checks} checks passed')
