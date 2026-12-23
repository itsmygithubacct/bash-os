#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""What the restrictions of sshd keep out: from= of a key, Match, order of values.

Usage: python3 tests/sshd-restrictions.py [BINARY | --openssh]

With --openssh the same table is tried with /usr/sbin/sshd, whose answers these
are; where bash-os refuses more on purpose, the table says so. All of it runs in
a network of its own, with one address besides loopback and an empty ~/.ssh.
"""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
openssh = sys.argv[1:] == ['--openssh']
binary = Path('/usr/sbin/sshd' if openssh else sys.argv[1] if len(sys.argv) > 1 else 'out/bash')
if not binary.is_absolute():
    binary = (ROOT/binary).resolve()
account = pwd.getpwuid(os.getuid())
folder = Path(account.pw_dir)/'.ssh'
for tool in ('ssh', 'ssh-keygen', 'ssh-agent', 'ssh-add', 'ip', 'unshare'):
    if not shutil.which(tool, path='/usr/bin:/bin:/usr/sbin:/sbin'):
        print(f'sshd-restrictions: skipped, no {tool}')
        sys.exit(0)

INSIDE = ('PATH=$PATH:/usr/sbin:/sbin; mount --make-rprivate / || exit 77; '
          '[ ! -d "$1" ] || mount -t tmpfs -o mode=700 none "$1" || exit 77; '
          'ip link set lo up && ip link add d0 type dummy && '
          'ip addr add 10.9.8.7/24 dev d0 && ip link set d0 up || exit 77; shift; exec "$@"')
if os.environ.get('SSHD_RESTRICT_INSIDE') != '1':
    apart = ['unshare', '-Umnpf', '--map-current-user', '--keep-caps', '--mount-proc',
             '--kill-child', 'sh', '-c', INSIDE, 'sh', str(folder)]
    if subprocess.run([*apart, 'test', '-e', '/proc/net/if_inet6'],
                      capture_output=True).returncode:
        print('sshd-restrictions: skipped, no network of its own can be had here')
        sys.exit(0)
    sys.exit(subprocess.run([*apart, sys.executable, __file__, *sys.argv[1:]],
                            env={**os.environ, 'SSHD_RESTRICT_INSIDE': '1'}).returncode)
assert not folder.is_dir() or not os.listdir(folder), 'the real ~/.ssh is in sight'

me = account.pw_name
V4, NET, V6 = '127.0.0.1', '10.9.8.7', '::1'
# from= and who comes in: 4 is 127.0.0.1, n is 10.9.8.7, 6 is ::1.
FROM = (
    ('127.0.0.1', '4'), ('127.0.0.0/8', '4'), ('10.0.0.0/8', 'n'), ('::1', '6'), ('::1/128', '6'),
    ('0::0:1', '6'), ('::/0', '6'), ('0.0.0.0/0', '4n'), ('*', '4n6'), ('127.*', '4'),
    ('10.9.8.?', 'n'), ('10.0.0.0/8,::1', 'n6'), ('10.9.8.7/32', 'n'), ('10.9.8.6/32', ''),
    ('10.9.8.6/31', 'n'), ('10.9.8.4/31', ''),
    ('!10.0.0.0/8,*', '46'), ('*,!10.0.0.0/8', '46'), ('!127.0.0.0/8,*', 'n6'), ('!::1/128,*', '4n'),
    ('!::/0,*', '4n'), ('!127.0.0.1,*', 'n6'), ('!10.9.8.7,10.0.0.0/8', ''), ('!10.*,*', '46'),
    ('!10.0.0.0/8', ''), ('!10.9.9.0/24,10.0.0.0/8', 'n'),
    # What cannot be read lets nobody in
    ('10.0.0.0/33,*', ''), ('!10.0.0.1/8,*', ''), ('10.0.0.1/8', ''), ('!::1/129,*', ''),
    ('localhost', ''),
)
# The same, but OpenSSH passes over some of it, or compares it with no IPv4 client
STRICTER = (('!localhost,*', ''), ('!10.0.0.0/,*', ''), ('!10.0.0.0/x,*', ''), ('!10.9.8.7.,*', ''),
            ('!::ffff:10.9.8.7,*', '46'), ('::ffff:10.9.8.7', 'n'), ('!::ffff:10.0.0.0/104,*', '46'),
            ('!::ffff:10.*,*', '46'))

YES, NO = 'AllowTcpForwarding yes\n', 'AllowTcpForwarding no\n'
# A config, and whether a client on 127.0.0.1 and one on 10.9.8.7 may forward (+ or -);
# x: the server does not start.
MATCH = [(YES + f'Match {line}\n' + NO, want) for line, want in (
    (f'User {me}', '--'), (f'User nobody,{me}', '--'), (f'User !nobody,*', '--'), (f'User {me[0]}*', '--'),
    (f'User !{me},*', '++'), ('User !nobody', '++'), ('User nobody', '++'), (f'User={me}', '--'),
    (f'User [{me[0]}]{me[1:]}', '++'), ('User ' + 'x,'*300 + me, '--'),
    ('Address 127.0.0.1', '-+'), ('Address 127.0.0.0/8', '-+'), ('Address 192.0.2.0/24,127.0.0.0/8', '-+'),
    ('Address 127.0.*', '-+'), ('Address *', '--'), ('Address !10.0.0.0/8,*', '-+'), ('Address ::/0', '++'),
    ('Address 0.0.0.0/0', '--'), (f'User {me} Address 10.0.0.0/8', '+-'), ('User nobody Address *', '++'),
    ('All', '--'), ('Address 10.0.0.1/8', 'x'), ('Address 10.0.0.0/33', 'x'), ('User', 'x'),
    ('Address', 'x'), (f'All User {me}', 'x'), ('Colour red', 'x'), ('', 'x'))]
ORDER = [
    (NO + YES, '--'), (YES + NO, '++'), (f'Include INC\n{YES}', '--'), (f'{YES}Include INC\n', '++'),
    (f'Match User {me}\n{NO}Match All\n{YES}', '--'), (f'Match User {me}\n{YES}Match All\n{NO}', '++'),
    (f'{NO}Match User {me}\n{YES}', '++'), (f'Match User {me}\n{NO}{YES}', '--'),
    (f'{YES}Match User nobody\n{NO}Match Address 10.0.0.0/8\n{NO}', '+-'),
    ('Include INC[12]\n', '--'), ('Include INC1 INC2\n', '--'), ('Include INC2 INC1\n', '++'),
    (f'Include INC2 MATCH\n', '--'), (f'{YES}Match User "{me}"\n{NO}', '--'),
    (f"{YES}Match User '{me}'\n{NO}", '--'), (f'{YES}Match "User={me}"\n{NO}', '--'),
    (f'{YES}Match "All"\n{NO}', '--'), ('AllowTcpForwarding "no"\n', '--'),
    (f'{YES}Match User "{me}\n{NO}', 'x'), ('Include LOOP\n', 'x'), (f'Include NONE*\n{NO}', '--'), (f'Include MATCH\n{YES}', '--'),
]
# These OpenSSH takes, and bash-os does not: aloud, not in silence
LOUD = [f'{YES}Match Address localhost\n{NO}', f'{YES}Match Group *\n{NO}', f'{YES}#{"x" * 1500}\n',
        f'{YES}AcceptEnv {"X" * 64}\n', f'{YES}Banner /{"x" * 600}\n']

checks = 0


def check(good, *what):
    global checks
    if not good:
        raise SystemExit(f'sshd-restrictions: {what}')
    checks += 1


with tempfile.TemporaryDirectory(prefix='sshd-restrict-',
                                 dir=folder if folder.is_dir() else account.pw_dir) as name:
    tmp = Path(name)
    env = {'LC_ALL': 'C', 'HOME': str(tmp), 'PATH': '/usr/sbin:/usr/bin:/bin'}
    for key in ('id', 'host'):
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(tmp/key)],
                       check=True, env=env)
    public = (tmp/'id.pub').read_text()
    (tmp/'INC').write_text(NO)
    (tmp/'INC2').write_text(YES)
    (tmp/'INC1').write_text(NO)
    (tmp/'LOOP').write_text(f'Include {tmp}/LOOP\n{NO}')
    (tmp/'MATCH').write_text(f'Match User {me}\n{NO}')
    target = socket.create_server((V4, 7001))

    def answer():
        while True:
            peer = target.accept()[0]
            peer.sendall(b'reached')
            peer.close()
    threading.Thread(target=answer, daemon=True).start()

    def serve(port, config, keys, *options):
        """A server on all addresses; None when it refuses the config."""
        for word in ('INC', 'MATCH', 'LOOP', 'NONE'):
            config = config.replace(f' {word}', f' {tmp}/{word}')
        path = tmp/f'config{port}'
        if openssh:
            config = (f'Port {port}\nListenAddress 0.0.0.0\nListenAddress ::\nHostKey {tmp}/host\n'
                      f'PidFile {tmp}/pid{port}\nAuthorizedKeysFile {keys}\nStrictModes no\nUsePAM no\n'
                      'KbdInteractiveAuthentication no\nPerSourcePenalties no\n') + config
        path.write_text(config)
        command = [str(binary), '-D', '-e', '-f', str(path)] if openssh else [
            str(binary), '--noprofile', '--norc', '-c',
            'sshd run --encrypted -a :: -p "$1" -k "$2" -F "$3" "${@:4}"', '_', str(port), str(tmp/'host'), str(path),
            *options]
        with open(tmp/f'log{port}', 'wb') as log:
            server = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                      start_new_session=True,
                                      env={**env, 'BASHSSHD_RUN_DIR': str(tmp/f'run{port}'),
                                           'BASHSSHD_AUTHORIZED_KEYS': str(keys)})
        end = time.monotonic() + 20
        while server.poll() is None:
            with socket.socket() as probe:
                if probe.connect_ex((V4, port)) == 0:
                    return server
            assert time.monotonic() < end, (tmp/f'log{port}').read_text()
            time.sleep(.02)
        assert (tmp/f'log{port}').read_text(), 'ended without a word'
        return None

    def stop(server):
        if server:
            # Between two clients there is a moment in which the signal is not seen
            for _ in range(20):
                os.killpg(server.pid, signal.SIGTERM)
                try:
                    server.wait(timeout=1)
                    return
                except subprocess.TimeoutExpired:
                    pass
            raise SystemExit('sshd-restrictions: the server does not end')

    def ssh(port, host, *words, options=(), **more):
        return subprocess.run(
            ['ssh', '-F', 'none', '-i', str(tmp/'id'), '-p', str(port), '-l', me, '-o', 'BatchMode=yes',
             '-o', 'StrictHostKeyChecking=no', '-o', f'UserKnownHostsFile={tmp}/known{port}',
             '-o', 'LogLevel=ERROR', *options, host, *words],
            env=more.pop('env', env), stdin=more.pop('stdin', subprocess.DEVNULL), capture_output=True,
            text=True, timeout=30, **more)

    def keys_file(port, text):
        path = tmp/f'keys{port}'
        path.write_text(text)
        path.chmod(0o600)
        return path

    def source(numbered):
        number, (value, want) = numbered
        port = 2200+number
        server = serve(port, YES, keys_file(port, f'from="{value}" {public}'))
        try:
            got = ''.join(mark for mark, host in (('4', V4), ('n', NET), ('6', V6))
                          if ssh(port, host, 'echo in').stdout == 'in\n')
            return got == want, f'from="{value}"', got, want
        finally:
            stop(server)

    def forwards(numbered):
        number, (config, want) = numbered
        port = 2300+number
        server = serve(port, config, keys_file(port, public))
        if not server:
            return want == 'x', config, 'x', want
        try:
            got = ''.join('+' if ssh(port, host, options=('-W', f'{V4}:7001')).stdout == 'reached' else '-'
                          for host in (V4, NET))
            return got == want, config, got, want
        finally:
            stop(server)

    with ThreadPoolExecutor(4) as pool:
        table = FROM + (() if openssh else STRICTER)
        for result in pool.map(source, enumerate(table)):
            check(*result)
        for result in pool.map(forwards, enumerate(
                MATCH + ORDER + ([] if openssh else [(one, 'x') for one in LOUD]))):
            check(*result)

    # Which ways to log in are offered: the first value, also over an Include
    (tmp/'INC').write_text('PasswordAuthentication no\n')
    for number, (config, want) in enumerate((
            ('PasswordAuthentication no\nPasswordAuthentication yes\n', 'publickey'),
            ('Include INC\nPasswordAuthentication yes\n', 'publickey'),
            ('PasswordAuthentication yes\nPasswordAuthentication no\n', 'publickey,password'),
            ('PubkeyAuthentication no\nPubkeyAuthentication yes\nPasswordAuthentication yes\n', 'password'))):
        server = serve(2400+number, config, keys_file(2400+number, public))
        said = ssh(2400+number, V4, 'true', options=('-o', 'PubkeyAuthentication=no')).stderr
        stop(server)
        check(f'denied ({want}).' in said, config, said, want)

    # The end of a long list counts as its beginning does
    for number, (word, option, last, names) in enumerate((
            ('MACs', '-m', 'hmac-sha2-256', 'hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com'),
            ('Ciphers', '-c', 'aes128-ctr', 'aes128-gcm@openssh.com,chacha20-poly1305@openssh.com'))):
        for config, want in ((f'{word} -{",".join([names] * 6)},{last}\n', 255), ('', 0)):
            server = serve(2405+number, config, keys_file(2405+number, public))
            got = ssh(2405+number, V4, 'true', options=('-c', 'aes128-ctr', option, last))
            stop(server)
            check(got.returncode == want, config, got)

    # One Subsystem of a name, the first
    server = serve(2410, 'Subsystem who /bin/echo first\nSubsystem who /bin/echo second\n', keys_file(2410, public))
    check(ssh(2410, V4, 'who', options=('-s',)).stdout == 'first\n', 'Subsystem')
    stop(server)

    # A command with the client's agent: its input comes late, and it uses the agent meanwhile
    server = serve(2411, 'AllowAgentForwarding yes\n', keys_file(2411, public))
    agent = subprocess.Popen(['ssh-agent', '-D', '-a', str(tmp/'agent')], env=env, stdout=subprocess.DEVNULL)
    with_agent = {**env, 'SSH_AUTH_SOCK': str(tmp/'agent')}
    while not (tmp/'agent').exists():
        time.sleep(.02)
    subprocess.run(['ssh-add', '-q', str(tmp/'id')], env=with_agent, check=True)
    slow = subprocess.Popen(['sh', '-c', 'echo one; sleep 3; echo two'], stdout=subprocess.PIPE)
    got = ssh(2411, V4, 'cat; exit 4', options=('-A',), env=with_agent, stdin=slow.stdout)
    slow.stdout.close()
    slow.wait()
    check((got.stdout, got.returncode) == ('one\ntwo\n', 4), 'input after a pause', got)
    much = tmp/'much'
    much.write_bytes(os.urandom(3 << 20))
    for command in ('ssh-add -l; ssh-add -l; cat | cksum', 'cat | cksum; ssh-add -l; ssh-add -l'):
        with open(much, 'rb') as data:
            got = ssh(2411, V4, command, options=('-A',), env=with_agent, stdin=data)
        size = [line for line in got.stdout.splitlines() if line.endswith(str(3 << 20))]
        check(got.stdout.count('ED25519') == 2 and size and not got.returncode, command, got)
    # (the shell leaves the agent's socket and folder for sshd to take away)
    got = ssh(2411, V4, 'echo "$SSH_AUTH_SOCK"; kill -TERM $$', options=('-A',), env=with_agent)
    check(got.returncode == 255 and got.stdout.startswith('/'), 'ended by a signal', got)
    deadline = time.monotonic()+10
    while Path(got.stdout.strip()).parent.exists() and time.monotonic() < deadline:
        time.sleep(.02)
    check(not Path(got.stdout.strip()).parent.exists(), 'the folder of the agent stays')
    agent.terminate()
    agent.wait()
    stop(server)

    # A reload that fails changes nothing, also not the blocks behind the bad line
    if not openssh:
        def reload(port, server, text, word):
            log = tmp/f'log{port}'
            before = log.read_text().count(word)
            (tmp/f'config{port}').write_text(text)
            os.kill(server.pid, signal.SIGHUP)
            deadline = time.monotonic()+10
            while log.read_text().count(word) == before and time.monotonic() < deadline:
                ssh(port, V4, 'true')       # it looks for a reload between two clients
            check(log.read_text().count(word) > before, 'no reload', text, log.read_text())

        def reaches(port):
            return ssh(port, V4, options=('-W', f'{V4}:7001')).stdout == 'reached'

        def passes(port):
            return ssh(port, V4, 'echo "$FOO_X"', options=('-o', 'SetEnv=FOO_X=1')).stdout == '1\n'

        good = f'{YES}AcceptEnv FOO_*\nMatch User nobody\n{YES}Match User {me}\n{NO}'
        server = serve(2412, good, keys_file(2412, public))
        for text, word, forward, name in (
                (f'{YES}Match Colour red\n{NO}', 'failed', False, True),
                (f'{YES}wrong\n', 'failed', False, True),
                (f'{YES}AuthorizedKeysFile none\nAcceptEnv LANG\nwrong\n', 'failed', False, True),
                (good, 'reloaded', False, True),
                # what is no longer there does not count any more
                (YES, 'reloaded', True, False), ('PermitTTY no\n', 'reloaded', False, False)):
            reload(2412, server, text, word)
            check((reaches(2412), passes(2412)) == (forward, name), 'after a reload', text)
        reload(2412, server, 'AuthorizedKeysFile none\n', 'reloaded')
        shutil.copy(tmp/'id.pub', tmp/'none')
        check(ssh(2412, V4, 'true').returncode == 255, 'AuthorizedKeysFile none')
        stop(server)

        # Of nine host keys the last is left out, with a word
        server = serve(2415, f'HostKey {tmp}/host\n'*8 + f'HostKey {tmp}/ninth\n', keys_file(2415, public))
        check(server and 'ninth is not used' in (tmp/'log2415').read_text(), 'nine host keys')
        stop(server)

        # The command line goes before the file, now and after a reload
        text = f'PasswordAuthentication yes\n{NO}'
        server = serve(2413, text, keys_file(2413, public), '--auth-method', 'publickey', '--allow-forwarding')
        for _ in range(2):
            said = ssh(2413, V4, 'true', options=('-o', 'PubkeyAuthentication=no')).stderr
            check('denied (publickey).' in said and reaches(2413), 'command line', said)
            reload(2413, server, text, 'reloaded')
        stop(server)

        # One server after the other in the same shell: nothing of the first is left
        (tmp/'first').write_text(f'{YES}PermitTTY no\nAuthorizedKeysFile none\nMatch All\n{YES}')
        (tmp/'second').write_text('PermitTTY yes\n')
        both = subprocess.Popen(
            [str(binary), '--noprofile', '--norc', '-c',
             'for f in first second; do sshd run --encrypted --once -p 2414 -k "$1/host" -F "$1/$f"; done',
             '_', str(tmp)], stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            env={**env, 'BASHSSHD_RUN_DIR': str(tmp/'run2414'),
                 'BASHSSHD_AUTHORIZED_KEYS': str(keys_file(2414, public))})
        for want in (255, 0):
            while 'listening' not in both.stderr.readline():
                assert both.poll() is None, 'sshd has ended'
            check(ssh(2414, V4, 'true').returncode == want, 'two servers', want)
        both.communicate(timeout=20)

print(f'sshd-restrictions: {checks} checks passed')
