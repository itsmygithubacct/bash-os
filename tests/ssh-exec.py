#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The output of `ssh exec', and files through a master.

Usage: python3 tests/ssh-exec.py [BINARY]

What a command says is handed on while it runs, with the memory level, over a
handle and through `ssh master'. A reader that leaves, a full disk and a
connection that breaks each have their status. `ssh sftp -S' does several
files at one time, also beside a client that stops in the middle of one.

A copy whose source cannot be read, or is the target itself, empties nothing.

Everything is on 127.0.0.1. ssh looks into ~/.ssh of the account whatever HOME
says, so all of it runs where that folder is an empty one.
"""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import pty
import pwd
import re
import select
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
if os.environ.get('SSH_EXEC_INSIDE') != '1':
    if folder.is_dir():
        apart = ['unshare', '-Umnpf', '--map-current-user', '--keep-caps',
                 '--mount-proc', '--kill-child', 'sh', '-c', INSIDE, 'sh', str(folder)]
    else:
        apart = []
    done = subprocess.run([*apart, sys.executable, __file__, str(binary)],
                          env={**os.environ, 'SSH_EXEC_INSIDE': '1'})
    if apart and done.returncode in (1, 77) and subprocess.run(
            [*apart, 'true'], capture_output=True).returncode:
        print('ssh-exec: skipped, no namespace of its own can be had here')
        sys.exit(0)
    sys.exit(done.returncode)
assert not folder.is_dir() or not os.listdir(folder), 'the real ~/.ssh is in sight'

checks = 0
os.umask(0o022)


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
with tempfile.TemporaryDirectory(prefix='ssh-exec-',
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

        # What is left of a file that something is copied to. Both sides are
        # this host, so a source may be the target, under another name, too.
        (tmp/'client').write_text(
            f'Host h\n HostName 127.0.0.1\n Port {port}\n User {account.pw_name}\n'
            f' IdentityFile {name}/id\n IdentitiesOnly yes\n LogLevel ERROR\n'
            f' UserKnownHostsFile {name}/known2\n StrictHostKeyChecking no\n')
        OLD, NEW = b'before\n'*12_000, b'anew\n'*50_000
        MASTER = 'ssh sftp -S "$3/mt" '
        HANDLE = ('ssh connect --encrypted 127.0.0.1 -p "$1" -l "$2" -i "$3/id" -h h > /dev/null; '
                  'ssh sftp "$h" ')
        BATCH = ' > "$D/../batch"; sftp -F "$3/client" -b "$D/../batch" h'
        COPIES = {
            'put, master': MASTER + 'put "$S" "$D/T"', 'get, master': MASTER + 'get "$D/$S" T',
            'put, handle': HANDLE + 'put "$S" "$D/T"', 'get, handle': HANDLE + 'get "$D/$S" T',
            'sftp put': 'echo "put $S $D/T"' + BATCH, 'sftp get': 'echo "get $D/$S T"' + BATCH,
            'sftp put -p': 'echo "put -p $S $D/T"' + BATCH, 'sftp copy': 'echo "copy $D/$S $D/T"' + BATCH,
            'scp put': 'scp -F "$3/client" "$S" "h:$D/T"', 'scp get': 'scp -F "$3/client" "h:$D/$S" T',
            'scp -3': 'scp -3 -F "$3/client" "h:$D/$S" "h:$D/T"',
            'curl': 'curl -sS -o T "file://$D/$S"', 'curl -T': 'curl -sS -T "$S" "file://$D/T"'}

        def copied(case):
            """The status of one copy, and what the file T has after it."""
            number, (way, source) = case
            d = tmp/f'copy{number}'/'w'
            d.mkdir(parents=True)
            (d/'T').write_bytes(OLD)
            os.link(d/'T', d/'hard')
            os.symlink('T', d/'link')
            (d/'folder').mkdir()
            (d/'secret').write_bytes(NEW)
            (d/'secret').chmod(0)
            (d/'long').write_bytes(NEW)
            (d/'short').write_bytes(b'x')
            (d/'empty').touch()
            done = subprocess.run([str(binary), '--noprofile', '--norc', '-c', COPIES[way], '_', port,
                                   account.pw_name, str(tmp)], cwd=d, env={**env, 'S': source, 'D': str(d)},
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
            left = (d/'T').read_bytes()
            return done.returncode, {OLD: 'old', NEW: 'long', b'x': 'short', b'': 'empty'}.get(left, left[:99]), done

        begun = subprocess.run([str(binary), '--noprofile', '--norc', '-c',
                                'ssh master 127.0.0.1 -p "$1" -l "$2" -i "$3/id" -S "$3/mt" --persist yes',
                                '_', port, account.pw_name, str(tmp)], env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        check(begun.returncode == 0, 'a master for the copies')
        # Whoever may read all files has no file that cannot be read.
        (tmp/'closed').touch(0)
        closed = subprocess.run(['cat', str(tmp/'closed')], capture_output=True).returncode != 0
        nothing = ['folder', 'folder/', 'missing', 'long/'] + ['secret']*closed
        cases = [(way, source) for way in COPIES
                 for source in nothing + ['T', './T', 'link', 'hard', 'long', 'short', 'empty']
                 if not (way == 'curl' and source.startswith('folder'))]     # it lists them
        with ThreadPoolExecutor(4) as pool:
            for (way, source), (status, left, done) in zip(cases, pool.map(copied, enumerate(cases))):
                if source in nothing:
                    check(status and left == 'old', way, source, status, left, done.stderr)
                elif source in ('long', 'short', 'empty'):
                    check(not status and left == source, way, source, status, left, done.stderr)
                else:       # some call it an error; the file is whole in any case
                    check(left == 'old', way, source, status, left, done.stderr)

        # Broken off in the middle: a file that is its own source is as it was.
        # Of another one the old end is cut away while the server can still be
        # asked, and if not, it is said that it can be there.
        SLOW = BATCH.replace('sftp -F', 'sftp -l 40000 -F')
        BREAKS = {**{way: COPIES[way] for way in COPIES if way.endswith(('master', 'handle'))},
                  'sftp put': 'echo "put $S $D/T"' + SLOW, 'sftp get': 'echo "get $D/$S T"' + SLOW,
                  'scp put': 'scp -l 40000 -F "$3/client" "$S" "h:$D/T"',
                  'scp get': 'scp -l 40000 -F "$3/client" "h:$D/$S" T',
                  'scp -3': 'scp -3 -l 40000 -F "$3/client" "h:$D/$S" "h:$D/T"'}
        for number, (way, source, end_by) in enumerate(
                (w, s, e) for w in BREAKS for s in ('new', 'T') for e in (signal.SIGINT, signal.SIGKILL)):
            d = tmp/f'break{number}'/'w'
            d.mkdir(parents=True)
            for file, word, size in (('new', b'new', 60 << 20), ('T', b'old', 80 << 20)):
                with open(d/file, 'wb') as f:
                    f.write(word)
                    f.truncate(size)
                    os.pwrite(f.fileno(), word, size - 3)
            os.utime(d/'new', (1e9, 1e9))
            process = start(str(binary), '--noprofile', '--norc', '-c', BREAKS[way] + '; exit $?', '_', port,
                            account.pw_name, str(tmp), cwd=d, env={'S': source, 'D': str(d)},
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            start_new_session=True)
            deadline = time.monotonic() + 30
            while source == 'new' and process.poll() is None and time.monotonic() < deadline:
                with open(d/'T', 'rb') as f:
                    if f.read(3) == b'new':
                        break
            if source == 'T':
                time.sleep(.2 if way.endswith(('master', 'handle')) else 1)
            if process.poll() is None:
                os.killpg(process.pid, end_by)
            said = process.communicate(timeout=30)[1]
            time.sleep(.2)          # what was on its way there
            size = (d/'T').stat().st_size
            with open(d/'T', 'rb') as f:
                f.seek(max(0, size - 3))
                end = f.read()
            if source == 'T':
                check(end == b'old' and size == 80 << 20, way, 'broken off, its own source', size, end)
            elif end_by == signal.SIGINT:
                check((end != b'old' and size < 80 << 20) if not way.startswith('scp')
                      else b'incomplete' in said, way, 'broken off', size, end, said)

        # Nothing that a server says of a file, or leaves out, costs the source
        # when it is the target. It is long: a short one is read before anything
        # could be taken from it.
        LONG = b''.join(b'%07d\n' % i for i in range(400_000))
        filter_ = tmp/'filter.py'
        filter_.write_text('''import os, struct, subprocess, sys, threading
drop = int(sys.argv[1])
p = subprocess.Popen(sys.argv[2:], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
lie = os.environ.get('SAYS', '')
def up():
    while head := sys.stdin.buffer.read(4):
        data = bytearray(sys.stdin.buffer.read(struct.unpack('>I', head)[0]))
        if lie == 'only emptied' and data[0] == 3:
            at = 9 + struct.unpack('>I', data[5:9])[0]
            if data[at+3] & 18 == 2:    # to write, not emptied: fails for a file that is there
                data[at+3] |= 32
        p.stdin.write(head + data)
        p.stdin.flush()
    p.stdin.close()
threading.Thread(target=up, daemon=True).start()
while head := p.stdout.read(4):
    data = p.stdout.read(struct.unpack('>I', head)[0])
    # A source that has more each time that its end or a size is asked for.
    if os.environ.get('GROWS') and (data[0] == 105 or data[0] == 101 and data[5:9] == b'\\0\\0\\0\\1'):
        with open(os.environ['D'] + '/S', 'ab') as f:
            f.write(b''.join(b'%07d\\n' % (f.tell() // 8 + i) for i in range(63)))
    if data[0] == 105:
        flags, at, kept = struct.unpack('>I', data[5:9])[0], 9, b''
        for flag, size in ((1, 8), (2, 8), (4, 4), (8, 8)):
            if flags & flag:
                if flag == 1 and lie in ('0', 'half'):
                    kept += struct.pack('>Q', 0 if lie == '0' else struct.unpack('>Q', data[at:at+8])[0] // 2)
                elif not drop & flag:
                    kept += data[at:at+size]
                at += size
        data = data[:5] + struct.pack('>I', flags & ~drop & 15) + kept
    os.write(1, struct.pack('>I', len(data)) + data)
''')
        inner = f"'{binary}' --noprofile --norc -c sftp-server"
        SERVERS = {'plain': f'exec {inner}', 'other owners': f'exec unshare -U --map-root-user {inner}'}
        for drop in (0, 1, 2, 4, 8, 15):
            SERVERS[f'without {drop}'] = f"exec '{sys.executable}' '{filter_}' {drop} {inner}"
        if subprocess.run(['unshare', '-U', '--map-root-user', 'true'], capture_output=True).returncode:
            del SERVERS['other owners']
        DIRECT = {'sftp put': 'echo "put $S $D/T"' + BATCH, 'sftp get': 'echo "get $D/$S T"' + BATCH,
                  'sftp copy': 'echo "copy $D/$S $D/T"' + BATCH, 'scp put': COPIES['scp put'],
                  'scp get': COPIES['scp get'], 'scp -3': COPIES['scp -3']}
        for number, (server_, line) in enumerate(SERVERS.items()):
            (tmp/f'serve{number}').write_text(f'#!/bin/sh\n{line}\n')
            (tmp/f'serve{number}').chmod(0o755)

        # A file that grows can also be renamed on the way, as a log is.
        def upon_itself(case):
            number, (server_, way, source, grows) = case
            d = tmp/f'self{number}'/'w'
            d.mkdir(parents=True)
            (d/'T').write_bytes(LONG)
            os.link(d/'T', d/'hard')
            (d/'less').write_bytes(LONG[:1 << 20])
            command = DIRECT.get(way) or COPIES[way]
            if way in DIRECT:
                program = (tmp/f'serve{list(SERVERS).index(server_)}')
                command = command.replace('sftp -F', f"sftp -D '{program}' -F").replace(
                    'scp ', f"scp -D '{program}' ")
            process = start(str(binary), '--noprofile', '--norc', '-c', command, '_', port,
                            account.pw_name, str(tmp), cwd=d, env={'S': source, 'D': str(d)},
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            added = 0
            if grows:
                with open(d/'T', 'ab', buffering=0) as f:
                    while process.poll() is None and added < 4000:
                        f.write(b'%07d\n' % (400_000 + added))
                        added += 1
                        if grows == 'renamed' and added == 40:
                            os.rename(d/source, d/'rotated')
                        time.sleep(.0005)
            said = process.communicate(timeout=60)[1]
            want = LONG + b''.join(b'%07d\n' % (400_000 + i) for i in range(added))
            return process.returncode, (d/'T').read_bytes() == (LONG[:1 << 20] if source == 'less' else want), (
                (d/'T').stat().st_size, len(want), said)

        cases = [(s, way, source, False) for s in SERVERS for way in DIRECT for source in ('T', 'hard', 'less')]
        cases += [('plain', way, 'hard', True) for way in COPIES if not way.startswith('curl') for _ in range(4)]
        cases += [(s, way, 'hard', how) for s, how in (('without 1', True), ('plain', 'renamed'))
                  for way in ('scp get', 'sftp get', 'scp -3', 'scp put', 'sftp put') for _ in range(4)]
        with ThreadPoolExecutor(4) as pool:
            for case, (status, right, more) in zip(cases, pool.map(upon_itself, enumerate(cases))):
                if case[1] == 'sftp copy' and case[0] in ('without 1', 'without 15') and status:
                    right = more[0] == len(LONG)        # refused, and nothing is touched
                    status = 0
                # Renamed before it was opened, it is not found, and that is right.
                check(right and (not status or case[1:3] == ('sftp copy', 'T') or case[3] == 'renamed'),
                      case, status, more)

        # The source changes while it is copied over another file. All that it
        # ever holds is the beginning of LONG, so with status 0 the target has
        # to be that too: no old byte is left behind the new ones.
        RESUME = {'sftp reput': 'echo "reput $S $D/T"' + BATCH, 'sftp reget': 'echo "reget $D/$S T"' + BATCH}
        OVER = {**{way: line for way, line in COPIES.items() if not way.startswith('curl')}, **RESUME,
                'scp -O put': 'scp -O -F "$3/client" "$S" "h:$D/T"', 'scp -O get': 'scp -O -F "$3/client" "h:$D/$S" T'}
        SOURCE = 200_000

        def over_another(case):
            number, (server_, way, size, change) = case
            d = tmp/f'over{number}'/'w'
            d.mkdir(parents=True)
            (d/'S').write_bytes(LONG[:SOURCE])
            (d/'T').write_bytes(LONG[:size] if way in RESUME else (b'old old\n' * (size // 8 + 1))[:size])
            os.utime(d/'T', (1e9, 1e9))     # an older file, and so another one
            command, at = OVER[way], SOURCE
            if server_ != 'plain':
                program = tmp/f'serve{list(SERVERS).index(server_)}'
                command = command.replace('sftp -F', f"sftp -D '{program}' -F").replace('scp ', f"scp -D '{program}' ")
            process = start(str(binary), '--noprofile', '--norc', '-c', command, '_', port, account.pw_name, str(tmp),
                            cwd=d, env={'S': 'S', 'D': str(d), 'GROWS': '1' * (change == 'grows always'),
                                                 'SAYS': change[5:] if change.startswith('says ') else ''}, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            with open(d/'S', 'ab', buffering=0) as f, open(d/'T', 'rb') as target:
                if change == 'grows':
                    while process.poll() is None and at < len(LONG) - 40:
                        at += f.write(LONG[at:at+40])
                elif change not in ('stays', 'grows always') and not change.startswith('says '):
                    while process.poll() is None and size and way not in RESUME and os.pread(target.fileno(), 3, 0) == b'old':
                        pass
                    f.truncate(0 if change == 'is emptied' else SOURCE // 3)
            said = process.communicate(timeout=60)[1]
            got = (d/'T').read_bytes()
            if way in RESUME:       # refused, or what was missing is there
                right = LONG.startswith(got) and len(got) >= (size if process.returncode or change != 'stays' else SOURCE)
            elif process.returncode:
                right = change in ('shrinks', 'is emptied') or b'old data can follow' in said
            else:
                right = LONG.startswith(got) and (change in ('shrinks', 'is emptied') or len(got) >= SOURCE)
            return right, process.returncode, len(got), got.find(b'old'), said[-200:]

        cases = [('plain', way, size, change) for way in OVER for size in (0, 60_000, SOURCE, SOURCE + 4000, 900_000)
                 for change in ('stays', 'grows', 'shrinks', 'is emptied')]
        cases += [(s, way, size, 'grows always') for s in ('without 0', 'without 1', 'without 15')
                  for size in (60_000, SOURCE, SOURCE + 4000, 900_000)
                  for way in ('scp get', 'scp put', 'scp -3', 'sftp get', 'sftp put')]
        # A server that gives sizes that are too small, or takes a file there only when it is emptied.
        cases += [('without 0', way, size, 'says ' + what) for what in ('0', 'half') for size in (60_000, SOURCE, SOURCE * 2, 900_000)
                  for way in ('scp put', 'scp -3', 'sftp put')]
        cases += [('without 0', way, size, 'says only emptied') for size in (0, 60_000, 900_000) for way in ('scp put', 'sftp put')]
        with ThreadPoolExecutor(4) as pool:
            for case, (right, *more) in zip(cases, pool.map(over_another, enumerate(cases))):
                check(right, case, *more)

        def shell(script, *args, to=40, **more):
            script = re.sub(r'\bEXEC\b', way, script)
            return subprocess.run([str(binary), '--noprofile', '--norc', '-c', script, '_', port,
                                   account.pw_name, str(tmp), *map(str, args)],
                                  env=env, capture_output=True, timeout=to, **more)

        def same(what, got, out=None, status=0, err=None):
            check(got.returncode == status and out in (None, got.stdout)
                  and (err is None or err in got.stderr if err else not got.stderr or err is None),
                  way[:12], what, got.returncode, got.stdout[-200:], got.stderr[-300:])

        connect = 'ssh connect --encrypted 127.0.0.1 -p "$1" -l "$2" -i "$3/id" -h h > /dev/null || exit 99; '
        way = ''
        got = shell('ssh master 127.0.0.1 -p "$1" -l "$2" -i "$3/id" -S "$3/m" --persist yes')
        check(got.returncode == 0, 'a master', got.stderr)
        told = shell('ssh -O check -S "$3/m"')
        master = int(re.search(rb'pid=?\s*(\d+)', told.stdout + told.stderr)[1])

        def most(pid):
            return int(re.search(r'VmHWM:\s*(\d+)', Path(f'/proc/{pid}/status').read_text())[1]) // 1024

        for first, way in ((connect, 'ssh exec "$h"'), ('', 'ssh exec -S "$3/m" -o ControlMaster=yes')):
            # While it runs, and to the end of a command that has none.
            runs = start(str(binary), '--noprofile', '--norc', '-c',
                         first + way + " 'echo first; echo other >&2; exec sleep 100'", '_', port,
                         account.pw_name, str(tmp), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for stream, want in (runs.stdout, b'first\n'), (runs.stderr, b'other\n'):
                ready = select.select([stream], [], [], 10)[0]
                check(ready and stream.readline() == want, way[:12], 'while it runs')
            check(runs.poll() is None, 'it runs on')
            runs.kill()
            runs.communicate()

            same('level memory', shell(first + """EXEC 'head -c 300000000 /dev/zero; echo end >&2' > "$3/much"
                 while read -r name size _; do [ "$name" = VmHWM: ] && (( size < 90000 )) && echo level; done < /proc/$$/status; true"""),
                 b'level\n', 0, b'end\n')
            check((tmp/'much').stat().st_size == 300000000, way[:12], 'all of it')
            (tmp/'much').unlink()

            same('a reader that leaves', shell(first + "EXEC yes -R rc | head -1"), b'y\n', 0, b'')
            same('its status', shell(first + "{ EXEC yes -R rc; echo $? $rc >&2; } | head -1"), b'y\n', 0, b'1 255\n')
            same('also without the signal', shell("trap '' PIPE; " + first + "EXEC yes | head -1"), b'y\n', 0, b'')
            for where in '> /dev/full', '-o /dev/full':
                got = shell(first + f'EXEC "cat /dev/zero" -R rc {where}; echo $? $rc >&2')
                same('a full disk ' + where, got, b'', 0, b'No space left on device')
                check(got.stderr.endswith(b'\n1 1\n') and got.stderr.count(b'No space') == 1, got.stderr)
            same('no output', shell(first + 'EXEC "echo x; exit 3" -R rc -i "$3/id.pub" >&-; echo $? $rc >&2'), b'', 0, b'1 3\n')

            same('each to its place', shell(first + """EXEC 'echo out; echo err >&2; exit 4' -o "$3/o" -e "$3/e" -V o -V e -R rc
                 echo "$?,$o,$e,$rc,$(<"$3/o"),$(<"$3/e")" """), b'1,out\n,err\n,4,out,err\n', 0, b'')
            same('both into one file', shell(first + """EXEC 'echo out; sleep .3; echo err >&2' -o "$3/b" -e "$3/b"; cat "$3/b" """),
                 b'out\nerr\n', 0, b'')
            same('into its input', shell(first + """echo old > "$3/f"; EXEC 'cat; echo new' -i "$3/f" -o "$3/f"; cat "$3/f" """),
                 b'old\nnew\n', 0, b'')
            (tmp/'f').write_text('kept')
            got = shell('ssh exec -S "$3/none" -o ControlMaster=yes true -o "$3/f"; ssh exec ssh://bad true -o "$3/f"')
            check((tmp/'f').read_text() == 'kept', 'a file of a command that never ran', got)
            same('a file that cannot be', shell(first + 'EXEC "touch $3/ran" -o "$3/no/file"'), b'', 1, b'No such file')
            check(not (tmp/'ran').exists(), 'it did not run')

            # An answer to what was said so far.
            talks = start(str(binary), '--noprofile', '--norc', '-c', first + way + ' cat -i /dev/stdin', '_', port,
                          account.pw_name, str(tmp), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            for line in b'one\n', b'two\n':
                talks.stdin.write(line)
                talks.stdin.flush()
                check(select.select([talks.stdout], [], [], 10)[0] and talks.stdout.readline() == line, way[:12], 'an answer')
            check(talks.communicate(timeout=20)[0] == b'' and talks.returncode == 0, 'its end')

            # Ctrl-C stops one that has no end, and the next one works.
            pid, terminal = pty.fork()
            if not pid:
                os.execve(str(binary), ['bash', '--noprofile', '--norc', '-i'], {**env, 'PS1': '', 'TERM': 'dumb'})

            def types(line, until):
                heard = b''
                os.write(terminal, line)
                deadline = time.monotonic() + 15
                while until not in heard and time.monotonic() < deadline:
                    if select.select([terminal], [], [], .2)[0]:
                        heard += os.read(terminal, 65536)
                check(until in heard, way[:12], 'at a terminal', line, heard[-300:])

            types(f'set -- {port} {account.pw_name} {tmp}; stty -echo; {first or "true;"} echo rea""dy\n'.encode(), b'ready')
            types(way.encode() + b" 'echo beg''un; exec sleep 100'\n", b'begun')
            types(b'\x03', b'\n')
            types(b'echo status $?\n', b'status 130')
            types(way.encode() + b" 'yes to''o' > /dev/null\n", b'')
            time.sleep(.5)
            types(b'\x03', b'\n')
            types(way.encode() + b" 'echo aft''er'\n", b'after')
            os.write(terminal, b'exit\n')
            os.close(terminal)
            os.waitpid(pid, 0)

        # Files through the master, beside commands and a client that stops.
        way = 'ssh exec -S "$3/m" -o ControlMaster=yes'
        big = os.urandom(3000001)
        (tmp/'big').write_bytes(big)
        (tmp/'none').write_bytes(b'')
        for number in range(3):
            stopped = start(str(binary), '--noprofile', '--norc', '-c', 'ssh sftp -S "$1" ' +
                            ('get /dev/zero /dev/null', 'put /dev/zero /dev/null', 'get /dev/zero /dev/null')[number],
                            '_', str(tmp/'m'), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(.3)
            check(stopped.poll() is None, 'in the middle of a file')
            if number < 2:
                stopped.send_signal(signal.SIGSTOP)
            else:
                stopped.kill()

        def files(number):
            return shell(f"""ssh sftp -S "$3/m" put "$3/big" "$3/there {number}" --mode 640 -V how &&
                ssh sftp -S "$3/m" get "$3/there {number}" "$3/back {number}" && echo "$how" """)

        with ThreadPoolExecutor(4) as pool:
            copies = [pool.submit(files, number) for number in range(8)]
            commands = [pool.submit(shell, 'EXEC "cat; exit 7" -i "$3/big" -o "$3/$4" -R rc; echo $rc', f'c{number}')
                        for number in range(8)]
            for number in range(8):
                same('put and get', copies[number].result(), b'done\n', 0, b'')
                same('beside them', commands[number].result(), b'7\n', 0, b'')
                check((tmp/f'back {number}').read_bytes() == big and (tmp/f'c{number}').read_bytes() == big, 'the same')
                check((tmp/f'there {number}').stat().st_mode & 0o777 == 0o640, 'its mode')
        same('an empty file', shell('ssh sftp -S "$3/m" put "$3/none" "$3/n1" && ssh sftp -S "$3/m" get "$3/n1" "$3/n2"'), b'', 0, b'')
        check((tmp/'n2').read_bytes() == b'', 'empty')
        same('no such file', shell('ssh sftp -S "$3/m" get "$3/not there" "$3/f"'), b'', 1, b'not there: No such file')
        check((tmp/'f').read_text() == 'kept', 'the file here stays')
        same('no such folder', shell('ssh sftp -S "$3/m" put "$3/big" "$3/no/file"'), b'', 1, b'No such file')
        same('a full disk here', shell('ssh sftp -S "$3/m" get "$3/big" /dev/full'), b'', 1, b'No space left')
        same('a full disk there', shell('ssh sftp -S "$3/m" put "$3/big" /dev/full'), b'', 1, b'/dev/full')
        check(most(master) < 90, 'the memory of the master', most(master))

        # The connection breaks in the middle.
        for first, way in ((connect, 'ssh exec "$h"'), ('', 'ssh exec -S "$3/m" -o ControlMaster=yes')):
            late = start(str(binary), '--noprofile', '--norc', '-c',
                         first + way + " 'head -c 900000 /dev/zero; exec sleep 100' 2> /dev/null | { sleep 3; wc -c; }", '_', port,
                         account.pw_name, str(tmp), stdout=subprocess.PIPE)
            time.sleep(1)
            broken = start(str(binary), '--noprofile', '--norc', '-c',
                           first + way + " 'echo here; exec sleep 100' -R rc; echo $? $rc", '_', port,
                           account.pw_name, str(tmp), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            check(broken.stdout.readline() == b'here\n', 'it runs')
            for served in Path(f'/proc/{server.pid}/task/{server.pid}/children').read_text().split():
                os.kill(int(served), signal.SIGKILL)
            out, err = broken.communicate(timeout=20)
            check(out == b'255 255\n' and err, way[:12], 'a broken connection', out, err)
            check(int(late.communicate(timeout=20)[0]) >= 65536, way[:12], 'what had come before')
            if first:           # the master went with it
                got = shell('ssh master 127.0.0.1 -p "$1" -l "$2" -i "$3/id" -S "$3/m" --persist yes')
                check(got.returncode == 0, 'a new master', got.stderr)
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

print(f'ssh-exec: {checks} checks passed')
