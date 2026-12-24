#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""vi on a terminal and the user's file: starting as people do, without
options, ^C while a command runs, a file that somebody else has changed,
the next file, and what owner, mode, links and attributes become.

usage: tests/vi-files.py [BASH]
Where vim.tiny is installed, it is asked too, but for what is marked OURS."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import fcntl
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

VIM = '/usr/bin/vim.tiny'
T = 'aa bb\nbb\ncc\n'
OUT = ':w! out\r:q!\r'
OTHER = ('sh', 'echo other > f; touch -d 2030-01-01 f')
IN = '  aa bb\n  dd\n'
OURS = 'ours'


def lines(text):
    return {'f': text}


# name, arguments, files before, steps, files afterwards
CASES = [
    ('two lines', ['f'], lines(T), ['x', ':wq\r'], lines(T[1:])),
    ('empty file', ['f'], lines(''), ['iq\x1b', 'ZZ'], lines('q\n')),
    ('new file', ['f'], {}, ['iq\x1b', 'ZZ'], lines('q\n')),
    ('fits after a while', ['f'], lines('l\n' * 100), ['x', '90dd', ':wq\r'], lines('l\n' * 10)),
    ('pages', ['f'], lines('l\n' * 100), ['\x06x\x06x\x02xGx', ':w\r', ':q!\r'], None),
    ('ruler later', ['-u', 'NONE', 'f'], lines(T), ['x', ':set ruler\r', ':wq\r'], lines(T[1:])),
    ('first column', ['f'], lines(IN), ['x', ':wq\r'], lines('  a bb\n  dd\n')),
    (': at the prompt', ['f'], lines(T), ['x', ':w !cat >/dev/null\r', ':wq\r'], lines(T[1:])),
    ('x at the prompt', ['f'], lines(T), [':!true\r', 'x', ':!false\r', ' x', ':!true\r', '\rx', ':wq\r'], None),
    ('^C in :!', ['f'], lines(T), ['x', ':!sleep 30\r', .5, '\x03', '\r', OUT], {'f': T, 'out': T[1:]}),
    ('^C in :w !', ['f'], lines(T), ['x', ':w !sleep 30\r', .5, '\x03', '\r', OUT], {'f': T, 'out': T[1:]}),
    ('^C in :r !', ['f'], lines(T), ['x', ':r !echo q; sleep 30; echo z\r', .5, '\x03', '\r', OUT],
     {'f': T, 'out': 'a bb\nq\nbb\ncc\n'}),
    ('^C in !!', ['f'], lines(T), ['x', '!!echo q; sleep 30; echo z\r', .5, '\x03', '\r', OUT],
     {'f': T, 'out': 'q\nbb\ncc\n'}),
    ('^D in :r !cat', ['f'], lines(T), ['x', ':r !cat\r', .5, 'hallo\r', '\x04', '\r', OUT],
     {'f': T, 'out': 'a bb\nhallo\nbb\ncc\n'}),
    ('trap INT', ['f'], lines(T), ['x', ':!trap "echo hit >t" INT; sleep 1; :\r', .5, '\x03', 1, '\r', OUT],
     {'f': T, 'out': T[1:], 't': 'hit\n'}),
    ('kill -INT', ['f'], lines(T), ['x', signal.SIGINT, OUT], {'f': T, 'out': T[1:]}, OURS),
    ('changed, :w n', ['f'], lines(T), ['x', OTHER, ':w\r', 'n', OUT], {'f': 'other\n', 'out': T[1:]}),
    ('changed, :w y', ['f'], lines(T), ['x', OTHER, ':w\r', 'y', ':q\r'], lines(T[1:])),
    ('changed, ZZ n', ['f'], lines(T), ['x', OTHER, 'ZZ', 'n', OUT], {'f': 'other\n', 'out': T[1:]}),
    ('changed, :wq n', ['f'], lines(T), ['x', OTHER, ':wq\r', 'n', OUT], {'f': 'other\n', 'out': T[1:]}),
    ('changed, :wa n', ['f'], lines(T), ['x', OTHER, ':wa\r', 'n', OUT], {'f': 'other\n', 'out': T[1:]}),
    ('changed, :w!', ['f'], lines(T), ['x', OTHER, ':w!\r', ':q\r'], lines(T[1:]), OURS),
    ('only the time', ['f'], lines(T), ['x', ('sh', 'touch -d 2030-01-01 f'), ':wq\r'], lines(T[1:]), OURS),
    ('twice', ['f'], lines(T), ['x', ':w\r', 'x', ':w\r', ':q\r'], lines(T[2:])),
    ('appended, then written', ['f'], lines(T), ['x', ':w >>f\r', ':w\r', ':q\r'], lines(T[1:])),
    ('it came up', ['f'], {}, ['ia\x1b', ('sh', 'echo other >f'), ':w\r', OUT], {'f': 'other\n', 'out': 'a\n'}),
    ('saveas', ['f'], lines(T), ['x', ':saveas g\r', 'x', ('sh', 'echo o >>g; touch -d 2030-01-01 g'), ':w\r', 'n', OUT],
     {'f': T, 'g': T[1:] + 'o\n', 'out': T[2:]}),
    ('next', ['f', 'g'], {'f': IN, 'g': ' g1\n g2\n'}, [':n\rx', ':wq\r'], {'f': IN, 'g': ' 1\n g2\n'}),
    ('next, back', ['f', 'g'], {'f': IN, 'g': ' g1\n g2\n'}, ['j:n\r', ':N\rx', ':w\r', ':qa!\r'], {'f': '  aa bb\n  d\n', 'g': ' g1\n g2\n'}),
]


def session(argv, args, files, steps):
    with tempfile.TemporaryDirectory(prefix='vi-files.', dir=os.environ.get('VI_FILES_DIR')) as d:
        for name, text in files.items():
            Path(d, name).write_text(text)
        pid, fd = pty.fork()
        if not pid:
            os.chdir(d)
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 80, 0, 0))
            os.execve(argv[0], argv + args, {
                'TERM': 'xterm', 'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent',
                'LC_ALL': 'C.UTF-8', 'SHELL': '/bin/sh'})

        def drain(wait, idle=.12):
            while select.select([fd], [], [], wait)[0]:
                try:
                    if not os.read(fd, 65536):
                        return
                except OSError:
                    return
                wait = idle
        drain(5)
        try:
            for s in steps:
                if isinstance(s, str):
                    os.write(fd, s.encode())
                    drain(.3)
                elif isinstance(s, signal.Signals):
                    os.kill(pid, s)
                    drain(.2)
                elif isinstance(s, tuple):
                    subprocess.run(s[1], shell=True, cwd=d, check=True)
                else:
                    time.sleep(s)
        except OSError:
            pass
        end = time.monotonic() + 10
        status = None
        while status is None and time.monotonic() < end:
            drain(.05)
            got, how = os.waitpid(pid, os.WNOHANG)
            if got:
                status = os.waitstatus_to_exitcode(how)
        if status is None:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
            status = 'did not end'
        os.close(fd)
        return status, {p.name: p.read_text() for p in Path(d).iterdir() if not p.name.startswith('.')}


def attributes(shell):
    """Owner's bits, links and extended attributes after :w and :w!."""
    bad = 0
    with tempfile.TemporaryDirectory(prefix='vi-files.', dir=os.environ.get('VI_FILES_DIR')) as d:
        def one(name, make, how, want, links=1, text='z\n'):
            nonlocal bad
            w = Path(d, name)
            w.mkdir()
            f = w / 'f'
            f.write_text('a\n')
            make(w)
            subprocess.run([shell, '--noprofile', '--norc', '-c', 'ex -s -u NONE -N f'], cwd=w,
                           input='set backupskip=\n%s/a/z/\n' + how + '\nq!\n', text=True, env={'HOME': '/nonexistent', 'PATH': '/usr/bin:/bin'},
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
            os.chmod(w, 0o755)
            s = os.stat(f)
            mode = s.st_mode & 0o7777
            os.chmod(f, 0o600)
            got = (mode, s.st_nlink, f.read_text(), sorted(p.name for p in w.iterdir() if p.name not in 'fg'))
            if got != (want, links, text, []):
                bad += 1
                print(f'FAIL {name}: {got}')
        one('plain', lambda w: os.chmod(w / 'f', 0o751), 'w', 0o751)
        one('set-id', lambda w: os.chmod(w / 'f', 0o4755), 'w', 0o4755)
        one('hard', lambda w: (os.chmod(w / 'f', 0o644), os.link(w / 'f', w / 'g')), 'w', 0o644, 2)
        one('symlink', lambda w: (os.rename(w / 'f', w / 'g'), os.symlink('g', w / 'f'), os.chmod(w / 'g', 0o640)), 'w', 0o640)
        if os.geteuid():
            one('read-only', lambda w: os.chmod(w / 'f', 0o444), 'w', 0o444, text='a\n')
            one('read-only!', lambda w: os.chmod(w / 'f', 0o444), 'w!', 0o444)
            one('folder', lambda w: (os.chmod(w / 'f', 0o644), os.chmod(w, 0o555)), 'w', 0o644, text='a\n')
            one('folder!', lambda w: (os.chmod(w / 'f', 0o644), os.chmod(w, 0o555)), 'w!', 0o644)
    return bad


def main():
    shell = str(Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash').resolve())
    who = [('vi', [shell, '--noprofile', '--norc', '-c', 'vi "$@"', 'x'])]
    if os.path.exists(VIM):
        who.append(('vim.tiny', [VIM, '-n', '-i', 'NONE']))
    bad = attributes(shell)
    with ThreadPoolExecutor(4) as pool:
        jobs = [(name, c, pool.submit(session, argv, *c[1:4])) for name, argv in who for c in CASES
                if name == 'vi' or len(c) == 5]
        same = {}               # where no text is given, it is the other's
        for name, c, job in jobs:
            status, files = job.result()
            if c[4] is None:
                same.setdefault(c[0], []).append(files)
            elif (status, files) != (0, c[4]):
                bad += 1
                print(f'FAIL {name}: {c[0]}: {status} {files!r}\n  want {c[4]!r}')
    for name, all_ in same.items():
        if any(f != all_[0] for f in all_):
            bad += 1
            print(f'FAIL {name}: {all_!r}')
    print(f'vi-files: {len(jobs)} sessions, {bad} failures')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
