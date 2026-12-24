#!/usr/bin/env python3
"""Keys typed into vi on a terminal: the file and the cursor afterwards.

usage: tests/vi-screen.py [BASH]            check the table in vi-screen.json
       tests/vi-screen.py --record          write it anew from vim.tiny

Each case runs twice: with -u NONE -N, and as people start vi, without
options (key "plain" of the table where that ends in another way).
Where vim.tiny is installed, it is asked again, so that the table stays true.
Everything happens in temporary folders, each run with limits.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import fcntl
import json
import os
import pty
import re
import resource
import select
import struct
import sys
import tempfile
import termios
import time

TABLE = Path(__file__).with_suffix('.json')
VIM = '/usr/bin/vim.tiny'
MODES = {'end': ['-u', 'NONE', '-N'], 'plain': []}


def session(argv, text, keys):
    """The file after KEYS, and once more with @ put in at the cursor."""
    with tempfile.TemporaryDirectory(prefix='vi-screen.') as d:
        Path(d, 'f').write_bytes(text)
        pid, fd = pty.fork()
        if not pid:
            os.chdir(d)
            resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 24, 1 << 24))
            resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
            os.execve(argv[0], argv + ['f'], {
                'TERM': 'xterm', 'PATH': '/usr/bin:/bin', 'HOME': d,
                'LC_ALL': 'C.UTF-8', 'SHELL': '/bin/sh'})
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 80, 0, 0))

        def drain(first, idle):
            wait = first
            while select.select([fd], [], [], wait)[0]:
                try:
                    if not os.read(fd, 65536):
                        return False
                except OSError:
                    return False
                wait = idle
            return True

        try:
            alive = drain(5, 0.15)
            # A lone Escape needs a pause, or it begins the code of a key.
            for part in re.split(rb'(?<=\x1b)(?![\[O])', keys + b'\x1b'):
                if part and alive:
                    os.write(fd, part)
                    alive = drain(0.12, 0.05)
            for last in (b':w! out\r', b'i@\x1b', b':w! cursor\r', b':q!\r'):
                if alive:
                    os.write(fd, last)
                    alive = drain(0.12, 0.04)
            end = time.monotonic() + 5
            while alive and time.monotonic() < end:
                alive = drain(0.2, 0.05)
        except OSError:
            pass
        os.close(fd)
        if alive:
            os.kill(pid, 9)
        os.waitpid(pid, 0)
        both = []
        for name in ('out', 'cursor'):
            p = Path(d, name)
            both.append(p.read_bytes().decode('latin-1') if p.exists() else None)
        return both


def ask(argv, table, mode, want):
    """The cases of TABLE that end in another way; a slow computer gets a second try."""
    def one(case):
        text, keys = (x.encode('latin-1') for x in (table['texts'][case['text']], case['keys']))
        got = session(argv, text, keys)
        if want and got != case.get(mode, case['end']):
            got = session(argv, text, keys)
        return got
    with ThreadPoolExecutor(12) as pool:         # they wait most of the time
        return list(pool.map(one, table['cases']))


def main():
    table = json.loads(TABLE.read_text())
    vim = [VIM, '-i', 'NONE', '-n', '--cmd', 'set ttimeout ttimeoutlen=25']
    if sys.argv[1:] == ['--record']:
        for mode, options in MODES.items():
            for case, end in zip(table['cases'], ask(vim + options, table, mode, False)):
                case.pop(mode, None)
                if mode == 'end' or end != case['end']:
                    case[mode] = end
        lines = ',\n'.join('  ' + json.dumps(c) for c in table['cases'])
        TABLE.write_text('{"texts": %s,\n "cases": [\n%s\n ]}\n' % (json.dumps(table['texts'], indent=1), lines))
        return 0
    shell = str(Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash').resolve())
    bad = 0
    who = [('vi', [shell, '--noprofile', '--norc', '-c', 'vi "$@"', 'x'])]
    if os.path.exists(VIM):
        who.append(('vim.tiny', vim))
    for name, argv in who:
        for mode, options in MODES.items():
            for case, end in zip(table['cases'], ask(argv + options, table, mode, True)):
                want = case.get(mode, case['end'])
                if end != want:
                    bad += 1
                    print('FAIL %s: %r on text %d\n  want %r\n  got  %r'
                          % (' '.join([name] + options), case['keys'], case['text'], want, end))
    print('vi-screen: %d cases, %s, %d failures'
          % (len(table['cases']), ' and '.join(n for n, _ in who), bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
