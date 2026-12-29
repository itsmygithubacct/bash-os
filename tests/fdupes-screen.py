#!/usr/bin/env python3
"""usage: fdupes-screen.py BASH

fdupes -d on a pseudo terminal: marking, selecting and deleting on the screen,
and that no contents get lost: files that changed, links and loops of links.
Each test has a new folder of its own, and nothing is deleted anywhere else.
"""
import fcntl
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BASH = [str(Path(sys.argv[1]).resolve()), '--norc', '--noprofile', '-c', 'fdupes "$@"', 'fdupes']
ENV = {'PATH': '/usr/bin:/bin', 'TERM': 'xterm', 'LC_ALL': 'C.UTF-8', 'TZ': 'UTC'}
UP, DOWN, BACK, TAB, ENTER, ESC, CTRL_C = '\x1b[A', '\x1b[B', '\x7f', '\t', '\r', '\x1b', '\x03'
LEFT, PAGE_UP, PAGE_DOWN, DELETE, F2, F3 = '\x1b[D', '\x1b[5~', '\x1b[6~', '\x1b[3~', '\x1bOQ', '\x1bOR'
KEEP, DROP, SCROLL_DOWN, SCROLL_UP = '\x1b[1;2C', '\x1b[1;2D', '\x1b[1;2B', '\x1b[1;2A'


class Terminal:
    """What is on the screen of fdupes, with the few sequences that it writes."""

    def __init__(self, folder, *args, rows=24, cols=80, **env):
        self.raw = self.rest = b''
        self.modes = {}
        self.y = self.x = 0
        self.fd, tty = pty.openpty()
        self.resize(rows, cols)

        def start():
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        self.proc = subprocess.Popen([*BASH, *args], stdin=tty, stdout=tty, stderr=tty, cwd=folder,
                                     env={**ENV, 'HOME': str(folder), **env}, start_new_session=True, preexec_fn=start)
        os.close(tty)

    def resize(self, rows, cols):
        self.rows, self.cols = rows, cols
        self.cells = [[' '] * cols for _ in range(rows)]
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack('4H', rows, cols, 0, 0))

    def write(self, data):
        self.raw += data
        self.rest += data
        while self.rest:
            if self.rest[0] == 0x1b:
                m = re.match(rb'\x1b\[(\??)([0-9;]*)([A-Za-z])', self.rest)
                if not m:
                    if len(self.rest) > 40:
                        raise AssertionError(f'unknown sequence {self.rest[:40]}')
                    return
                self.rest = self.rest[m.end():]
                self.sequence(m[1] + m[2], [int(i or 0) for i in m[2].split(b';')], m[3])
                continue
            c = self.rest[0]
            size = 1 if c < 0xc0 else 2 if c < 0xe0 else 3 if c < 0xf0 else 4
            if len(self.rest) < size:
                return
            char, self.rest = self.rest[:size].decode('utf-8', 'replace'), self.rest[size:]
            if char == '\r':
                self.x = 0
            elif char == '\n':
                self.y = min(self.y + 1, self.rows - 1)
            elif char >= ' ':
                if self.y < self.rows and self.x < self.cols:
                    self.cells[self.y][self.x] = char
                self.x += 1

    def sequence(self, text, numbers, final):
        if final == b'H':
            self.y, self.x = max((numbers + [1])[0] - 1, 0), (numbers + [1, 1])[1] - 1
        elif final == b'K':
            self.cells[self.y][self.x:] = [' '] * (self.cols - self.x)
        elif final in b'hl':
            self.modes[text] = final == b'h'
        if final == b'J' or text == b'?1049':
            self.cells = [[' '] * self.cols for _ in range(self.rows)]

    def wait(self, pattern=None, seconds=10):
        """The screen once PATTERN is on it and nothing more comes."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if select.select([self.fd], [], [], .12)[0]:
                try:
                    data = os.read(self.fd, 65536)
                except OSError:
                    data = b''
                if not data:
                    break
                self.write(data)
            elif pattern is None or re.search(pattern, self.screen(), re.M):
                return self.screen()
        if pattern and not re.search(pattern, self.screen(), re.M):
            raise AssertionError(f'no {pattern!r} in\n{self.screen()}')
        return self.screen()

    def keys(self, *keys, pattern=None):
        for key in keys:
            os.write(self.fd, key.encode())
            self.wait()
        return self.wait(pattern)

    def command(self, text, pattern=None):
        return self.keys(text + ENTER, pattern=pattern)

    def screen(self):
        return '\n'.join(''.join(row).rstrip() for row in self.cells)

    def marks(self):
        return ''.join(re.findall(r'^ *\d* \[(.)\] ', self.screen(), re.M))

    def names(self):
        return re.findall(r'^ *\d* \[.\] (.*)$', self.screen(), re.M)

    def end(self, *commands):
        """The status, and whether the terminal is as it was."""
        for text in commands:
            os.write(self.fd, (text + ENTER).encode())
            self.wait(seconds=1)
        end = time.monotonic() + 10
        while time.monotonic() < end and self.proc.poll() is None:
            self.wait(seconds=.1)
        if self.proc.poll() is None:
            self.proc.kill()
            raise AssertionError(f'does not end:\n{self.screen()}')
        self.wait(seconds=.1)
        os.close(self.fd)
        return self.proc.returncode, self.modes.get(b'?25') is not False and not self.modes.get(b'?1049')


def same(got, want):
    if got != want:
        raise AssertionError(f'{got!r} is not {want!r}')


def make(d, copies, s=0):
    d.mkdir(exist_ok=True)
    for c in range(copies):
        write(d / f's{s}c{c}', f'contents {s}\n', 10 ** 9 + 10 * s + c)
    return d


def make_sets(folder, count, copies):
    # fdupes visits operands last to first. Give each set its own operand
    # so the key presses address the same files in any directory order.
    return [make(folder / f'd{s}', copies, s) for s in reversed(range(count))]


def write(path, text, when):
    path.write_text(text)
    os.utime(path, (when, when))


def left(*folders):
    return sorted(p.name for d in folders for p in d.iterdir())


def marking(folder):
    dirs = make_sets(folder, 3, 3)
    t = Terminal(folder, '-qd', *(d.name for d in dirs))
    t.wait(r'^Set 1 of 3:$')
    t.wait(r'^\( Preserve files \[1 - 3, all, help\] \):$')
    t.wait(r'^Ready +Set 1 of 3$')
    same(t.names(), [f'd{s}/s{s}c{c}' for s in range(3) for c in range(3)])
    t.keys(KEEP, pattern='1 file marked for preservation')
    t.keys(DROP, pattern='1 file marked for deletion')
    same(t.marks(), '+-       ')
    t.keys(UP, '?')
    same(t.marks(), '+        ')
    t.keys(ENTER, pattern='Set 2 of 3$')
    same(t.marks(), '+--      ')
    t.command('2, 3', '2 files marked for preservation, 1 for deletion +Set 3 of 3$')
    same(t.marks(), '+---++   ')
    t.command('4', r'Index out of range \(1 - 3\)\.')
    t.command('1,x', 'Invalid index')
    t.command('1x', 'Unrecognized command')
    t.command('all', '3 files marked for preservation')
    t.command('rg', 'Reset all files in current group')
    same((t.marks(), len(left(*dirs))), ('+---++   ', 9))
    t.keys(DELETE, pattern=r'Deleted 3 files \(occupying 33 bytes\)\.')
    same(t.names(), ['d2/s2c0', 'd2/s2c1', 'd2/s2c2'])
    survivors = ['s0c0', 's1c1', 's1c2', 's2c0', 's2c1', 's2c2']
    same(left(*dirs), survivors)
    t.command('sel c', 'Matched 3 files in 1 groups')
    t.command('ds', 'Marked 3 files for deletion')
    t.command('prune', 'Deleted 0 files')
    same((t.marks(), left(*dirs)), ('---', survivors))
    t.command('exit', 'There are files marked for deletion. Exit without deleting?')
    t.command('no', 'Preserve files')
    same(t.end('quit', 'yes'), (0, True))


def selecting(folder):
    dirs = make_sets(folder, 5, 4)
    t = Terminal(folder, '-qdt', *(d.name for d in dirs), rows=20)
    t.wait(r'\[ \] \[2001-09-09 01:46\] d0/s0c0$')
    t.command('selb d1/s1', 'Matched 4 files in 1 groups')
    t.command('sele c3', 'Matched 5 files in 5 groups')
    t.command('selm d2/s2c0', 'Matched 1 files in 1 groups')
    t.command('csel', 'Cleared all selections')
    t.command(r'selr s[13]c\d$', 'Matched 8 files in 2 groups')
    t.command('selr (', 'Invalid expression: ')
    t.command('dselr c[012]$', 'Matched 15 files in 5 groups')
    t.command('isel', 'Selected 6 files. Deselected 2 files.')
    t.keys(F3, pattern='Set 2 of 5$')
    t.keys(F3, pattern='Set 4 of 5$')
    t.keys(F2, pattern='Set 2 of 5$')
    t.command('ks', 'Marked 6 files for preservation')
    t.command('rs', 'Unmarked 6 files')
    t.command('ds', 'Marked 6 files for deletion')
    t.command('prune', r'Deleted 6 files .*Set \d of 3$')
    same(left(*dirs), sorted([f's{s}c{c}' for s in (0, 2, 4) for c in range(4)] + ['s1c3', 's3c3']))
    t.command('goto 4', 'Group index out of range')
    t.command('goto x', 'Invalid group index')
    t.command('goto 3', 'Set 3 of 3$')
    t.keys(TAB, BACK, pattern='Set 2 of 3$')
    before = t.command('goto 1', 'Set 1 of 3$')
    if t.keys(SCROLL_DOWN).split('\n')[:9] != before.split('\n')[1:10]:
        raise AssertionError(f'not scrolled:\n{before}\n{t.screen()}')
    same(t.keys(SCROLL_UP), before)
    same((t.keys(PAGE_DOWN) != before, t.keys(PAGE_UP)), (True, before))
    t.keys('abc', LEFT, LEFT, 'X', DELETE, pattern=r'help\] \)= aXc$')
    t.keys(ESC, pattern=r'help\] \):$')
    t.keys(CTRL_C, pattern="Type 'exit' to exit fdupes")
    t.command('help', '^The cursor$')
    t.keys(PAGE_DOWN, pattern='^Deleting$')
    t.keys('x', pattern='Set 1 of 3$')
    for size in (5, 20), (1, 1), (2, 7), (3, 200), (50, 132), (24, 80):
        t.resize(*size)
        t.keys(DOWN, DOWN, KEEP, UP, 'x', ESC, PAGE_DOWN, PAGE_UP)
    t.wait(r'^Set \d of 3:$')
    same(t.end('exit', 'yes'), (0, True))


def changed(folder):
    """Files that are not what was compared stay, and so does the last copy."""
    d = make(folder / 'd', 3)
    t = Terminal(folder, '-qd', 'd')
    t.wait('Set 1 of 1:')
    write(d / 's0c1', 'something new\n', 10 ** 9 + 1)
    t.command('1')
    t.keys(DELETE, pattern='Deleted 1 files .* 1 failed: File contents changed')
    same((left(d), t.marks()), (['s0c0', 's0c1'], '+!'))
    same(t.end('exit', 'yes'), (0, True))

    make(d, 3)
    t = Terminal(folder, '-qd', 'd')
    t.wait('Set 1 of 1:')
    write(d / 's0c0', 'something new\n', 10 ** 9)
    t.command('1')
    t.keys(DELETE, pattern='Deleted 0 files .* 2 failed: No copy would be left')
    same(len(left(d)), 3)
    t.end('exit', 'yes')

    make(d, 3)
    t = Terminal(folder, '-qdPD', 'd')
    t.wait(r'\[1 - 3, all, quit\]')
    write(d / 's0c1', 'contents 1\n', 10 ** 9 + 1)
    t.keys('1\n', pattern=r'\[!\] d/s0c1 -- unable to delete file: File contents changed during processing!')
    same(t.end(), (0, True))
    same(left(d), ['s0c0', 's0c1'])


def names(folder):
    """Nothing in a name steers the terminal, and the log tells what was done."""
    d = folder / 'd'
    d.mkdir()
    for i, name in enumerate(('é\x1b[31m\n', 'long' * 40, b'\xff'.decode('utf-8', 'surrogateescape'))):
        write(d / name, 'same\n', 10 ** 9 + i)
    t = Terminal(folder, '-qd', '-l', 'log', 'd', cols=40)
    screen = t.wait('Set 1 of 1:')
    same((r'd/é^[[31m\n' in screen, r'd/\377' in screen, 'long' * 40 in screen.replace('\n', ''), b'\x1b[31m' in t.raw),
         (True, True, True, False))
    t.command('3')
    t.keys(DELETE, pattern='Deleted 2 files .*Finished$')
    same(t.end('exit'), (0, True))
    log = (folder / 'log').read_bytes()
    same((log.count(b'deleted '), log.count(b'   left ')), (2, 1))


def plain(folder):
    d = make(folder / 'd', 2)
    t = Terminal(folder, '-qd', 'd', TERM='dumb')
    t.wait(r'\[1 - 2, all, quit\]')
    t.keys('1\n')
    same((t.end(), left(d), b'?1049' in t.raw), ((0, True), ['s0c0'], False))


def links(folder):
    """The file goes only if a copy stays that is not a link to it; a folder that
    contains a link to itself is read once."""
    d = folder / 'd'
    d.mkdir()
    (d / 'link').symlink_to('file')
    write(d / 'file', 'same\n', 10 ** 9)
    (d / 'loop').symlink_to('.')

    def fdupes(*args):
        p = subprocess.run([*BASH, *args], stdin=subprocess.DEVNULL, capture_output=True, cwd=folder, env=ENV, timeout=20)
        return p.stdout.decode()

    same(sorted(fdupes('-qrsH', 'd').split()), ['d/file', 'd/link'])
    fdupes('-qrsHdN', 'd')
    same((d / 'file').read_text(), 'same\n')
    for i in range(3):
        (d / f'hard{i}').hardlink_to(d / 'file')
    fdupes('-qHdN', 'd')
    same(len([n for n in left(d) if n not in ('link', 'loop')]), 1)


def run(test):
    with tempfile.TemporaryDirectory(prefix='fdupes-screen-') as folder:
        try:
            test(Path(folder).resolve())
        except Exception:
            return f'FAIL {test.__name__}\n{traceback.format_exc()}'
    return None


if __name__ == '__main__':
    tests = [marking, selecting, changed, names, plain, links]
    with ThreadPoolExecutor(len(tests)) as pool:
        failures = [r for r in pool.map(run, tests) if r]
    print(*failures, sep='\n', end='\n' if failures else '')
    print(f'fdupes-screen: {len(tests) - len(failures)} passed, {len(failures)} failed')
    raise SystemExit(bool(failures))
