#!/usr/bin/env python3
"""usage: ncdu-browser.py BASH

The browser of ncdu on a pseudo terminal: moving, sorting, columns, windows,
deleting, reading again, the shell, saved scans, and what it must not do with
names and links that point out of the tree. Each test has a new folder of its
own, and nothing is deleted anywhere else.
"""
import fcntl
import json
import os
import pty
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
import traceback
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BASH = str(Path(sys.argv[1]).resolve())
ENV = {'PATH': '/usr/bin:/bin', 'TERM': 'xterm', 'INPUTRC': '/dev/null', 'LC_ALL': 'C.UTF-8', 'PS1': 'P> '}
UP, DOWN, RIGHT, LEFT = '\x1b[A', '\x1b[B', '\x1b[C', '\x1b[D'
HOME, END, ESC, ENTER, CTRL_C, CTRL_Z = '\x1b[H', '\x1b[F', '\x1b', '\r', '\x03', '\x1a'


class Terminal:
    """What is on the screen of a program, with the few sequences that ncdu writes."""

    def __init__(self, folder, *args, prompt=False, rows=24, cols=80, **env):
        self.raw = self.rest = b''
        self.modes = {}
        self.status = None
        self.y = self.x = 0
        self.fd, tty = pty.openpty()
        self.resize(rows, cols)
        command = [BASH, '--norc', '--noprofile']
        command += ['-i'] if prompt else ['-c', 'ncdu --ignore-config "$@"', 'ncdu', *args]

        def start():
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        self.proc = subprocess.Popen(command, stdin=tty, stdout=tty, stderr=tty, cwd=folder,
                                     env={**ENV, 'HOME': str(folder), **env}, start_new_session=True, preexec_fn=start)
        os.close(tty)

    def resize(self, rows, cols):
        self.rows, self.cols = rows, cols
        self.clear()
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack('4H', rows, cols, 0, 0))

    def clear(self):
        self.cells = [[' '] * self.cols for _ in range(self.rows)]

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
                wide = unicodedata.east_asian_width(char) in 'WF'
                if self.y < self.rows and self.x < self.cols:
                    self.cells[self.y][self.x:self.x + 1 + wide] = [char, ''][:1 + wide]
                self.x += 1 + wide

    def sequence(self, text, numbers, final):
        if final == b'H':
            self.y, self.x = (numbers + [1])[0] - 1, (numbers + [1, 1])[1] - 1
            self.y = max(self.y, 0)
        elif final == b'J':
            self.clear()
        elif final == b'K':
            self.cells[self.y][self.x:] = [' '] * (self.cols - self.x)
        elif final in b'hl':
            self.modes[text] = final == b'h'
            if text == b'?1049':
                self.clear()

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

    def screen(self):
        return '\n'.join(''.join(row).rstrip() for row in self.cells)

    def list(self):
        return [m[2] for m in re.finditer(r'^.(.) *\d+\.\d .*?\] +(.*)$', self.screen(), re.M)]

    def selected(self):
        return [m[1] for m in re.finditer(r'^.> *\d+\.\d .*?\] +(.*)$', self.screen(), re.M)]

    def select(self, name):
        self.keys(HOME)
        for _ in self.list():
            if self.selected() == [name]:
                return
            self.keys(DOWN)
        raise AssertionError(f'no {name} in {self.list()}')

    def quit(self, *keys):
        """The status, and whether the screen is as it was."""
        for key in keys:
            os.write(self.fd, key.encode())
        end = time.monotonic() + 10
        while time.monotonic() < end and self.proc.poll() is None:
            self.wait(seconds=.1)
        if self.proc.poll() is None:
            self.proc.kill()
            raise AssertionError(f'does not end:\n{self.screen()}')
        self.wait(seconds=.1)
        os.close(self.fd)
        return self.proc.returncode, self.modes.get(b'?25') is True and self.modes.get(b'?1049') is False


def same(got, want):
    if got != want:
        raise AssertionError(f'{got!r} is not {want!r}')


def has(text, *patterns):
    for pattern in patterns:
        if not re.search(pattern, text, re.M):
            raise AssertionError(f'no {pattern!r} in\n{text}')


def make(folder):
    tree = folder / 'tree'
    (tree / 'adir/deep').mkdir(parents=True)
    (tree / 'empty').mkdir()
    for name, size in {'big': 300000, 'file9': 9000, 'file10': 5000, '.hidden': 100, 'adir/x': 400000, 'adir/y': 50000,
                       'adir/deep/z': 20000, '文字é': 1000, 'bad\udcff\x07\n': 10, 'n' * 200: 20}.items():
        (tree / name).write_bytes(b'x' * size)
    os.link(tree / 'file9', tree / 'adir/other link')
    (tree / 'link').symlink_to('nowhere')
    (folder / 'outside').mkdir()
    (folder / 'outside/keep').write_text('')
    return tree


def moving(folder):
    make(folder)
    t = Terminal(folder, 'tree')
    has(t.wait('Items'), r'\A ncdu +/.*/tree +\? help$', r'^H .*file9$', r'^@ .*link$', r'^e .*empty/$', r'\[#{11}\] adir/$',
        r'文字é$', r'bad\ufffd\^G\^J$', r'n{20,}\.\.\.n{20,}$', r'\*Total disk usage: .* KiB   Apparent size: .* KiB   Items: 15\Z')
    same(b'\x07' in t.raw, False)
    same(t.list()[:4], ['adir/', 'big', 'file9', 'file10'])
    same(t.selected(), ['adir/'])
    t.keys(DOWN, 'j')
    same(t.selected(), ['file9'])
    t.keys('k')
    same(t.selected(), ['big'])
    t.keys(END)
    same(t.selected(), t.list()[-1:])
    has(t.keys(HOME, RIGHT), r'\A ncdu +/.*/tree/adir ')
    same((t.selected(), set(t.list())), (['x'], {'x', 'y', 'deep/', 'other link'}))
    t.keys(DOWN, DOWN, ENTER)
    same(t.list(), ['z'])
    t.keys('h')
    same(t.selected(), ['deep/'])
    t.keys('<', LEFT)
    same(t.selected(), ['adir/'])
    for rows, cols in (5, 20), (1, 1), (2, 7), (3, 200), (50, 132), (24, 80):
        t.resize(rows, cols)
        t.keys('i', '?', '2', '3', 'q', 'i', 'i')
    same(t.selected(), ['adir/'])
    same(t.quit('q'), (0, True))


def columns(folder):
    make(folder)
    t = Terminal(folder, 'tree')
    t.wait('Items')
    t.keys('n')
    names = t.list()
    same((names[0], names.index('file9') < names.index('file10')), ('.hidden', True))
    t.keys('n')
    same(t.list(), names[::-1])
    t.keys('t')
    same(t.list()[:2], ['empty/', 'adir/'])
    t.keys('t', 'C')
    same(t.list()[0], 'adir/')
    t.keys('s')
    same(t.list()[:2], ['adir/', 'big'])
    has(t.keys('a'), r'\A.*\[apparent\]', r'^ Total disk usage.*\*Apparent size')
    has(t.keys('a', 'c'), r'\] +5 adir/$')
    has(t.keys('c', 'g'), r'\[ ?\d+\.\d%\] adir/$')
    has(t.keys('g'), r'\[ ?\d+\.\d% #{11}\] adir/$')
    t.keys('g', 'g', 'e')
    same(('.hidden' in t.list(), 'big' in t.list()), (False, True))
    has(t.keys('e', 'M'), 'option -e')
    t.keys(' ')
    t.select('adir/')
    has(t.keys('i'), 'Item info', 'Name: adir ', 'Type: Directory', 'Items: 5 ')
    t.keys('q')
    t.select('file9')
    has(t.keys('i'), 'Links: 2, 2 of them here', '2:Links')
    has(t.keys('2'), '/tree/adir/other link')
    has(t.keys(ESC, '?'), 'ncdu help', 'Move cursor up')
    has(t.keys('2'), 'Excluded from the statistics')
    has(t.keys('3'), 'Yorhel')
    same(t.quit('q', ESC), (0, True))

    t = Terminal(folder, '-e', '--show-mtime', '--show-itemcount', '--graph-style=eighth-block', '--si', '--sort', 'name-desc',
                 '--color=dark-bg', '--confirm-quit', 'tree')
    has(t.wait('Items'), r' kB .*█.*\] +5 +\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [-+]\d{4} adir/$')
    t.keys('?', 'q')
    has(t.keys('i'), 'Mode: ', r'UID: \d', 'Last modified: ')
    has(t.keys('i', 'q'), 'Really quit')
    t.keys('n')
    same(t.quit('q', 'y'), (0, True))


def deleting(folder):
    tree = make(folder)
    t = Terminal(folder, '--sort', 'name', 'tree')
    t.wait('Items')
    t.select('big')
    has(t.keys('d'), 'Are you sure you want to delete "big"\\?')
    t.keys(ENTER)
    same((tree / 'big').exists(), True)
    has(t.keys('d', LEFT, ENTER), r'Items: 14\Z')
    same(((tree / 'big').exists(), t.selected()), (False, ['empty/']))

    # The scan saw a directory where there is a link to another one now, and a
    # file came: both stay, and so does what the link leads to.
    shutil.rmtree(tree / 'adir/deep')
    (tree / 'adir/deep').symlink_to(folder / 'outside')
    (tree / 'adir/new').write_text('')
    t.select('adir/')
    has(t.keys('d'), 'and all of its contents\\?')
    has(t.keys(LEFT, ENTER), "Can't delete .*/adir/deep:")
    t.keys(RIGHT, ENTER)
    same((sorted(os.listdir(tree / 'adir')), os.listdir(folder / 'outside')), (['deep', 'new'], ['keep']))
    t.keys('r', RIGHT)
    same(sorted(t.list()), ['deep', 'new'])
    (tree / 'adir/new').unlink()
    (tree / 'adir/newer').write_text('')
    t.keys('r')
    same(sorted(t.list()), ['deep', 'newer'])
    (tree / 'adir/newest').write_text('')
    t.keys('h')
    same(t.selected(), ['adir/'])
    has(t.keys('d', LEFT, ENTER), "Can't delete .*/adir:")
    t.keys(ENTER)
    same(os.listdir(tree / 'adir'), ['newest'])
    same(t.quit('q'), (0, True))

    t = Terminal(folder, '-r', 'tree')
    has(t.wait('Items'), r'\A.*\[read-only\]')
    has(t.keys('d'), 'Deletion feature disabled')
    same(t.quit(' ', 'q'), (0, True))


def saved(folder):
    tree = make(folder)
    subprocess.run([BASH, '--norc', '-c', 'ncdu --ignore-config -o s.json tree'], cwd=folder, env=ENV, check=True)
    t = Terminal(folder, '-f', 's.json')
    has(t.wait('Items'), r'\A.*\[imported\]', r'Items: 15\Z')
    has(t.keys('d'), 'Deletion feature disabled')
    has(t.keys(' ', 'r'), 'refresh feature disabled')
    has(t.keys(' ', 'b'), 'Shell feature disabled')
    same(t.quit(' ', 'q'), (0, True))

    # Names that lead out of the tree.
    scan = [1, 0, {}, [{'name': str(tree)}, [{'name': '..'}, {'name': 'big', 'dsize': 1}], {'name': '../outside/keep', 'dsize': 5}]]
    (folder / 'evil.json').write_text(json.dumps(scan))
    t = Terminal(folder, '-f', 'evil.json', '--enable-delete', '--no-confirm-delete', '--enable-shell')
    t.wait('Items')
    has(t.keys('d'), "Can't delete")
    t.keys(ENTER)
    t.select('../')
    has(t.keys('d'), "Can't delete")
    has(t.keys(ENTER, RIGHT, 'b'), "Can't change directory")
    same(t.quit(' ', 'q'), (0, True))
    same(((folder / 'outside/keep').exists(), (tree / 'big').exists()), (True, True))

    # An error is on the terminal and not on the screen that is gone.
    (folder / 'cut.json').write_text('[1,0,{},[{"name":"/x"},{"name":')
    t = Terminal(folder, '-f', 'cut.json')
    same(t.quit(), (1, True))
    has(t.screen(), 'cut.json: line 1 byte')


def shells(folder):
    tree = make(folder)
    script = folder / 'shell.sh'
    script.write_text('#!/bin/sh\necho "in $PWD level $NCDU_LEVEL"\nread x\n: > made\nexit 3\n')
    script.chmod(0o755)
    t = Terminal(folder, 'tree', NCDU_SHELL=str(script))
    t.wait('Items')
    t.keys(RIGHT)
    has(t.keys('b', pattern='level 1'), rf'^in {re.escape(str(tree))}/adir level 1$')
    same(t.modes[b'?1049'], False)
    t.keys('\r', pattern='Items')
    same((t.selected(), (tree / 'adir/made').exists()), (['x'], True))
    t.keys('r')
    same('made' in t.list(), True)
    same(t.quit('q'), (0, True))

    t = Terminal(folder, 'tree', NCDU_SHELL=str(script), NCDU_LEVEL='4')
    t.wait('Items')
    has(t.keys('b', pattern='level 5'), rf'^in {re.escape(str(tree))} level 5$')
    t.keys('\r', pattern='Items')
    same(t.quit('q'), (0, True))

    t = Terminal(folder, prompt=True)
    t.wait('^P>$')
    t.keys('ncdu --ignore-config tree\r', pattern='Items')
    t.keys(CTRL_Z, pattern='Stopped')
    t.keys('fg\r', pattern='Items')
    same(t.selected(), ['adir/'])
    t.keys('q', pattern='^P>$')
    has(t.keys('echo "=$?= $PWD"\r', pattern='=0='), f'=0= {folder}$')
    t.keys("ncdu --ignore-config -o - tree | ncdu --ignore-config -f -\r", pattern='imported')
    t.keys('q', pattern='^P>$')
    t.keys('ncdu --ignore-config tree\r', pattern='Items')
    t.keys(CTRL_C, pattern='^P>$')
    t.keys('echo "=$((40+2))="\r', pattern='=42=')
    t.quit('exit\r')

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        t = Terminal(folder, 'tree')
        t.wait('Items')
        master = os.dup(t.fd)
        try:
            os.kill(t.proc.pid, sig)
            same(t.quit(), (-sig, True))
            flags = termios.ECHO | termios.ICANON | termios.ISIG
            same(termios.tcgetattr(master)[3] & flags, flags)
        finally:
            os.close(master)


def run(test):
    with tempfile.TemporaryDirectory(prefix='ncdu-browser-') as folder:
        try:
            test(Path(folder).resolve())
        except Exception:
            return f'FAIL {test.__name__}\n{traceback.format_exc()}'
    return None


if __name__ == '__main__':
    tests = [moving, columns, deleting, saved, shells]
    with ThreadPoolExecutor(len(tests)) as pool:
        failures = [r for r in pool.map(run, tests) if r]
    print(*failures, sep='\n', end='\n' if failures else '')
    print(f'ncdu-browser: {len(tests) - len(failures)} passed, {len(failures)} failed')
    raise SystemExit(bool(failures))
