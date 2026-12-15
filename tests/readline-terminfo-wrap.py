#!/usr/bin/env python3
"""r97-a2-001: interactive readline reads the compiled terminfo database.

A static (cross) build links Bash's own lib/termcap, which read only
$TERMCAP and /etc/termcap. On a system with a terminfo database and no
/etc/termcap every terminal looked dumb: readline scrolled a long input
line sideways ("<" and the tail) instead of wrapping it, and C-l did not
clear the screen. The test writes private compiled entries (legacy and
32-bit formats, one with an extended E3 capability) in a temporary
TERMINFO directory and drives `bash -i` on a 40-column pty:

- a capable entry wraps the long line and C-l sends its clear string;
  clear-display sends the extended E3 string;
- an entry without cursor-up, and an unknown TERM, still scroll;
- `set horizontal-scroll-mode on` in INPUTRC still forces scrolling;
- a clear string that starts with '*' reaches the terminal whole (termcap
  tputs would read the '*' as padding).
"""
import fcntl
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time

ROOT = Path(__file__).resolve().parent.parent
BINARY = os.path.realpath(sys.argv[1] if len(sys.argv) > 1 else ROOT/'out/bash')
COLS = 40
LONG = '0123456789' * 7
CLEAR = b'\x1b[H\x1b[2J'
E3 = b'\x1b[3J'
# The marker is computed, so the echoed command line cannot match it.
HSMODE = (b'for m in on off; do [[ $(bind -v) == *"horizontal-scroll-mode $m"* ]]'
          b' && echo "HS-$m-$((6*7))"; done\n')


def compiled_entry(names, flags, numbers, strings, wide=False, extended=None):
    """A term(5) compiled entry: FLAGS/NUMBERS/STRINGS map index -> value."""
    def s16(v):
        return struct.pack('<h', v)
    nflags = max(flags, default=-1) + 1
    nnums = max(numbers, default=-1) + 1
    nstrs = max(strings, default=-1) + 1
    table = b''
    offsets = []
    for i in range(nstrs):
        if i in strings:
            offsets.append(len(table))
            table += strings[i] + b'\0'
        else:
            offsets.append(-1)
    name = names.encode() + b'\0'
    out = struct.pack('<6h', 0o1036 if wide else 0o432, len(name), nflags, nnums, nstrs, len(table))
    out += name + bytes(1 if i in flags else 0 for i in range(nflags))
    if len(out) % 2:
        out += b'\0'
    for i in range(nnums):
        out += struct.pack('<i' if wide else '<h', numbers.get(i, -1))
    out += b''.join(s16(o) for o in offsets) + table
    if extended:
        if len(out) % 2:
            out += b'\0'
        values = b''
        voffs = []
        for _, value in extended:
            voffs.append(len(values))
            values += value + b'\0'
        labels = b''
        loffs = []
        for label, _ in extended:
            loffs.append(len(labels))
            labels += label.encode() + b'\0'
        etable = values + labels
        out += struct.pack('<5h', 0, 0, len(extended), 2 * len(extended), len(etable))
        out += b''.join(s16(o) for o in voffs + loffs) + etable
    return out


# term(5) positions: am=1 xn=4; cols=0 lines=2; cr=2 clear=5 el=6 cub1=14
# cuf1=17 cuu1=19.
CAPABLE = dict(flags={1, 4}, numbers={0: 80, 2: 24},
               strings={2: b'\r', 5: CLEAR, 6: b'\x1b[K', 14: b'\b',
                        17: b'\x1b[C', 19: b'\x1b[A'})
PADDED = dict(CAPABLE, strings={**CAPABLE['strings'], 5: b'*' + CLEAR})
NO_UP = dict(flags={1, 4}, numbers={0: 80, 2: 24},
             strings={2: b'\r', 6: b'\x1b[K', 14: b'\b', 17: b'\x1b[C'})


class Shell:
    def __init__(self, env):
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 10, COLS, 0, 0))

        def attach():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        self.proc = subprocess.Popen([BINARY, '--noprofile', '--norc', '-i'],
                                     stdin=slave, stdout=slave, stderr=slave,
                                     env=env, preexec_fn=attach)
        os.close(slave)
        self.out = bytearray()
        self.wait_for(b'P$ ')

    def read(self, quiet=0.4, limit=5.0):
        end = time.monotonic() + limit
        while time.monotonic() < end:
            ready, _, _ = select.select([self.master], [], [], quiet)
            if not ready:
                return
            try:
                data = os.read(self.master, 4096)
            except OSError:
                return
            if not data:
                return
            self.out += data

    def wait_for(self, token, limit=5.0):
        end = time.monotonic() + limit
        while token not in self.out and time.monotonic() < end:
            self.read(quiet=0.1, limit=0.2)
        if token not in self.out:
            raise RuntimeError(f'no {token!r} in {bytes(self.out)!r}')

    def typed(self, text):
        """Send TEXT, return what the shell drew for it."""
        mark = len(self.out)
        os.write(self.master, text)
        self.read()
        return bytes(self.out[mark:])

    def close(self):
        try:
            os.write(self.master, b'\x15exit\n')
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        os.close(self.master)


def main():
    if not os.access(BINARY, os.X_OK):
        print(f'readline-terminfo-wrap: missing {BINARY}', file=sys.stderr)
        return 1
    passed = failed = 0

    def check(label, ok, detail=b''):
        nonlocal passed, failed
        if ok:
            passed += 1
        else:
            failed += 1
            print(f'FAIL {label}: {detail!r}')

    with tempfile.TemporaryDirectory() as tmp:
        terminfo = Path(tmp)/'terminfo'
        (terminfo/'b').mkdir(parents=True)
        (terminfo/'b/bashos-wrap').write_bytes(
            compiled_entry('bashos-wrap|legacy test terminal', **CAPABLE))
        (terminfo/'b/bashos-wide').write_bytes(
            compiled_entry('bashos-wide|32-bit test terminal', **CAPABLE, wide=True,
                           extended=[('E3', E3)]))
        (terminfo/'b/bashos-pad').write_bytes(
            compiled_entry('bashos-pad|clear string starting with *', **PADDED))
        (terminfo/'b/bashos-noup').write_bytes(
            compiled_entry('bashos-noup|no cursor-up', **NO_UP))
        inputrc = Path(tmp)/'inputrc'
        inputrc.write_text('set horizontal-scroll-mode on\n')
        empty_inputrc = Path(tmp)/'empty-inputrc'
        empty_inputrc.write_text('')

        def env(term, rc=empty_inputrc):
            return {'TERM': term, 'TERMINFO': str(terminfo), 'HOME': '/nonexistent',
                    'PATH': '', 'PS1': 'P$ ', 'LC_ALL': 'C', 'INPUTRC': str(rc)}

        for term in ('bashos-wrap', 'bashos-wide'):
            sh = Shell(env(term))
            try:
                drawn = sh.typed(LONG.encode())
                check(f'{term}: long line wraps', b'<' not in drawn
                      and LONG[:30].encode() in drawn and LONG[-30:].encode() in drawn, drawn)
                drawn = sh.typed(b'\x0c')
                check(f'{term}: C-l sends the clear string', CLEAR in drawn, drawn)
                sh.typed(b'\x15')
                hs = sh.typed(HSMODE)
                check(f'{term}: horizontal-scroll-mode off', b'HS-off-42' in hs, hs)
                if term == 'bashos-wide':
                    sh.typed(b'bind \'"\\C-t": clear-display\'\n')
                    drawn = sh.typed(b'\x14')
                    check('extended E3 for clear-display', E3 in drawn, drawn)
            finally:
                sh.close()

        sh = Shell(env('bashos-pad'))
        try:
            drawn = sh.typed(b'\x0c')
            check('a leading * in the clear string is output', b'*' + CLEAR in drawn, drawn)
        finally:
            sh.close()

        for label, e in (('entry without cursor-up', env('bashos-noup')),
                         ('unknown terminal', env('bashos-no-such-entry')),
                         ('INPUTRC horizontal-scroll-mode on', env('bashos-wrap', inputrc))):
            sh = Shell(e)
            try:
                drawn = sh.typed(LONG.encode())
                check(f'{label}: scrolls sideways', b'<' in drawn, drawn)
                sh.typed(b'\x15')
                hs = sh.typed(HSMODE)
                want = b'HS-on-42' if 'INPUTRC' in label else b'HS-off-42'
                check(f'{label}: bind -v reports the mode', want in hs, hs)
            finally:
                sh.close()

    print(f'readline-terminfo-wrap: {passed} passed, {failed} failed')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
