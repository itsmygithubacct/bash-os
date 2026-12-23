#!/usr/bin/env python3
"""usage: mail-read.py BASH

Reading a mailbox with mail on a pseudo terminal, and what happens to the
mailbox: no message may be lost, whatever else is done to the file meanwhile.
All mailboxes are files of this test in new folders, and no letter is sent.
"""
import fcntl
import os
import pty
import random
import re
import select
import signal
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BASH = str(Path(sys.argv[1]).resolve())


def letter(n, extra='', body='text'):
    return f'From u{n}@x.example Mon Dec 21 10:00:00 2026\nSubject: s{n}\n{extra}\n{body}\nid{n}\n\n'


def env(folder):
    return {'PATH': '/usr/bin:/bin', 'HOME': str(folder), 'MAIL': str(folder / 'box'), 'USER': 'user',
            'TERM': 'dumb', 'LC_ALL': 'C', 'PS1': 'P> ', 'MAILRC': str(folder / 'rc')}


def ids(*files):
    return sorted(i for f in files if f.exists() for i in re.findall(r'^id(\d+)$', f.read_text(), re.M))


def run(folder, commands, *args, timeout=20):
    return subprocess.run([BASH, '--norc', '-c', 'mail "$@"', 'x', *args], input='\n'.join(commands) + '\n',
                          capture_output=True, text=True, timeout=timeout, env=env(folder), cwd=folder)


class Terminal:
    def __init__(self, folder):
        self.pid, self.fd = pty.fork()
        if not self.pid:
            os.chdir(folder)
            os.execve(BASH, [BASH, '--norc', '--noediting', '-i'], env(folder))
        self.wait('P> ')

    def wait(self, text, seconds=20):
        out, end = '', time.time() + seconds
        while text not in out:
            left = end - time.time()
            if left <= 0 or not select.select([self.fd], [], [], left)[0]:
                raise AssertionError(f'no {text!r} in {out!r}')
            out += os.read(self.fd, 65536).decode(errors='replace')
        return out

    def send(self, keys, text):
        os.write(self.fd, keys.encode())
        return self.wait(text)

    def close(self):
        os.close(self.fd)
        os.kill(self.pid, signal.SIGKILL)
        os.waitpid(self.pid, 0)


def prompt(folder):
    (folder / 'box').write_text(letter(1) + letter(2) + letter(3))
    t = Terminal(folder)
    try:
        assert 'N  3 u3@x.example' in t.send('mail\n', '& ')
        assert 'Interrupt' in t.send('\x03', '& ')
        assert 'id2' in t.send('p 2\n', '& ')
        assert 'Stopped' in t.send('\x1a', 'P> ')
        t.send('fg\n', 'mail')
        assert 'id3' in t.send('\nn\n', 'id3')
        t.send('d 1\n', '& ')
        # a letter that is given up leads back to the prompt
        t.send('mail nobody\n', 'Subject: ')
        t.send('none\n', 'none')
        # ~p shows that the program has the text: ^C drops what it has not read
        t.send('some words\n~p\n', '(continue)')
        t.send('\x03', 'kill')
        t.send('\x03', '& ')
        assert 'some words' in (folder / 'dead.letter').read_text()
        assert 'Saved 2 messages' in t.send('q\n', 'P> ')
    finally:
        t.close()
    assert ids(folder / 'box') == [] and ids(folder / 'mbox') == ['2', '3']


def pager(folder):
    (folder / 'f').write_text(letter(1, body='\n'.join(f'line {i}' for i in range(100))))
    (folder / 'rc').write_text('set crt=10 PAGER="while read -r l; do echo pager: $l; done"\n')
    t = Terminal(folder)
    try:
        t.send('mail -f f\n', '& ')
        assert 'pager: line 99' in t.send('p\n', '& ')
        t.send('x\n', 'P> ')
    finally:
        t.close()


def new_mail(folder):
    box = folder / 'box'
    box.write_text(letter(1) + letter(2))
    add = "!printf 'From u9@x.example Mon Dec 21 10:00:00 2026\\n\\nid9\\n\\n' >> box"
    r = run(folder, ['d 1', 'p 2', add, 'q'])
    assert 'New mail has arrived.' in r.stdout and ids(box) == ['9'] and ids(folder / 'mbox') == ['2'], r


def changed(folder):
    box = folder / 'box'
    box.write_text(letter(1) + letter(2))
    other = letter(7) + letter(8)
    (folder / 'other').write_text(other)
    r = run(folder, ['d 1', '!while read -r l; do echo "$l"; done < other > box', 'q'])
    assert box.read_text() == other and 'changed by another program' in r.stderr and r.returncode == 1, r


def no_mbox(folder):
    """When mbox cannot be written, the mailbox stays as it is."""
    box = folder / 'box'
    box.write_text(letter(1) + letter(2))
    (folder / 'rc').write_text('set MBOX=none/mbox\n')
    before = box.read_text()
    r = run(folder, ['p 1', 'd 2', 'q'])
    assert box.read_text() == before and r.returncode == 1 and 'none/mbox' in r.stderr, r


def locked(folder):
    """The end waits for another program that holds the lock."""
    box = folder / 'box'
    box.write_text(letter(1) + letter(2))
    p = subprocess.Popen([BASH, '--norc', '-c', 'mail -N'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                         env=env(folder), cwd=folder)
    p.stdin.write('d 1\n=\n')
    p.stdin.flush()
    while p.stdout.readline() != '2\n':
        pass
    with open(box, 'r+') as f:
        fcntl.lockf(f, fcntl.LOCK_EX)
        p.stdin.write('q\n')
        p.stdin.close()
        time.sleep(.5)
        assert p.poll() is None and ids(box) == ['1', '2']
    assert p.wait(20) == 0 and ids(box) == ['2'] and not (folder / 'box.lock').exists()


def links(folder):
    """A link to the mailbox stays one, and the mode of the file stays."""
    (folder / 'real').write_text(letter(1) + letter(2))
    (folder / 'real').chmod(0o640)
    (folder / 'link').symlink_to('real')
    r = run(folder, ['d 1', 'q'], '-f', 'link')
    assert (folder / 'link').is_symlink() and (folder / 'real').stat().st_mode & 0o777 == 0o640, r
    assert ids(folder / 'real') == ['2'], r


def odd(folder):
    """No message, damaged text, and characters that steer a terminal."""
    f = folder / 'f'
    f.write_bytes(b'junk\n\n' + letter(1, 'Subject: \x1b[31mred\n').encode() + b'\0\xff no end')
    r = subprocess.run([BASH, '--norc', '-c', 'mail -f f'], input=b'.\nd 9\nU 1\nq\n', capture_output=True, env=env(folder), cwd=folder)
    assert b'\x1b' not in r.stdout.split(b'Message 1:')[0] and f.read_bytes().startswith(b'junk\n\nFrom u1'), r
    (folder / 'e').write_text('')
    assert 'No applicable messages' in run(folder, ['.', 'd', '$', 'q'], '-f', 'e').stdout


def nothing_lost(folder, seed):
    """Sessions of random commands: every message that was not deleted is in the mailbox or in mbox."""
    rnd = random.Random(seed)
    box, mbox = folder / 'box', folder / 'mbox'
    for _ in range(40):
        n = rnd.randint(1, 8)
        box.write_text(''.join(letter(i, rnd.choice(['', 'Status: O\n', 'Status: RO\n']),
                                      rnd.choice(['a', '', 'x\nFrom here on', '\n\n'])) for i in range(1, n + 1)))
        mbox.write_text(rnd.choice(['', letter(0)]))
        want, gone, todo = set(ids(mbox)), set(), rnd.sample(['unset append', 'set hold', 'set keepsave'], rnd.randint(0, 2))
        for _ in range(rnd.randint(0, 9)):
            verb, i = rnd.choice(['p', 'd', 'u', 'ho', 'mbox', 'touch', 'U', 'top', 'n']), rnd.randint(1, n)
            if i in gone and verb != 'u':
                continue
            gone.discard(i)
            if verb == 'd':
                gone.add(i)
            todo.append(f'{verb} {i}')
        end = rnd.choice(['q', 'x'])
        r = run(folder, [*todo, end], *rnd.choice([[], ['-N'], ['-f', 'box']]))
        want |= {str(i) for i in range(1, n + 1) if end == 'x' or i not in gone}
        assert ids(box, mbox) == sorted(want) and r.returncode == 0, (seed, todo, end, r)


def main():
    tests = {f.__name__: f for f in (prompt, pager, new_mail, changed, no_mbox, locked, links, odd)}
    tests.update({f'nothing_lost {s}': lambda d, s=s: nothing_lost(d, s) for s in range(4)})
    bad = 0
    with tempfile.TemporaryDirectory() as top, ThreadPoolExecutor(4) as pool:
        def one(item):
            folder = Path(tempfile.mkdtemp(dir=top))
            (folder / 'rc').write_text('')
            try:
                item[1](folder)
            except Exception as e:      # noqa: BLE001 - every failure is told
                return f'{type(e).__name__}: {e}'
        for name, why in zip(tests, pool.map(one, tests.items())):
            bad += why is not None
            print(f'FAIL {name}: {why}' if why else f'ok   {name}')
    print(f'mail-read: {len(tests) - bad} of {len(tests)} passed')
    return bad != 0


sys.exit(main())
