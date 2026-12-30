#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The command line of runit's sv: its words and statuses, for the services of
bash-os and for folders that a runsv looks after. For those a small stand-in
runs here, which has runsv's pipes and its status file.

usage: sv-runit.py BASH [MODULE]     MODULE: an sv.so to load first
"""
import os
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

began = time.time()
SHELL = os.path.abspath(sys.argv[1])
MODULE = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else ''
count = 0


class Runsv(threading.Thread):
    """Runs `sleep` as the service of FOLDER and takes orders. DEAF: it writes
    down what is wanted but does nothing; only KILL has an effect then."""

    def __init__(self, folder, deaf=False):
        super().__init__(daemon=True)
        self.deaf, self.got, self.child, self.go_on = deaf, '', None, True
        self.want, self.paused, self.term = 'd', 0, 0
        self.dir = Path(folder) / 'supervise'
        self.dir.mkdir()
        for name in ('ok', 'control'):
            os.mkfifo(self.dir / name)
        self.ok = os.open(self.dir / 'ok', os.O_RDONLY | os.O_NONBLOCK)
        self.control = os.open(self.dir / 'control', os.O_RDWR | os.O_NONBLOCK)
        self.note()
        self.start()

    def note(self):
        self.since = time.time()
        self.write()

    def write(self):
        pid = self.child.pid if self.child else 0
        raw = struct.pack('>QI', 4611686018427387914 + int(self.since), int(self.since % 1 * 1e9))
        raw += struct.pack('<I', pid)
        raw += bytes([self.paused, ord(self.want), self.term, 1 if pid else 0])
        (self.dir / 'new').write_bytes(raw)
        os.rename(self.dir / 'new', self.dir / 'status')

    def launch(self):
        if not self.child:
            self.child = subprocess.Popen(['sleep', '60'])
            self.paused = self.term = 0
            self.note()

    def order(self, letter):
        self.got += letter
        sig = {'t': signal.SIGTERM, 'k': signal.SIGKILL, 'p': signal.SIGSTOP,
               'c': signal.SIGCONT}.get(letter)
        if letter == 'u':
            self.want = 'u'
        elif letter in 'dox':
            self.want = 'd'
        self.write()
        if self.deaf and letter != 'k':
            return
        if letter in 'uo':
            self.launch()
        if letter in 'dx':
            sig = signal.SIGTERM
        if sig and self.child:
            if letter in 'pc':
                self.paused = int(letter == 'p')
            self.child.send_signal(sig)
            self.write()
        if letter == 'x':
            self.go_on = False

    def run(self):
        while self.go_on or self.child:
            if select.select([self.control], [], [], 0.02)[0]:
                for letter in os.read(self.control, 100).decode():
                    self.order(letter)
            if self.child and self.child.poll() is not None:
                self.child = None
                self.note()
                if self.want == 'u':
                    self.launch()
        os.close(self.ok)
        os.close(self.control)

    def end(self):
        self.want, self.go_on = 'd', False
        while self.is_alive():
            child = self.child
            if child:
                child.kill()
            self.join(0.05)


def equal(what, got, wanted):
    global count
    count += 1
    if got != wanted:
        sys.exit(f'sv-runit: {what}\n  got    {got!r}\n  wanted {wanted!r}')


def until(done):
    """An order without -v does not wait for runsv, so the test has to."""
    end = time.time() + 20
    while not done() and time.time() < end:
        time.sleep(.01)


with tempfile.TemporaryDirectory(prefix='sv-runit-') as made:
    top = Path(made)
    for name in ('own', 'run', 'log', 'service'):
        (top / name).mkdir()
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'BASHSV_DIR': str(top / 'own'),
           'BASHSV_RUNDIR': str(top / 'run'), 'BASHSV_LOGDIR': str(top / 'log')}
    runit = {'SVDIR': str(top / 'service')}

    def sv(line, wanted, rc=0, more={}, name='sv'):
        """Run sv with LINE. In what it says every number of a process is P, and
        a time of up to 9 seconds is Ts; for the folders with a stand-in also one up
        to the age of this test, as those are made at its start and a busy computer
        is slow. WANTED can be a list of lines, for services that are told in the
        order in which they are ready."""
        load = f'enable -f "{MODULE}" sv && ' if MODULE else ''
        begin = time.time()
        r = subprocess.run([SHELL, '--norc', '--noprofile', '-c',
                            f'{load}[[ $(type -t sv) == builtin ]] || exit 120; {name} {line}'],
                           cwd=top / 'service', env={**env, **more}, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        if os.environ.get('SV_TIMES'): print(f'{time.time() - begin:.2f}', line[:60], file=sys.stderr)
        text = re.sub(r'\bpid \d+', 'pid P', r.stdout.decode())
        young = max(9, time.time() - began) if more else 9
        text = re.sub(r'\b\d+s\b', lambda m: 'Ts' if int(m[0][:-1]) <= young else 'LONG', text)
        if isinstance(wanted, list):
            text, wanted = sorted(text.splitlines(True)), sorted(wanted)
        equal(f'{name} {line} {more}', (text, r.returncode), (wanted, rc))

    usage = 'usage: sv [-v] [-w sec] command service ...\n\n'
    for line in ('', 'up', 'nothing x', 'restart', "'' x"):
        sv(line, usage, 100)
    sv('-w', 'sv: option requires an argument -- w\n' + usage, 100)
    sv('-q status x', 'sv: illegal option -- q\n' + usage, 100)

    # Folders without a runsv.
    gone = 'unable to change to service directory: file does not exist\n'
    (top / 'service/bare').mkdir()
    (top / 'service/file').write_text('')
    for more in ({}, runit):
        sv('status nosuch', f'fail: nosuch: {gone}', 1, more)
        sv('start nosuch ./none none/', f'fail: nosuch: {gone}fail: ./none: {gone}fail: none/: {gone}', 3, more)
        bare = 'warning: ./bare: unable to open supervise/ok: file does not exist\n'
        for line in ('status', 'check', 'up', '-w 1 status', '-v status', 'stop'):
            sv(f'{line} ./bare', bare, 1, more)
    sv('status file', 'fail: file: unable to change to service directory: not a directory\n', 1, runit)
    sv('status ' + 'n ' * 120, f'fail: n: {gone}' * 120, 99, runit)

    # Folders that a runsv has.
    for name in ('a', 'b', 'c', 'deaf', 'left', 'short'):
        (top / 'service' / name).mkdir()
    (top / 'service/b/log').mkdir()
    (top / 'service/c/down').write_text('')
    (top / 'service/c/check').write_text('#!/bin/sh\necho hidden\ntest -e good\n')
    (top / 'service/c/check').chmod(0o755)
    a, b, blog, c = (Runsv(top / 'service' / n) for n in ('a', 'b', 'b/log', 'c'))
    deaf = Runsv(top / 'service/deaf', True)
    left, short = (Runsv(top / 'service' / n) for n in ('left', 'short'))
    left.end()
    os.truncate(top / 'service/short/supervise/status', 18)
    try:
        run = 'run: %s: (pid P) Ts'
        sv('status a c', 'down: a: Ts, normally up\ndown: c: Ts\n', 0, runit)
        sv('status b', 'down: b: Ts, normally up; down: log: Ts, normally up\n', 0, runit)
        sv('up a b', '', 0, runit)
        sv('start a b', [f'ok: {run % "a"}\n', f'ok: {run % "b"}\n'], 0, runit)
        sv('status a/ ./a ' + str(top / 'service/a'),
           ''.join(run % n + '\n' for n in ('a/', './a', top / 'service/a')))
        sv('status b', f'{run % "b"}; down: log: Ts, normally up\n', 0, runit)
        sv('-w 1 start c', f'timeout: {run % "c"}, normally down\n', 1, runit)
        sv('check c', f'timeout: {run % "c"}, normally down\n', 1, {**runit, 'SVWAIT': '1'})
        (top / 'service/c/good').write_text('')
        sv('check c', f'ok: {run % "c"}, normally down\n', 0, runit)
        sv('pause a', '', 0, runit)
        until(lambda: (top / 'service/a/supervise/status').read_bytes()[16] == 1)
        sv('status a', f'{run % "a"}, paused\n', 0, runit)
        sv('cont a', '', 0, runit)
        first = a.child.pid
        sv('restart a', f'ok: {run % "a"}\n', 0, runit)
        equal('restart: another process', a.child.pid != first, True)
        sv('-v term a', f'ok: {run % "a"}\n', 0, runit)
        sv('stop a', 'ok: down: a: Ts, normally up\n', 0, runit)
        sv('try-restart a', 'ok: down: a: Ts, normally up\n', 0, runit)
        sv('-v once a', f'ok: {run % "a"}, want down\n', 0, runit)
        a.got = ''
        for word in ('hup', 'alarm', 'interrupt', 'quit', '1', '2', 'h', 'a', 'int', 'q', 'reload'):
            sv(f'{word} a', f'ok: {run % "a"}, want down\n' if word == 'reload' else '', 0, runit)
        until(lambda: len(a.got) >= 11)
        equal('letters', a.got, 'haiq12haiqh')
        sv('-w1 restart deaf nosuch', f'fail: nosuch: {gone}timeout: down: deaf: Ts, normally up, want up\n', 2, runit)
        equal('letters of restart', deaf.got, 'tcu')
        deaf.launch()
        sv('-w 1 force-stop deaf', f'kill: {run % "deaf"}, want down\n', 1, runit)
        until(lambda: (top / 'service/deaf/supervise/status').read_bytes()[19] == 0)
        sv('status deaf', 'down: deaf: Ts, normally up\n', 0, runit)
        sv('status left', 'fail: left: runsv not running\n', 1, runit)
        sv('up left', 'fail: left: runsv not running\n', 1, runit)
        sv('exit left', 'ok: left: runsv not running\n', 0, runit)
        sv('status short', 'warning: short: unable to read supervise/status: bad format\n', 1, runit)
        sv('shutdown b', 'ok: b: runsv not running\n', 0, runit)
    finally:
        for one in (a, blog, b, c, deaf, short):
            one.end()

    # The services of bash-os.
    def service(name, text):
        (top / 'own' / name).mkdir()
        (top / 'own' / name / 'run').write_text('#!/bin/sh\n' + text)
        (top / 'own' / name / 'run').chmod(0o755)

    service('web', 'echo x >> "$BASHSV_RUNDIR/../starts"\nexec sleep 60\n')
    service('setup', '# type: oneshot\nexit 0\n')
    service('slow', '# stop-timeout: 3\ntrap "" TERM\nwhile :; do sleep .1; done\n')
    for i in range(1, 9):
        service(f'late{i}', '# stop-timeout: 2\necho x >> "$BASHSV_DIR/late%d/n"\ntrap "" TERM\nwhile :; do sleep .1; done\n' % i)
    service('off', 'exec sleep 60\n')
    (top / 'own/off/disabled').write_text('')

    def starts(wanted=0):
        """How often `web` has started. A service runs before its script has written
        the line that is counted, so wait until there are WANTED of them."""
        def seen():
            return len((top / 'starts').read_text().split()) if (top / 'starts').exists() else 0
        until(lambda: seen() >= wanted)
        return seen()

    try:
        sv('status web off', 'down: web: LONG, normally up\ndown: off: LONG\n')
        sv('up web', '')
        sv('start web', f'ok: {run % "web"}\n')
        equal('starts', starts(1), 1)
        sv('status web ' + str(top / 'own/web/'), f'{run % "web"}\n{run % (top / "own/web")}\n')
        sv('status web', f'fail: web: {gone}', 1, runit)
        sv('restart web', f'ok: {run % "web"}\n')
        equal('starts', starts(2), 2)
        sv('pause web', '')
        sv('status web', f'{run % "web"}, paused\n')
        sv('stop web', 'ok: down: web: Ts, normally up\n')
        sv('try-restart web', 'ok: down: web: Ts, normally up\n')
        sv('once web', '')
        sv('-v once web', f'ok: {run % "web"}, want down\n')
        equal('starts', starts(3), 3)
        sv('kill web', '')
        until(lambda: b'exited signal=9' in subprocess.run([SHELL, '-c', (f'enable -f "{MODULE}" sv; ' if MODULE else '') + 'sv status web'],
                                                       env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60).stdout)
        sv('-v exit web', 'ok: web: runsv not running\n')
        equal('starts', starts(), 3)
        sv('-v term web', 'ok: down: web: Ts, normally up, exited signal=9\n')
        sv('-v pause web', 'ok: down: web: Ts, normally up, exited signal=9\n')
        sv('start setup off', ['ok: down: setup: Ts, normally up, oneshot-ok\n', f'ok: {run % "off"}, normally down\n'])
        sv('start slow', f'ok: {run % "slow"}\n')
        out = subprocess.run([SHELL, '-c', (f'enable -f "{MODULE}" sv; ' if MODULE else '') +
                              'out=$(sv -w 1 restart slow); echo "$? ${out%%:*}"'],
                             env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
        equal('a restart that goes on', out.stdout, b'1 timeout\n')
        time.sleep(3)
        sv('check slow', f'ok: {run % "slow"}\n')
        sv('-w 1 force-stop slow', f'kill: {run % "slow"}, want down, got TERM\n', 1)

        # A restart that nobody waits for any more is over when another order comes.
        load = f'enable -f "{MODULE}" sv; ' if MODULE else ''
        def order(x, i):
            """`seen N`: wait until the script has written N lines, so that no order comes before it ignores TERM."""
            if x.startswith('seen '):
                return f'until [[ $(grep -c x "$BASHSV_DIR/late{i}/n" 2>/dev/null) -ge {x[5:]} ]]; do sleep .05; done; sleep .05'
            return f'sv {x} late{i} >/dev/null 2>&1'
        late = [subprocess.Popen([SHELL, '-c', load + '; '.join(order(x, i) for x in lines.split(', ')) +
                                  f'; s=$?; sleep 3; sv status late{i}; exit $s'],
                                 env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True)
                for i, lines in enumerate(('start, seen 1, -w 0 restart, down', 'start, seen 1, -w 0 force-restart, exit',
                                           'start, seen 1, -w 0 try-restart, -w 6 stop', 'start, seen 1, -w 0 restart, shutdown',
                                           'start, seen 1, -w 0 stop, -w 6 start, seen 2, -w 0 stop, -w 0 start, down',
                                           'start, seen 1, -w 0 restart, down, up', 'start, seen 1, -w 0 restart, -w 0 restart, once',
                                           'start, seen 1, -w 0 restart, down, -w 6 restart'), 1)]
        ends = [(p.communicate(timeout=40)[0], p.returncode) for p in late]
        ends = [(re.sub(r'\d+s', 'Ns', re.sub(r'pid \d+', 'pid P', said)), rc) for said, rc in ends]
        up = 'run: late%d: (pid P) Ns'
        equal('after a restart that is not done', ends,
              [(f'down: late{i}: Ns, normally up\n', 0) for i in range(1, 6)] +
              [(up % 6 + '\n', 0), (up % 7 + ', want down\n', 0), (up % 8 + '\n', 0)])
        equal('starts', [len((top / f'own/late{i}/n').read_text()) // 2 for i in range(1, 9)], [1, 1, 1, 1, 2, 2, 2, 2])
        sv('up web', '')
        # No room for the order: what stops goes through, a restart changes nothing.
        full = subprocess.run([SHELL, '-c', load + 'trap "" XFSZ; ulimit -f 0; for c in "restart web" "stop web"; do '
                               'sv $c 2>&1; echo "$?"; done | cat; sleep .5; sv status web | cat'],
                              env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, timeout=30).stdout
        full = re.sub(r'\d+s', 'Ns', re.sub(r'pid \d+', 'pid P', full)).split('\n')
        equal('no room', (len(full), 'File too large' in full[0], full[1], 'could not be noted: File too large' in full[2], full[3:]),
              (7, True, '1', True, ['ok: down: web: Ns, normally up', '0', 'down: web: Ns, normally up', '']))
        before = starts()
        sv('start web', f'ok: {run % "web"}\n')
        equal('starts', starts(before + 1), before + 1)
        sv('-v pause web', f'ok: {run % "web"}, paused\n')
        sv('-v cont web', f'ok: {run % "web"}\n')
        sv('-v kill web', f'ok: {run % "web"}\n')
        equal('starts', starts(before + 2), before + 2)
        sv('foreground setup', 'setup: exited rc=0\n')
        sv('list nothing', 'nothing              stopped\n')
    finally:
        subprocess.run([SHELL, '-c', (f'enable -f "{MODULE}" sv; ' if MODULE else '') + 'sv shutdown'],
                       env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=60)
print(f'sv-runit: {count} checks passed')
