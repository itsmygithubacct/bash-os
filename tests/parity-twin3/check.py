#!/usr/bin/env python3
"""Tests of scripts/parity/twin3. They start shells, so run them in a disposable VM.

Usage: check.py --disposable [unittest options]
Without tmux only the tests of the parts are run, and that is reported.
TWIN3_TEST_SHELL may name a Bash OS shell for the targets other than Debian.
"""
import base64
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PROGRAM = HERE.parents[1] / 'scripts/parity/twin3'
sys.path.insert(0, str(PROGRAM))

import results as results_module        # noqa: E402
import screen                           # noqa: E402
import settings as settings_module      # noqa: E402
import textsafe                         # noqa: E402
import wire                             # noqa: E402

TOKEN = 'ab' * 16


def until(test, seconds=20, what='condition'):
    limit = time.monotonic() + seconds
    while True:
        value = test()
        if value:
            return value
        if time.monotonic() > limit:
            raise AssertionError(f'timed out waiting for {what() if callable(what) else what}')
        time.sleep(0.05)


class Parts(unittest.TestCase):
    def stream(self, *chunks, limit=1000):
        s, out = textsafe.Stream(TOKEN, limit), []
        for c in chunks:
            out += s.feed(c)
        return out

    def test_cksum(self):
        self.assertEqual(textsafe.cksum(b''), 4294967295)
        self.assertEqual(textsafe.cksum(b'123456789'), 930766865)

    def test_visible(self):
        self.assertEqual(textsafe.visible('a\tb\n\x1b[31m\x7f\x9b\u202e\u00e9'), 'a\tb\n\\x1b[31m\\x7f\\x9b\\u202e\u00e9')
        self.assertEqual(textsafe.visible(textsafe.decode(b'\xff\xc3\xa9')), '\\xff\u00e9')

    def test_records_at_every_split(self):
        data = b'one\x1b[1mtwo\x1b]7733;' + TOKEN.encode() + b';out;5.0;QUJD+/==\x07three'
        want = [('text', b'one\x1b[1mtwo'), ('record', ['out', '5.0', 'QUJD+/==']), ('text', b'three')]
        for i in range(len(data)):
            for j in range(i, len(data), 7):
                got = []
                for kind, value in self.stream(data[:i], data[i:j], data[j:]):
                    if got and kind == 'text' == got[-1][0]:
                        got[-1] = (kind, got[-1][1] + value)
                    else:
                        got.append((kind, value))
                self.assertEqual(got, want, (i, j))

    def test_filter(self):
        for bad in (b'\x1b]0;title\x07', b'\x1b]52;c;QUJD\x1b\\', b'\x1bPtmux;x\x1b\\', b'\x1bktitle\x1b\\',
                    b'\x1b_x\x1b\\', b'\x1b^x\x1b\\', b'\x1b[21t', b'\x1b]7733;' + b'cd' * 16 + b';prompt;0\x07'):
            self.assertEqual(self.stream(b'a' + bad + b'b'), [('text', b'ab')], bad)
        good = b'\x1b[?1049h\x1b[2J\x1b[3;4H\x1b[1;31mx\x1b(B\x1b7\x1b8'
        self.assertEqual(self.stream(good), [('text', good)])

    def test_damaged_records(self):
        ours = b'\x1b]7733;' + TOKEN.encode() + b';'
        self.assertEqual(self.stream(ours + b'out;1;QU^C\x07x'), [('text', b'x')])
        self.assertEqual(self.stream(ours + b'out;1;QU\r\nx'), [('text', b'\nx')])
        self.assertEqual(self.stream(ours + b'out;1;QU' + ours + b'prompt;0\x07'), [('record', ['prompt', '0'])])
        self.assertNotIn('record', [k for k, _ in self.stream(ours + b'out;1;' + b'A' * 2000 + b'\x07', limit=100)])

    def test_typed_lines(self):
        command = 'echo \'a\' "$(x)" `y` !! \\ é \udcff\n\x03\t;' + 'z$' * 3000
        lines = wire.lines('7.00000000', command, 4096)
        self.assertTrue(all(len(line) < 1000 and line.count(b'\r') == 1 and line.endswith(b'\r') for line in lines))
        raw = b''.join(re.fullmatch(rb" __t3_add 7[.]0{8} \d+ \$'([A-Za-z0-9 ./_=:,+%@\\-]*)'\r", line)[1]
                       for line in lines[:-1])
        back = re.sub(rb'\\x(..)', lambda m: bytes([int(m[1], 16)]), raw)
        self.assertEqual(back, command.encode('utf-8', 'surrogateescape'))
        for bad in ('', ' \n', 'a\0b', 'x' * 70000):
            with self.assertRaises(settings_module.Problem):
                wire.check_command(bad)

    def test_layout(self):
        for width, height in ((200, 60), (80, 24), (81, 25), (40, 14), (333, 91)):
            text = screen.layout(width, height, 8, list('12345'))
            cells = [tuple(map(int, c)) for c in re.findall(r'(\d+)x(\d+),(\d+),(\d+),\d+', text)]
            self.assertEqual(len(cells), 5)
            agent, *rows, bar = cells
            self.assertEqual((bar[0], bar[2], bar[1] + bar[3]), (width, 0, height))
            self.assertEqual(agent[0] + 1 + rows[0][0], width)
            self.assertEqual(sum(r[1] for r in rows) + 2, agent[1])
            self.assertLessEqual(max(r[1] for r in rows) - min(r[1] for r in rows), 1)
            self.assertEqual(agent[1] + 1 + bar[1], height)
        self.assertIsNone(screen.layout(80, 10, 8, list('12345')))
        self.assertIsNone(screen.layout(10, 50, 8, list('12345')))

    def result(self, out=b'', err=b'', rc=0, flags=()):
        streams = {n: {'data': base64.b64encode(v).decode(), 'size': len(v), 'cksum': textsafe.cksum(v)}
                   for n, v in (('stdout', out), ('stderr', err))}
        return {'status': 'done', 'rc': rc, 'flags': list(flags), **streams}

    def test_compare(self):
        r = self.result
        got = results_module.compare({'debian': r(b'a'), 'bash-os': r(b'a'), 'pogo': r(b'b', b'c', 2)})
        self.assertEqual(got, {'bash-os': [], 'pogo': ['stdout', 'stderr', 'exit status']})
        got = results_module.compare({'debian': r(err=b'1', flags=['timeout']), 'pogo': r(err=b'2', flags=['timeout'])})
        self.assertEqual(got, {'pogo': ['stderr']})
        self.assertFalse(results_module.complete(r(flags=['interrupt'])))
        self.assertFalse(results_module.complete(r(flags=['timeout'])))
        self.assertTrue(results_module.complete(r(rc=1)))
        self.assertEqual(results_module.compare({'debian': r(), 'pogo': {'status': 'ended'}}), {'pogo': ['status']})
        lines = results_module.diff(r(b'a\n'), r(b'a'), ('x', 'y'))
        self.assertIn('+(no newline at the end)', lines)

    def test_settings(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'c.json'

            def load(**more):
                path.write_text(json.dumps({'adapter': ['/x'], 'state_dir': d, **more}))
                path.chmod(0o600)
                return settings_module.Settings(path)

            self.assertEqual(load().session, 'bash-os-parity-live')
            self.assertEqual(load().agents, {})
            self.assertIsNone(load().agent)
            for bad in ({'adapter': 'x y'}, {'adapter': ['x']}, {'adapter': []}, {'session': 'a:b'}, {'more': 1},
                        {'labels': {'pogo': '#(id)'}}, {'agent': 'x'}, {'agents': {'a': ['./x']}},
                        {'timeout': 0}, {'timeout': True}, {'state_dir': 'x'}, {'state_dir': '/' + 'x' * 100}):
                with self.assertRaises(settings_module.Problem, msg=bad):
                    load(**bad)
            load()
            path.chmod(0o622)
            with self.assertRaises(settings_module.Problem):
                settings_module.Settings(path)
        example = json.loads((PROGRAM / 'config.example.json').read_text())
        self.assertLessEqual(set(example), set(settings_module.DEFAULTS))


@unittest.skipUnless(shutil.which('tmux'), 'needs tmux')
class Window(unittest.TestCase):
    """The whole program, with stand-ins for the adapter and the agents."""

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix='twin3-'))
        cls.socket = f'twin3-test-{os.getpid()}'
        python = [sys.executable, '-I']
        (cls.dir / 'shell').write_text(os.environ.get('TWIN3_TEST_SHELL', '/bin/bash'))
        cls.config = cls.dir / 'config.json'
        cls.config.write_text(json.dumps({
            'adapter': [*python, str(HERE / 'adapter.py'), str(cls.dir)],
            'agents': {n: [*python, str(HERE / 'agent.py'), n, str(cls.dir / 'agent.log')] for n in ('one', 'two')},
            'workdir': str(cls.dir), 'state_dir': str(cls.dir / 'state'), 'tmux_socket': cls.socket,
            'timeout': 20, 'capture_bytes': 4096, 'session': 'live-test'}))
        cls.config.chmod(0o600)
        cls.tmux('new-session', '-d', '-s', 'unrelated', '-x', '100', '-y', '30', 'cat')
        cls.cli('open', '--detached')

    @classmethod
    def tearDownClass(cls):
        cls.tmux('kill-server', check=False)
        shutil.rmtree(cls.dir)

    @classmethod
    def tmux(cls, *words, check=True):
        r = subprocess.run(['tmux', '-L', cls.socket, *words], capture_output=True, text=True, timeout=20)
        if check and r.returncode:
            raise AssertionError((words, r.stderr))
        return r.stdout.rstrip('\n')

    @classmethod
    def cli(cls, *words, code=0, text=None):
        env = {k: v for k, v in os.environ.items() if k not in ('TMUX', 'TMUX_PANE')}
        r = subprocess.run([sys.executable, '-I', str(PROGRAM / 'twin3.py'), '--config', str(cls.config), *words],
                           capture_output=True, timeout=90, env=env, input=text or b'')
        if code is not None and r.returncode != code:
            raise AssertionError((words, r.returncode, r.stdout, r.stderr))
        return r.stdout.decode() + r.stderr.decode()

    def setUp(self):
        for f in self.dir.glob('*.mode'):
            f.unlink()
        (self.dir / 'build.status').unlink(missing_ok=True)
        self.cli('open', '--detached')
        for role in settings_module.TARGETS:
            if self.ask(role)['state'] != 'ready' or self.ask(role)['pending']:
                self.ask(role, 'connect')
        self.ready()

    def ask(self, role, op='status', **more):
        return wire.ask(self.dir / f'state/run/{role}.sock', {'op': op, **more}, 20)

    def ready(self, *roles):
        for role in roles or settings_module.TARGETS:
            until(lambda: self.ask(role)['state'] == 'ready', what=f'{role} to be ready')

    def run_all(self, command, *words, code=0):
        return json.loads(self.cli('run', '--json', *words, '-', code=code,
                                   text=command if isinstance(command, bytes) else command.encode()))

    def out(self, command, role='debian', stream='stdout', code=0):
        return base64.b64decode(self.run_all(command, code=code)['results'][role][stream]['data'])

    def panes(self):
        rows = self.tmux('list-panes', '-t', '=live-test:', '-F',
                         '#{@twin3_role} #{pane_id} #{pane_width} #{pane_height} #{pane_left} #{pane_dead} #{@twin3_state}')
        return {r.split()[0]: r.split(' ', 6)[1:] for r in rows.splitlines()}

    def type(self, role, text, enter=True):
        pane = self.panes()[role][0]
        self.tmux('send-keys', '-t', pane, '-l', text)
        if enter:
            self.tmux('send-keys', '-t', pane, 'Enter')

    def seen(self, role):
        return self.tmux('capture-pane', '-p', '-J', '-S', '-200', '-t', self.panes()[role][0])

    def expect(self, role, text, count=1):
        until(lambda: self.seen(role).count(text) >= count, what=lambda: f'{text!r} in {role}: {self.seen(role)[-1500:]}')

    def log_text(self):
        return (self.dir / 'adapter.log').read_text()

    # The shells ----------------------------------------------------------------------
    def test_same_and_different(self):
        r = self.run_all('echo hi; echo no >&2; (exit 3)')
        self.assertEqual(r['differs'], {'bash-os': [], 'pogo': []})
        self.assertEqual({x['rc'] for x in r['results'].values()}, {3})
        r = self.run_all('echo $WHERE', code=1)
        self.assertEqual(r['differs'], {'bash-os': ['stdout'], 'pogo': ['stdout']})
        self.assertIn('the same as Bash OS VM', self.cli('run', 'echo $KIND', code=1))
        self.assertIn('exit status: debian 0, pogo 1', self.cli('run', '[[ $WHERE != pogo ]]', code=1))

    def test_state_persists(self):
        self.run_all('cd /usr; v=7; declare -A m=([a]=b); f() { echo "f $1"; }')
        self.assertEqual(self.out('pwd; echo $v ${m[a]}; f x'), b'/usr\n7 b\nf x\n')
        self.run_all('(exit 5)')
        self.assertEqual(self.out('echo $?'), b'5\n')
        self.run_all('true')
        self.assertEqual(self.out('echo $?'), b'0\n')
        self.assertEqual(self.out('echo "$0"; echo "${TWIN3_TOKEN-none}"'), b'bash\nnone\n')

    def test_commands_are_data(self):
        cases = {
            "printf '%s|' 'a b' \"$((1+2))\" \\$x `echo y` '!!' '~'": b'a b|3|$x|y|!!|~|',
            'cat <<"E"\n$(id) \\ \' "\n\tz\nE': b'$(id) \\ \' "\n\tz\n',
            'printf %s é\u202e': 'é\u202e'.encode(),
            'echo one\necho two # x': b'one\ntwo\n',
            'v="' + 'x$y.' * 5000 + '"; echo ${#v}': b'10000\n',
            "printf '\\033]0;t\\007\\0\\377'": b'\x1b]0;t\x07\0\xff',
        }
        for command, want in cases.items():
            self.assertEqual(self.out(command), want, command[:60])
        self.assertEqual(self.out(b"printf %s '\xff\x03\x1b'"), b'\xff\x03\x1b')
        # Nothing here may have been expanded or run anywhere but in the three shells.
        self.run_all('echo x >>"$HOME/count$(echo 1)"')
        found = sorted(str(p.relative_to(self.dir)) for p in self.dir.rglob('count*'))
        self.assertEqual(found, ['home-bash-os/count1', 'home-debian/count1', 'home-pogo/count1'])
        self.assertEqual({(self.dir / f).read_text() for f in found}, {'x\n'})

    def test_unusual_shell_state(self):
        for state in ('set -u', 'set -x', 'set -C', 'set -f', 'set -e', 'set -o posix', 'IFS=0123456789', 'PATH=',
                      'shopt -s failglob', 'set -o vi', "PS1='x> '", 'unset PS1', 'alias echo=false cksum=false'):
            self.run_all(state)
            r = self.run_all('echo "a b" 12')
            self.assertEqual(r['differs'], {'bash-os': [], 'pogo': []}, state)
            self.assertEqual(base64.b64decode(r['results']['debian']['stdout']['data']),
                             b'a b 12\n' if 'alias' not in state else b'', state)
            for role in settings_module.TARGETS:
                self.ask(role, 'connect')
            self.ready()

    def test_errors_end_the_command_only(self):
        before = self.out('echo $LINENO')
        self.ask('pogo', 'connect')
        self.ready()
        self.assertEqual(self.out('echo $LINENO'), before)      # and the same in the new shell
        self.assertEqual(self.out('\necho $LINENO'), b'2\n')
        for command in ('if', 'echo ${x?gone}; echo not here', 'echo $((1/0)); echo not here', 'kill -INT $$; echo not here'):
            r = self.run_all(command, code=None)
            self.assertEqual({x['status'] for x in r['results'].values()}, {'done'})
            self.assertNotEqual(r['results']['debian']['rc'], 0, command)
            for s in ('stdout', 'stderr'):                      # versions of Bash may differ, equal shells not
                self.assertEqual(r['results']['bash-os'][s], r['results']['pogo'][s], command)
            self.assertNotIn(b'not here', base64.b64decode(r['results']['debian']['stdout']['data']))
        self.assertEqual(self.out('echo fine'), b'fine\n')

    def test_large_output(self):
        self.assertIn('compared by size and checksum', self.cli('run', 'head -c 9999 /dev/zero'))
        r = self.run_all('head -c 9999 /dev/zero; [[ $KIND == debian ]] && printf a || printf b', code=1)
        out = r['results']['debian']['stdout']
        self.assertEqual((out['size'], len(base64.b64decode(out['data']))), (10000, 4096))
        self.assertEqual(r['differs']['pogo'], ['stdout'])

    def test_timeout_and_no_replay(self):
        r = self.run_all('echo x >>"$HOME/once"; echo part; sleep 30', '--timeout', '1', code=3)
        self.assertEqual(r['results']['pogo']['flags'], ['timeout'])
        self.assertEqual(base64.b64decode(r['results']['pogo']['stdout']['data']), b'part\n')
        self.assertEqual(self.out('cat "$HOME/once"'), b'x\n')
        # One that ignores the interrupt
        r = self.run_all("echo x >>\"$HOME/twice\"; (trap '' INT QUIT; sleep 60)", '--timeout', '1', code=3)
        self.assertEqual({x['status'] for x in r['results'].values()}, {'stuck'})
        self.assertIn('is still running command', self.cli('run', 'echo no', code=1))
        for role in settings_module.TARGETS:
            self.ask(role, 'connect')
        self.ready()
        self.assertEqual(self.out('cat "$HOME/twice"'), b'x\n')

    def test_shell_ends(self):
        r = self.run_all('[[ $WHERE != pogo ]] || exit 4', code=3)
        self.assertEqual(r['results']['pogo']['status'], 'ended')
        self.assertEqual(r['results']['debian']['status'], 'done')
        self.assertEqual((self.ask('pogo')['state'], self.ask('pogo')['exit']), ('off', 4))
        before = self.log_text()
        self.assertIn('Pogoplug hardware is not connected', self.cli('run', 'echo no', code=1))
        self.type('pogo', 'touch escaped')
        self.assertEqual(self.run_all('echo two', '--targets', 'debian,bash-os')['differs'], {'bash-os': []})
        self.assertEqual(self.log_text(), before)       # no connection by itself
        self.assertFalse(list(self.dir.rglob('escaped')))

    def test_nothing_is_typed_before_the_shell(self):
        (self.dir / 'pogo.mode').write_text('mute')
        self.ask('pogo', 'connect')
        self.expect('pogo', 'fixture pogo mute')
        self.type('pogo', 'touch escaped')
        self.assertIn('still connecting', self.cli('run', 'echo no', code=1))
        time.sleep(0.5)
        self.assertNotIn('pogo read', self.log_text())
        self.tmux('send-keys', '-t', self.panes()['pogo'][0], 'C-c')
        until(lambda: self.ask('pogo')['state'] == 'off', what='the end of the connection')
        self.assertIn('pogo got INT', self.log_text())
        (self.dir / 'pogo.mode').write_text('fail')
        self.ask('pogo', 'connect')
        until(lambda: self.ask('pogo')['exit'] == 9, what='the failure')
        (self.dir / 'pogo.mode').write_text('old')
        self.ask('pogo', 'connect')
        self.expect('pogo', 'another version')

    def test_typing_in_a_pane(self):
        self.type('debian', 'v=manual; echo "typed $v"')
        self.expect('debian', 'typed manual')
        self.ready()
        self.assertEqual(self.out('echo $v', code=1), b'manual\n')
        self.type('debian', 'half', enter=False)
        until(lambda: self.ask('debian')['pending'], what='unsent text')
        self.assertIn('unsent text', self.cli('run', 'echo no', code=1))
        self.assertNotIn('error', self.ask('debian', 'interrupt'))
        self.ready()
        self.assertEqual(self.out('echo ok'), b'ok\n')
        self.type('debian', 'sleep 60')
        until(lambda: self.ask('debian')['state'] == 'busy', what='a busy shell')
        self.assertIn('is busy in its pane', self.cli('run', 'echo no', code=1))
        self.ask('debian', 'interrupt')
        self.ready()

    def test_stale_and_repeated_sends(self):
        conn = self.ask('debian')['conn']
        message = {'id': '900.0123abcd', 'n': 900, 'command': 'echo x >>"$HOME/repeat"', 'timeout': 5, 'capture': 4096}
        self.ask('debian', 'connect')
        self.ready('debian')
        self.assertIn('no longer', self.ask('debian', 'send', conn=conn, **message)['error'])
        conn = self.ask('debian')['conn']
        self.assertEqual(self.ask('debian', 'send', conn=conn, **message)['event'], 'started')
        self.ready('debian')
        self.assertIn('already sent', self.ask('debian', 'send', conn=conn, **message)['error'])
        self.assertEqual((self.dir / 'home-debian/repeat').read_text(), 'x\n')

    def test_two_senders(self):
        command = [sys.executable, '-I', str(PROGRAM / 'twin3.py'), '--config', str(self.config), 'run', '--json',
                   'sleep 0.5; echo $((++sent))']
        both = [json.loads(p.communicate(timeout=60)[0]) for p in
                [subprocess.Popen(command, stdout=subprocess.PIPE) for _ in range(2)]]
        self.assertEqual({r['results']['pogo']['stdout']['data'] for r in both},
                         {base64.b64encode(b).decode() for b in (b'1\n', b'2\n')})
        self.assertEqual(len({r['n'] for r in both}), 2)

    def test_logs(self):
        self.run_all("printf '\\033[31m`````%s' $WHERE", code=1)
        for path in (self.dir / 'state').rglob('*'):
            self.assertEqual(path.lstat().st_mode & 0o077 if not path.is_socket() else 0, 0, path)
            if path.is_file():
                self.assertNotIn(b'\x1b', path.read_bytes(), path)
                self.assertNotIn(b'TWIN3_TOKEN=', path.read_bytes(), path)
        text = next((self.dir / 'state/logs').rglob('differences.md')).read_text()
        self.assertIn('``````\n\\x1b[31m`````pogo\n``````', text)

    # Builds ----------------------------------------------------------------------------
    def test_running_trees(self):
        both = {'bash-os': 'a' * 40, 'pogo': 'a' * 40}
        self.assertEqual(self.run_all('true')['trees'], both)
        self.assertEqual(self.out('echo "${TWIN3_TREE-none}"'), b'none\n')
        change = self.dir / 'pogo.tree'
        try:
            change.write_text('b' * 40)
            self.assertEqual(self.run_all('true')['trees'], both)
            self.ask('pogo', 'connect')
            self.ready('pogo')
            self.assertIn('tree ' + 'b' * 40, self.cli('status'))
            self.assertIn('different source trees', self.cli('run', 'true'))
            self.assertEqual(self.run_all('true')['trees'], {**both, 'pogo': 'b' * 40})
            change.write_text('bad;tree')
            self.ask('pogo', 'connect')
            self.ready('pogo')
            self.assertNotIn('pogo', self.run_all('true')['trees'])
        finally:
            change.unlink(missing_ok=True)
            self.ask('pogo', 'connect')
            self.ready('pogo')

    def test_builds(self):
        before = {r: self.ask(r)['conn'] for r in ('agent', *settings_module.TARGETS)}
        (self.dir / 'build.status').write_text('6')
        self.assertIn('status 6', self.cli('rebuild', code=1))
        self.assertEqual(before, {r: self.ask(r)['conn'] for r in before})
        self.assertEqual(self.out('echo still'), b'still\n')
        (self.dir / 'build.status').write_text('0')
        for words, want in ((['rebuild'], 'rebuild all'), (['update'], 'update all'),
                            (['update', '--dev'], 'update all --dev'),
                            (['update', '--twin'], 'update all --twin')):
            text = self.cli(*words)
            self.assertIn('step one\n\\x1b]0;title\\x07step two', text)
            self.assertIn(want, self.log_text().splitlines()[-5:])
            after = {r: self.ask(r)['conn'] for r in before}
            self.assertEqual([before[r] == after[r] for r in before], [True, True, False, False])
            self.assertTrue(all(self.ask(r)['state'] == 'ready' for r in ('bash-os', 'pogo')))
            before = after
            self.ready()
        self.cli('rebuild', 'pogo')
        after = {r: self.ask(r)['conn'] for r in before}
        self.assertEqual([before[r] == after[r] for r in before], [True, True, True, False])
        self.cli('rebuild', 'debian', code=2)

    # The input bar -----------------------------------------------------------------------
    def bar(self, line, want, count=1):
        start = self.seen('bar').count(want)
        self.type('bar', line)
        self.expect('bar', want, start + count)

    def test_bar(self):
        self.bar('echo $WHERE', 'stdout differs from Debian VM', 2)
        self.expect('bar', '+pogo')
        self.bar(':again', 'stdout differs from Debian VM', 2)
        self.bar(':show', 'Debian VM, exit status 0')
        self.bar(':note #1 seen `this`', 'twin3>')
        self.bar(':review', 'logged commands differed')
        self.bar(': > made; echo $?', 'same on all three')
        self.assertTrue((self.dir / 'home-pogo/made').exists())
        self.bar(':nonsense', 'there is no :nonsense')
        self.bar(':use debian pogo', 'commands go to Debian VM, Bash OS Pogoplug hardware')
        self.bar(':use', 'commands go to Debian VM, Bash OS Pogoplug hardware')
        self.bar(':use all', 'Bash OS VM')
        self.bar(':log off', 'not logging')
        self.bar('echo private-word', 'same on all three')
        self.bar(':log on', 'logging to')
        for path in (self.dir / 'state').rglob('*'):
            if path.is_file():
                self.assertNotIn(b'private-word', path.read_bytes(), path)
        self.bar(':timeout 1', 'timeout 1 s')
        self.bar('sleep 9', 'was stopped after the timeout', 3)
        self.bar(':timeout 20', 'timeout 20 s')
        self.type('bar', 'sleep 60')
        until(lambda: self.ask('pogo')['state'] == 'running', what='sleep')
        self.tmux('send-keys', '-t', self.panes()['bar'][0], 'C-c')
        self.expect('bar', 'was interrupted', 3)
        self.type('bar', 'touch unsent', enter=False)
        self.tmux('send-keys', '-t', self.panes()['bar'][0], 'C-c')
        self.tmux('send-keys', '-t', self.panes()['bar'][0], 'C-d')
        self.expect('bar', ':quit ends it')
        self.assertFalse(list(self.dir.rglob('unsent')))
        self.bar(':live [[ -t 0 && -t 1 ]] && echo on a terminal; read -r x; echo "got $x"', 'started it', 3)
        self.expect('pogo', 'on a terminal')
        for role in settings_module.TARGETS:
            self.type(role, 'word')
            self.expect(role, 'got word')
        self.ready()
        self.bar(':paste', '...')
        for line in ('for i in 1 2', 'do echo "n$i"; done', '.'):
            self.type('bar', line)
        self.expect('debian', 'n2')
        self.bar(':update --dev', 'update finished')
        self.expect('bar', 'pogo: ready')
        self.ready()
        self.bar(':update --twin', 'update finished')
        self.expect('bar', 'pogo: ready')
        self.ready()
        (self.dir / 'build.status').write_text('slow')
        self.bar(':rebuild', 'ready for interrupt')
        self.tmux('send-keys', '-t', self.panes()['bar'][0], 'C-c')
        self.expect('bar', 'rebuild failed with status 5')
        self.assertIn('build got INT', self.log_text())
        self.bar(':reset', 'pogo: ready')
        self.bar(':zoom pogo', 'twin3>')
        self.bar(':zoom', 'twin3>')
        self.assertEqual(self.tmux('display-message', '-p', '-t', self.panes()['bar'][0], '#{window_zoomed_flag}'), '0')
        self.bar(':status', 'agent    none running')

    def test_agent(self):
        log = self.dir / 'agent.log'
        self.assertIn('No coding agent is running', self.seen('agent'))
        self.type('bar', ':agent one')
        self.expect('agent', 'agent one here')
        self.assertIn(f'one starts {self.dir}', log.read_text())
        self.type('agent', 'hello')
        until(lambda: "one read 'hello\\n'" in log.read_text(), what='input of the agent')
        self.type('bar', ':agent two')
        self.expect('bar', 'one is running')
        self.type('bar', 'no')
        self.expect('bar', 'left alone')
        self.assertNotIn('ends', log.read_text())
        self.assertIn('error', self.ask('agent', 'start', name='two'))
        self.assertIn('one is running', self.cli('stop', code=1))
        self.run_all('echo for the targets only')
        self.type('bar', ':agent two')
        self.expect('bar', 'one is running', 2)
        self.type('bar', 'yes')
        self.expect('agent', 'agent two here')
        self.assertIn('one ends', log.read_text())
        self.assertEqual(log.read_text().count('read'), 1)
        self.type('bar', ':agent stop')
        self.expect('bar', 'two is running')
        self.type('bar', 'yes')
        until(lambda: 'two ends' in log.read_text(), what='the end of the agent')
        self.assertEqual(self.ask('agent')['state'], 'idle')

    # The window ------------------------------------------------------------------------------
    def test_resize(self):
        pid, fd = pty.fork()
        if pid == 0:
            os.environ.pop('TMUX', None)
            os.environ['TERM'] = 'xterm-256color'
            os.execv(sys.executable, [sys.executable, '-I', str(PROGRAM / 'twin3.py'), '--config', str(self.config)])
        try:
            for width, height in ((150, 45), (80, 24), (40, 14), (20, 6), (220, 70)):
                fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', height, width, 0, 0))

                def fits():
                    os.set_blocking(fd, False)
                    try:
                        while os.read(fd, 65536):
                            pass
                    except BlockingIOError:
                        pass
                    p = self.panes()
                    size = self.tmux('display-message', '-p', '-t', p['bar'][0], '#{window_width} #{window_height}')
                    rest = int(size.split()[1])         # less the status line of tmux
                    if size.split()[0] != str(width) or height - rest > 1:
                        return False
                    if height < 14:
                        return True
                    bar = max(3, min(8, rest // 3))
                    rows = [int(p[r][2]) for r in settings_module.TARGETS]
                    return (int(p['bar'][1]) == width and int(p['bar'][2]) == bar
                            and max(rows) - min(rows) <= 2 and p['agent'][3] == '0')
                until(fits, what=lambda: f'the layout at {width}x{height}: {self.panes()}')
                self.ready()
                self.assertEqual(self.run_all('echo fits')['differs'], {'bash-os': [], 'pogo': []})

                def same_size():
                    r = self.run_all('stty size </dev/tty', code=None)['results']['debian']['stdout']['data']
                    return base64.b64decode(r) == '{0[2]} {0[1]}\n'.format(self.panes()['debian']).encode()
                until(same_size, what='the size to reach the target')
        finally:
            # A client that cannot write to its terminal does not end: hang up instead of waiting.
            os.close(fd)
            until(lambda: os.waitpid(pid, os.WNOHANG)[0], 5, 'the end of the client')

    def test_shutdown_reply(self):
        before = self.ask('debian')['conn']
        for role in ('bash-os', 'agent'):
            self.assertEqual(self.ask(role, 'shutdown'), {'ok': True})
            until(lambda: self.panes()[role][4] == '1', what=f'{role} to shut down')
        self.cli('open', '--detached')
        until(lambda: (self.dir / 'state/run/bash-os.sock').exists(), what='a new target')
        self.ready()
        self.assertEqual(self.ask('debian')['conn'], before)

    def test_panes_come_back(self):
        panes = self.panes()
        conn = self.ask('debian')['conn']
        self.tmux('kill-pane', '-t', panes['bash-os'][0])
        self.tmux('kill-pane', '-t', panes['agent'][0])
        pid = self.tmux('display-message', '-p', '-t', panes['bar'][0], '#{pane_pid}')
        os.kill(int(pid), 9)
        until(lambda: self.panes()['bar'][4] == '1', what='a dead input bar')
        until(lambda: not (self.dir / 'state/run/bash-os.sock').exists(), what='the end of the pane')
        self.cli('open', '--detached')
        self.assertEqual(list(self.panes()), list(screen.ROLES))
        self.assertEqual({p[4] for p in self.panes().values()}, {'0'})
        until(lambda: (self.dir / 'state/run/bash-os.sock').exists(), what='the new pane')
        self.ready()
        self.assertEqual(self.ask('debian')['conn'], conn)
        self.expect('bar', 'Commands go to')

    def test_quit(self):
        shells = [self.tmux('display-message', '-p', '-t', p[0], '#{pane_pid}') for p in self.panes().values()]
        self.type('bar', ':quit')
        self.expect('bar', 'This ends the three connections')
        self.type('bar', 'n')
        self.assertEqual(self.run_all('echo here')['differs'], {'bash-os': [], 'pogo': []})
        self.type('bar', ':quit')
        self.expect('bar', 'This ends the three connections', 2)
        self.type('bar', 'yes')
        until(lambda: 'live-test' not in self.tmux('list-sessions', '-F', '#{session_name}'), what='the end')
        until(lambda: not any(Path('/proc', p).exists() for p in shells), what='the end of the panes')
        self.assertEqual(self.tmux('list-sessions', '-F', '#{session_name}'), 'unrelated')
        # The name now belongs to something else
        self.tmux('new-session', '-d', '-s', 'live-test', 'cat')
        self.assertIn('belongs to something else', self.cli('open', '--detached', code=1))
        self.assertIn('belongs to something else', self.cli('stop', code=1))
        self.tmux('kill-session', '-t', '=live-test')
        self.cli('open', '--detached')
        until(lambda: (self.dir / 'state/run/pogo.sock').exists(), what='the new window')


if __name__ == '__main__':
    if '--disposable' not in sys.argv:
        sys.exit('check.py starts shells: run it in a disposable VM with --disposable')
    sys.argv.remove('--disposable')
    unittest.main()
