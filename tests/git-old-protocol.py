#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fetching from and serving to git where nobody asks for protocol v2.

Usage: python3 tests/git-old-protocol.py [BINARY]

An sshd passes GIT_PROTOCOL on only when its settings say so, and Debian's do
not. The far end then opens with its refs, git's first protocol. Here a far end
that does not hear of GIT_PROTOCOL is reached as by ssh, by a file:// address
and over HTTP on the loopback address; one that offers less than today's git
does is made by leaving words out of its first line. What arrives is compared
with what real git gets from the same place. The other way about, real git
fetches in v0 and v1 from this build's upload-pack.
"""

import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
binary = Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash')
if not binary.is_absolute():
    binary = (ROOT/binary).resolve()
GIT = shutil.which('git')
if not GIT:
    raise SystemExit('git-old-protocol: real git is required')
checks = 0

# Runs git's upload-pack and changes what its first line says it can do.
PLAINER = r'''
import os, subprocess, sys, threading
env = {k: v for k, v in os.environ.items() if k != 'GIT_PROTOCOL'}
far = subprocess.Popen(['git-upload-pack', sys.argv[-1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
first = far.stdout.read(int(far.stdout.read(4), 16) - 4)
name, _, caps = first.partition(b'\0')
keep = os.environ['CAPS'].encode().split()
line = name + b'\0' + b' '.join(c for c in caps.split() if c in keep or c.startswith(b'symref=')) + b'\n'
os.write(1, b'%04x' % (len(line) + 4) + line)
def there():
    while data := os.read(0, 65536):
        far.stdin.write(data)
        far.stdin.flush()
    far.stdin.close()
threading.Thread(target=there, daemon=True).start()
while data := far.stdout.read1(65536):
    while data:
        data = data[os.write(1, data):]
sys.stdout.flush()
os._exit(far.wait())
'''


def check(condition, *context):
    global checks
    assert condition, context
    checks += 1


with tempfile.TemporaryDirectory(prefix='git-old-') as name:
    tmp = Path(name)
    ENV = {'LC_ALL': 'C', 'TZ': 'UTC', 'GIT_CONFIG_NOSYSTEM': '1', 'HOME': str(tmp), 'PATH': '/usr/bin:/bin',
           'GIT_AUTHOR_NAME': 'Author', 'GIT_AUTHOR_EMAIL': 'author@bash-os.test', 'GIT_AUTHOR_DATE': '1750000000 +0000',
           'GIT_COMMITTER_NAME': 'Author', 'GIT_COMMITTER_EMAIL': 'author@bash-os.test',
           'GIT_COMMITTER_DATE': '1750000000 +0000', 'GIT_SSH_COMMAND': f'{tmp}/far'}
    # The host and the command: run it here, without what an sshd would drop.
    (tmp/'far').write_text('#!/bin/sh\nunset GIT_PROTOCOL\nshift\nexec sh -c "$*"\n')
    (tmp/'old').write_text('#!/bin/sh\nunset GIT_PROTOCOL\nexec git-upload-pack "$@"\n')
    (tmp/'plainer.py').write_text(PLAINER)
    (tmp/'plainer').write_text(f'#!/bin/sh\nexec {sys.executable} -I {tmp}/plainer.py "$@"\n')
    (tmp/'ours').write_text(f'#!/bin/sh\necho "$GIT_PROTOCOL" >> {tmp}/heard\n'
                            f'exec {binary} --norc --noprofile -c \'git upload-pack "$@"\' _ "$@"\n')
    for word in 'far', 'old', 'plainer', 'ours':
        (tmp/word).chmod(0o755)

    def run(command, cwd, ok=True, **more):
        got = subprocess.run(command, cwd=cwd, env={**ENV, **more}, capture_output=True, text=True, timeout=120)
        if ok:
            assert got.returncode == 0, (command, got.returncode, got.stderr[-400:])
        return got

    def git(*words, cwd=tmp, **more):
        return run([GIT, *map(str, words)], cwd, **more)

    def bgit(*words, cwd=tmp, **more):
        return run([str(binary), '--norc', '--noprofile', '-c', 'git "$@"', '_', *map(str, words)], cwd, **more)

    def state(folder):
        """Refs, HEAD, the ends of the history, and every object it needs."""
        assert not git('fsck', '--connectivity-only', '--no-dangling', cwd=folder).stdout
        ends = Path(folder, git('rev-parse', '--git-dir', cwd=folder).stdout.strip(), 'shallow')
        return (git('for-each-ref', '--format=%(refname) %(objectname) %(symref)', cwd=folder).stdout,
                git('rev-parse', '--symbolic-full-name', 'HEAD', cwd=folder, ok=False).stdout,
                sorted(ends.read_text().split()) if ends.exists() else [],
                sorted(git('rev-list', '--objects', '--all', cwd=folder).stdout.split('\n')))

    (tmp/'.gitconfig').write_text('[init]\n\tdefaultBranch = main\n[advice]\n\tdetachedHead = false\n')
    git('init', '-q', 'work')
    work = tmp/'work'
    for i in range(1, 9):
        (work/'f').write_text(f'{i}\n' * i * 400)
        git('add', '.', cwd=work)
        git('commit', '-qm', i, cwd=work)
        if i in (2, 6):
            git('tag', '-a', '-m', 'tag', f't{i}', cwd=work)
    git('branch', 'side', 'main~3', cwd=work)
    git('clone', '-q', '--bare', work, 'full.git')
    git('init', '-q', '--bare', 'empty.git')
    git('clone', '-q', '--bare', work, 'off.git')
    git('update-ref', '--no-deref', 'HEAD', 'side~1', cwd=tmp/'off.git')
    git('clone', '-q', '--bare', '--depth', '2', f'file://{work}', 'cut.git')

    class Far(BaseHTTPRequestHandler):
        """git http-backend, which is not told of a Git-Protocol header."""

        def answer(self):
            length = int(self.headers.get('Content-Length') or 0)
            path, _, query = self.path.partition('?')
            got = subprocess.run([GIT, 'http-backend'], input=self.rfile.read(length), capture_output=True, env={
                **ENV, 'GIT_PROJECT_ROOT': str(tmp), 'GIT_HTTP_EXPORT_ALL': '1', 'PATH_INFO': path,
                'QUERY_STRING': query, 'REQUEST_METHOD': self.command, 'CONTENT_LENGTH': str(length),
                'CONTENT_TYPE': self.headers.get('Content-Type') or '',
                'HTTP_CONTENT_ENCODING': self.headers.get('Content-Encoding') or ''}).stdout
            head, _, body = got.partition(b'\r\n\r\n')
            lines = [line.split(': ', 1) for line in head.decode().split('\r\n')]
            self.send_response(next((int(v[:3]) for k, v in lines if k == 'Status'), 200))
            for key, value in lines:
                if key != 'Status':
                    self.send_header(key, value)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = answer

        def log_message(self, *words):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Far)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    count = 0

    def both(*words, inside=None, more={}):
        """The same command by either git, each in a folder of its own."""
        global count
        results = []
        for run_git in git, bgit:
            count += 1
            folder = tmp/f'n{count}'
            if inside:
                shutil.copytree(inside, folder, symlinks=True)
                got = run_git(*words, cwd=folder, ok=False, **more)
            else:
                got = run_git(*words, folder, ok=False, **more)
            results.append((got.returncode, got.stdout, state(folder) if folder.exists() else None))
        check(results[0] == results[1], words, results[0][:2], results[1][:2], got.stderr[-400:])
        return results[0], folder

    # 1. Each way to a far end that speaks v0.
    for way, options in ((f'far:{tmp}/', ()), (f'file://{tmp}/', ('-u', f'{tmp}/old')),
                         (f'http://127.0.0.1:{server.server_port}/', ())):
        for repository in 'full.git', 'empty.git', 'off.git', 'cut.git':
            url = way + repository
            asked = ['--upload-pack', options[1]] if options else []
            listed = [run_git('ls-remote', '--symref', *asked, url).stdout for run_git in (git, bgit)]
            check(listed[0] == listed[1], url, listed)
            for how in ((), ('--bare',), ('--mirror',), ('--depth', '1'), ('--no-tags', '-b', 'side'),
                        ('--shallow-exclude=side',)):
                both('clone', '-q', *options, *how, url)
        url = way + 'full.git'
        (status, _, _), first = both('clone', '-q', '--depth', '1', *options, url)
        check(status == 0, url)
        for how in ('--unshallow',), ('--deepen', '2'), ('--depth', '4'), ('origin', 'refs/tags/t2'):
            check(both('fetch', '-q', *asked, *how, inside=first)[0][0] == 0, url, how)
        # Something of its own, and something new over there.
        git('clone', '-q', work, 'near', '-b', 'side')
        git('remote', 'set-url', 'origin', url, cwd=tmp/'near')
        git('commit', '-q', '--allow-empty', '-m', 'own', cwd=tmp/'near')
        git('update-ref', 'refs/remotes/origin/main', 'origin/main~3', cwd=tmp/'near')
        both('fetch', '-q', *asked, inside=tmp/'near')
        # What was not shown is not asked for.
        hidden = git('rev-parse', 'main~4', cwd=work).stdout.strip()
        git('init', '-q', 'bare')
        got = bgit('fetch', '-q', *asked, url, hidden, cwd=tmp/'bare', ok=False)
        check(got.returncode == 1 and 'unadvertised object' in got.stderr, got.stderr)
        shutil.rmtree(tmp/'bare')
        shutil.rmtree(tmp/'near')

    # 2. Far ends that offer less.
    for caps in '', 'side-band', 'side-band-64k', 'multi_ack side-band-64k ofs-delta', 'multi_ack_detailed ofs-delta shallow':
        url = f'far:{tmp}/full.git'
        (status, _, _), folder = both('clone', '-q', '-b', 'side', '-u', f'{tmp}/plainer', url, more={'CAPS': caps})
        check(status == 0, caps)
        git('update-ref', '-d', 'refs/remotes/origin/main', cwd=folder)
        both('fetch', '-q', '--upload-pack', f'{tmp}/plainer', inside=folder, more={'CAPS': caps})
        for how, word in ('--depth=1', 'shallow'), ('--shallow-since=2001-01-01', '--shallow-since'):
            got = bgit('fetch', '-q', '--upload-pack', f'{tmp}/plainer', how, cwd=folder, ok=False, CAPS=caps)
            check(('Server does not support ' in got.stderr) == (word not in caps), caps, how, got.stderr)

    # 3. Many refs on both sides at once: nobody waits for the other forever.
    ids = [git('commit-tree', '-m', str(i), 'main^{tree}', cwd=work).stdout.strip() for i in range(40)]
    lines = ''.join(f'create refs/heads/x/{i} {ids[i % 40]}\n' for i in range(4000))
    subprocess.run([GIT, 'update-ref', '--stdin'], input=lines, text=True, cwd=work, env=ENV, check=True)
    git('pack-refs', '--all', cwd=work)
    git('clone', '-q', '--mirror', work, 'many')
    git('update-ref', '-d', 'refs/heads/main', cwd=tmp/'many')
    both('fetch', '-q', f'far:{work}', '+refs/*:refs/*', inside=tmp/'many')

    # 4. Real git in v0 and v1, fetching from this build's upload-pack.
    for version in 0, 1:
        for repository in 'full.git', 'empty.git', 'off.git', 'cut.git':
            url = f'file://{tmp}/{repository}'
            shown = [git('-c', f'protocol.version={version}', 'ls-remote', '--symref', '--upload-pack', far, url).stdout
                     for far in ('git-upload-pack', f'{tmp}/ours')]
            check(shown[0] == shown[1], shown)
            for how in ((), ('--depth', '2'), ('--shallow-exclude=side',)):
                results = []
                for far in 'git-upload-pack', f'{tmp}/ours':
                    count += 1
                    got = git('-c', f'protocol.version={version}', 'clone', '-q', '-u', far, *how, url, f'n{count}', ok=False)
                    folder = tmp/f'n{count}'
                    results.append((got.returncode, state(folder) if folder.exists() else None))
                check(results[0] == results[1], version, repository, how, got.stderr[-400:])
            if repository != 'full.git':
                continue
            # A long history of its own first, so that it takes rounds to agree.
            for far in 'git-upload-pack', f'{tmp}/ours':
                count += 1
                near = tmp/f'n{count}'
                git('clone', '-q', '-b', 'side', '--single-branch', '--no-tags', work, near)
                stream = ''.join(f'commit refs/heads/side\ncommitter A <a@bash-os.test> {1760000000 + i} +0000\n'
                                 f'data 1\nx{"from refs/heads/side^0" if not i else ""}\n'.replace('xfrom', 'x\nfrom')
                                 for i in range(200))
                subprocess.run([GIT, 'fast-import', '--quiet'], input=stream, text=True, cwd=near, env=ENV, check=True)
                git('-c', f'protocol.version={version}', 'fetch', '-q', '--upload-pack', far, url, 'main:new', cwd=near)
                check(git('rev-parse', 'new', cwd=near).stdout == git('rev-parse', 'main', cwd=work).stdout, far)
                state(near)
    heard = set((tmp/'heard').read_text().split('\n'))
    check(heard == {'', 'version=1'}, heard)
    server.shutdown()

print(f'git-old-protocol: {checks} checks passed')
