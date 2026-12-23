#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Clone, fetch, push and list refs over HTTP, against git's own server.

Usage: python3 tests/git-http.py [BINARY]

The conversation is the same protocol the other tests check over a pipe;
what is new is the envelope, so what it is checked against is git's
`http-backend`, run here behind a small CGI server on the loopback
address. Nothing outside this machine is contacted.
"""

import base64
import os
import pty
from pathlib import Path
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import termios
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parents[1]
binary = Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash')
if not binary.is_absolute():
    binary = (ROOT/binary).resolve()
GIT = shutil.which('git')
if not GIT:
    raise SystemExit('git-http: real git is required as the reference')
checks = 0

ENV = {'LC_ALL': 'C', 'TZ': 'UTC', 'GIT_CONFIG_NOSYSTEM': '1',
       'GIT_AUTHOR_NAME': 'Http Author', 'GIT_AUTHOR_EMAIL': 'author@bash-os.test',
       'GIT_AUTHOR_DATE': '1750000000 +0000',
       'GIT_COMMITTER_NAME': 'Http Committer', 'GIT_COMMITTER_EMAIL': 'committer@bash-os.test',
       'GIT_COMMITTER_DATE': '1750000100 +0000'}


def check(condition, *context):
    global checks
    assert condition, context
    checks += 1


def git(directory, *args, check_status=True, env=None):
    result = subprocess.run([GIT, '-C', str(directory), *map(str, args)],
                            capture_output=True, timeout=300,
                            env={**os.environ, **ENV, 'HOME': str(directory), **(env or {})})
    if check_status:
        assert result.returncode == 0, (args, result.returncode, result.stderr[:400])
    return result


def bgit(*args, cwd, status=0, **env):
    """Run the git builtin with an empty PATH, as a bash-os user would."""
    result = subprocess.run(
        [str(binary), '--noprofile', '--norc', '-c', 'PATH=; git "$@"', 'git', *map(str, args)],
        capture_output=True, timeout=300, cwd=str(cwd),
        env={**ENV, 'HOME': str(cwd), 'PATH': '', **env},
        start_new_session=True)
    assert result.returncode == status, (args, result.returncode,
                                         result.stdout[:200], result.stderr[:400])
    return result


def at_terminal(answers, *args, cwd):
    """Run the git builtin at a terminal of its own and type ANSWERS.

    Returns the status, what the terminal showed, and for each answer whether
    the terminal would show it."""
    pid, fd = pty.fork()
    if not pid:
        os.chdir(cwd)
        # A suite in the background may have been told to ignore it.
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        os.execve(str(binary), ['bash', '--noprofile', '--norc', '-c',
                                'git "$@" < /dev/null; s=$?; echo; exit $s', 'git', *args],
                  {**ENV, 'HOME': str(cwd), 'PATH': ''})
    shown, seen, answers, until = [], b'', list(answers), time.time() + 60
    while time.time() < until:
        if not select.select([fd], [], [], 1)[0]:
            continue
        try:
            part = os.read(fd, 4096)
        except OSError:
            break
        seen += part
        if not part:
            break
        if answers and seen.endswith(b"': "):
            shown.append(bool(termios.tcgetattr(fd)[3] & termios.ECHO))
            os.write(fd, answers.pop(0))
    else:
        os.kill(pid, 9)
    os.close(fd)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), seen, shown


def locked_proxy():
    """A proxy that always asks for a login, and so never passes anything on."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            seen.append(self.headers.get('Proxy-Authorization'))
            self.send_response(407)
            self.send_header('Proxy-Authenticate', 'Basic realm="proxy"')
            self.send_header('Content-Length', '0')
            self.end_headers()

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.seen = seen
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def send_on(address, wants=None):
    """A server that sends every GET on to ADDRESS and takes nothing else.
    With WANTS, a name and secret, it does so only for those."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            import base64
            offered = self.headers.get('Authorization')
            seen.append(offered)
            if wants and offered != 'Basic ' + base64.b64encode(wants.encode()).decode():
                self.send_response(401)
                self.send_header('WWW-Authenticate', 'Basic realm="front"')
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            self.send_response(301)
            self.send_header('Location', address + self.path)
            self.send_header('Content-Length', '0')
            self.end_headers()

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.seen = seen
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def serve(root, wants=None, name_the_service=False, only=None):
    """git http-backend behind an HTTP server, as git's own tests run it.

    Anything under /private.git needs the name and secret in WANTS, so
    that what this build does about being asked for one can be checked. With
    ONLY, a method, any other gets in without them.

    With NAME_THE_SERVICE the version-2 advertisement is prefixed with the
    `# service=` line and the flush after it, which git's own backend
    leaves out and which the servers of at least one large forge put in.
    A client has to read both.
    """
    seen = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def refuse(self):
            body = b'no\n'
            self.send_response(401)
            self.send_header('WWW-Authenticate', 'Basic realm="git"')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def backend(self, body=b''):
            seen.append(dict(self.headers))
            if (wants and self.path.startswith('/private.git') and
                    only in (None, self.command)):
                offered = self.headers.get('Authorization', '')
                import base64
                expected = 'Basic ' + base64.b64encode(wants.encode()).decode()
                if offered != expected:
                    self.refuse()
                    return
            path, _, query = self.path.partition('?')
            env = {
                'GIT_PROJECT_ROOT': str(root),
                'GIT_HTTP_EXPORT_ALL': '1',
                'PATH_INFO': path,
                'QUERY_STRING': query,
                'REQUEST_METHOD': self.command,
                'CONTENT_TYPE': self.headers.get('Content-Type', ''),
                'CONTENT_LENGTH': str(len(body)),
                'REMOTE_ADDR': self.client_address[0],
                'REMOTE_USER': 'someone',
                'PATH': os.environ.get('PATH', ''),
                **ENV,
            }
            if self.headers.get('Git-Protocol'):
                env['GIT_PROTOCOL'] = self.headers['Git-Protocol']
            done = subprocess.run([GIT, 'http-backend'], input=body,
                                  capture_output=True, env=env, timeout=300)
            head, sep, payload = done.stdout.partition(b'\r\n\r\n')
            if not sep:
                head, sep, payload = done.stdout.partition(b'\n\n')
            status, headers = 200, []
            for line in head.replace(b'\r\n', b'\n').split(b'\n'):
                if not line:
                    continue
                name, _, value = line.partition(b':')
                if name.decode().strip().lower() == 'status':
                    status = int(value.split()[0])
                else:
                    headers.append((name.decode().strip(), value.decode().strip()))
            if (name_the_service and self.command == 'GET' and
                    b'version 2' in payload[:64]):
                line = b'# service=git-upload-pack\n'
                payload = (b'%04x' % (len(line) + 4)) + line + b'0000' + payload
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header('Content-Length', str(len(payload)))
            self.send_header('Set-Cookie', 'visit=1; Path=/')
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            self.backend()

        def do_POST(self):
            self.backend(self.rfile.read(int(self.headers.get('Content-Length', 0))))

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.seen = seen
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


with tempfile.TemporaryDirectory(prefix='git-http-') as name:
    tmp = Path(name)
    served = tmp/'served'
    served.mkdir()
    repo = tmp/'repo'
    repo.mkdir()
    git(repo, 'init', '-q', '-b', 'main')
    (repo/'a.txt').write_text('one\n')
    git(repo, 'add', 'a.txt')
    git(repo, 'commit', '-q', '-m', 'the first commit')
    git(repo, 'branch', 'other')
    git(repo, 'tag', '-a', 'v1', '-m', 'an annotated tag')
    git(tmp, 'clone', '-q', '--bare', str(repo), str(served/'far.git'))
    git(served/'far.git', 'config', 'http.receivepack', 'true')

    git(tmp, 'clone', '-q', '--bare', str(repo), str(served/'private.git'))
    server = serve(served, wants='someone:a-secret')
    odd_server = serve(served, wants='us er@x:p:a/%@')
    odd_host = f'127.0.0.1:{odd_server.server_address[1]}'
    url = f'http://127.0.0.1:{server.server_address[1]}/far.git'
    try:
        # What the far end has, asked for over HTTP: git's answer and this
        # build's, which are the same answer.
        theirs = git(tmp, 'ls-remote', '--symref', url).stdout
        ours = bgit('ls-remote', '--symref', url, cwd=tmp).stdout
        check(ours == theirs, 'ls-remote over http', ours[:200], theirs[:200])

        # A clone over HTTP, against git's clone of the same URL.
        reference = tmp/'reference'
        git(tmp, 'clone', '-q', url, str(reference))
        mine = tmp/'mine'
        cloned = bgit('clone', url, str(mine), cwd=tmp)
        check(b"Cloning into" in cloned.stderr, 'it says what it is doing',
              cloned.stderr[:200])
        check(git(mine, 'log', '--format=%H %s').stdout
              == git(reference, 'log', '--format=%H %s').stdout, 'cloned over http')
        check(git(mine, 'for-each-ref', '--format=%(refname)').stdout
              == git(reference, 'for-each-ref', '--format=%(refname)').stdout,
              'with the refs git lays down')
        check(git(mine, 'fsck', '--no-progress', '--strict').returncode == 0,
              'and nothing missing behind them')
        check((mine/'a.txt').read_text() == 'one\n', 'and a working tree')

        # The far end moves, and a fetch over HTTP brings only that.
        (repo/'a.txt').write_text('one\ntwo\n')
        git(repo, 'commit', '-q', '-am', 'the second commit')
        git(repo, 'push', '-q', str(served/'far.git'), 'main')
        fetched = bgit('fetch', cwd=mine)
        check(f'From {url.removesuffix(".git")}\n'.encode() in fetched.stderr, 'fetch says where from',
              fetched.stderr[:200])
        check(git(mine, 'rev-parse', 'refs/remotes/origin/main').stdout
              == git(served/'far.git', 'rev-parse', 'main').stdout,
              'and brought the branch up to date')

        # And a push over HTTP moves the far end.
        git(mine, 'merge', '-q', '--ff-only', 'origin/main')
        (mine/'a.txt').write_text('one\ntwo\nthree\n')
        git(mine, 'commit', '-q', '-am', 'the third commit')
        pushed = bgit('push', 'origin', 'main', cwd=mine)
        check(f'To {url}'.encode() in pushed.stderr, 'push says where to',
              pushed.stderr[:200])
        check(git(served/'far.git', 'rev-parse', 'main').stdout
              == git(mine, 'rev-parse', 'main').stdout, 'and the far end moved')
        check(git(served/'far.git', 'fsck', '--no-progress', '--strict').returncode == 0,
              'with everything it needs')
        again = bgit('push', 'origin', 'main', cwd=mine)
        check(b'Everything up-to-date' in again.stderr, 'and nothing the next time',
              again.stderr[:200])

        # A history too big to explode arrives as a pack, over HTTP as over
        # anything else.
        big = tmp/'big'
        big.mkdir()
        git(big, 'init', '-q', '-b', 'main')
        for revision in range(40):
            (big/'a.txt').write_text(f'{revision}\n' * (revision + 1))
            (big/'b.txt').write_text(f'other {revision}\n')
            git(big, 'add', '.')
            git(big, 'commit', '-q', '-m', f'commit {revision}')
        git(tmp, 'clone', '-q', '--bare', str(big), str(served/'big.git'))
        big_url = f'http://127.0.0.1:{server.server_address[1]}/big.git'
        big_clone = tmp/'big-clone'
        bgit('clone', big_url, str(big_clone), cwd=tmp)
        packs = sorted((big_clone/'.git/objects/pack').glob('*.pack'))
        check(len(packs) == 1, 'a big clone keeps its pack', [p.name for p in packs])
        loose = [path for path in (big_clone/'.git/objects').iterdir()
                 if path.is_dir() and len(path.name) == 2]
        check(not loose, 'and explodes nothing', loose)
        check(git(big_clone, 'log', '--format=%H').stdout
              == git(big, 'log', '--format=%H').stdout, 'with the whole history')
        check(git(big_clone, 'fsck', '--no-progress', '--strict').returncode == 0,
              'which git reads out of the pack')

        # A far end that wants a name and secret. Without one this build
        # says so rather than hanging about for a terminal it has not got.
        private = f'http://127.0.0.1:{server.server_address[1]}/private.git'
        bare = tmp/'bare-handed'
        bare.mkdir()
        result = bgit('ls-remote', private, cwd=bare, status=128)
        check(b'could not read Username' in result.stderr,
              'a far end that wants a name', result.stderr[:200])

        # With one, from the file `credential.helper store` keeps them in.
        holder = tmp/'holder'
        holder.mkdir()
        host = f'127.0.0.1:{server.server_address[1]}'
        (holder/'.git-credentials').write_text(f'http://someone:a-secret@{host}\n')
        (holder/'.gitconfig').write_text('[credential]\n\thelper = store\n')
        listed = bgit('ls-remote', private, cwd=holder)
        check(listed.stdout == git(tmp, 'ls-remote', str(served/'private.git')).stdout,
              'and with one, the refs come back', listed.stdout[:200])
        cloned = tmp/'from-private'
        bgit('clone', private, str(cloned), cwd=holder)
        check(git(cloned, 'log', '--format=%H').stdout
              == git(served/'private.git', 'log', '--format=%H').stdout,
              'and a clone of it')

        # A secret that is not the right one is told apart from having none.
        wrong = tmp/'wrong'
        wrong.mkdir()
        (wrong/'.git-credentials').write_text(f'http://someone:not-it@{host}\n')
        (wrong/'.gitconfig').write_text('[credential]\n\thelper = store\n')
        result = bgit('ls-remote', private, cwd=wrong, status=128)
        check(b'Authentication failed' in result.stderr, 'a secret that is wrong',
              result.stderr[:200])

        # What is kept for one host is not sent to another whose path has
        # an @ and the name of the first in it, nor shown in a message.
        other = tmp/'other'
        other.mkdir()
        (other/'.git-credentials').write_text('http://someone:a-secret@host.example\n')
        (other/'.gitconfig').write_text('[credential]\n\thelper = store\n')
        before = len(server.seen)
        result = bgit('ls-remote', f'http://{host}/private.git/x@host.example', cwd=other,
                      status=128)
        check(len(server.seen) > before and
              not any(headers.get('Authorization') for headers in server.seen[before:]),
              'a secret stays with its host', result.stderr[:200])
        result = bgit('ls-remote', f'http://someone:not-it@{host}/private.git', cwd=bare,
                      status=128)
        check(b'not-it' not in result.stderr, 'no secret in a message', result.stderr[:200])

        # What an address cannot hold is written as %XX, in the address and in
        # the store. What was accepted is kept there, for its owner alone, what
        # was refused goes, and the entries of others stay.
        odd = tmp/'odd'
        odd.mkdir()
        store = odd/'.git-credentials'
        (odd/'.gitconfig').write_text('[credential]\n\thelper = store\n')
        odd_url = f'http://us%20er%40x:p%3aa%2F%25%40@{odd_host}/private.git'
        bare_url = f'http://{odd_host}/private.git'
        bgit('ls-remote', odd_url, cwd=odd)
        entry = 'http://us%20er%40x:p%3aa%2f%25%40@' + odd_host.replace(':', '%3a')
        check(store.read_text() == entry + '\n' and store.stat().st_mode & 0o777 == 0o600,
              'what was accepted is kept', store.read_text())
        bgit('ls-remote', bare_url, cwd=odd)
        bgit('ls-remote', f'http://us%20er%40x@{odd_host}/private.git', cwd=odd)
        result = bgit('ls-remote', f'http://else@{odd_host}/private.git', cwd=odd, status=128)
        check(b"could not read Password for 'http://else@" in result.stderr,
              'the name in the address decides', result.stderr[:200])
        store.write_text(f'# mine\nhttp://a:b@c\nhttp://us%20er%40x:old@{odd_host}\n{entry}\n')
        store.chmod(0o644)
        result = bgit('ls-remote', bare_url, cwd=odd, status=128)
        check(b'Authentication failed' in result.stderr and
              store.read_text() == f'# mine\nhttp://a:b@c\n{entry}\n',
              'what was refused goes', store.read_text())
        bgit('ls-remote', bare_url, cwd=odd)
        check(store.read_text() == f'{entry}\n# mine\nhttp://a:b@c\n' and
              store.stat().st_mode & 0o777 == 0o600, 'and the next is used', store.read_text())
        result = bgit('ls-remote', f'http://a%0ab:c@{odd_host}/private.git', cwd=odd, status=128)
        check(b'contains a newline in its username' in result.stderr, 'no newline in a name',
              result.stderr[:200])

        # A helper that is a program: asked, told how it went, and one that
        # says nothing passed over.
        helped = tmp/'helped'
        helped.mkdir()
        program = helped/'a helper'
        program.write_text(f'''#!{binary}
printf '[%s]\\n' "$*" >> "$HOME/log"
while IFS= read -r line; do printf '%s\\n' "$line"; done >> "$HOME/log"
[[ ${{@: -1}} != get ]] || printf 'username=someone\\npassword=%s\\n' "$SECRET"
''')
        program.chmod(0o755)
        (helped/'.gitconfig').write_text(
            f'''[credential]
\thelper = "!:"
\thelper = "{str(program).replace(" ", chr(92) * 2 + " ")} --with 'two words'"
''')
        log = helped/'log'
        bgit('ls-remote', private, cwd=helped, SECRET='a-secret')
        about = f'protocol=http\nhost={host}\n'
        check(log.read_text() == f'[--with two words get]\n{about}wwwauth[]=Basic realm="git"\n'
              f'[--with two words store]\n{about}username=someone\npassword=a-secret\n',
              'a helper is asked and told', log.read_text())
        log.unlink()
        result = bgit('ls-remote', private, cwd=helped, status=128, SECRET='not-it')
        check(b'Authentication failed' in result.stderr and
              '[--with two words erase]' in log.read_text() and
              '[--with two words store]' not in log.read_text(),
              'and told what was refused', log.read_text())

        # Who is asked: a program first, with the name in the second question.
        asker = helped/'asker'
        asker.write_text(f'''#!{binary}
printf '%s|\\n' "$@" >> "$HOME/asked"
case $1 in Username*) echo someone;; *) printf 'a-secret\\nmore\\n';; esac
''')
        asker.chmod(0o755)
        (helped/'.gitconfig').write_text(f'[core]\n\taskPass = {asker}\n')
        questions = (f"Username for 'http://{host}': |\n"
                     f"Password for 'http://someone@{host}': |\n")
        bgit('ls-remote', private, cwd=helped, SSH_ASKPASS='/nobody')
        check((helped/'asked').read_text() == questions, 'core.askPass',
              (helped/'asked').read_text())
        result = bgit('ls-remote', private, cwd=helped, status=128, GIT_ASKPASS='',
                      GIT_TERMINAL_PROMPT='0')
        check(b'terminal prompts disabled' in result.stderr and
              (helped/'asked').read_text() == questions, 'GIT_ASKPASS goes before it',
              result.stderr[:200])

        # ~/.netrc has it before any helper is asked, once the server wants one.
        rc = tmp/'netrc'
        rc.mkdir()
        (rc/'.netrc').write_text('machine other.example login someone password no\n'
                                 'machine 127.0.0.1 login someone password a-secret\n')
        (rc/'.gitconfig').write_text('[credential]\n\thelper = "!echo asked > ~/asked; :"\n')
        server.seen.clear()
        listed = bgit('ls-remote', private, cwd=rc)
        check(b'refs/heads/main' in listed.stdout and not (rc/'asked').exists() and
              'Authorization' not in server.seen[0], 'a login from ~/.netrc', listed.stderr)
        server.seen.clear()
        bgit('ls-remote', f'http://nobody@{host}/private.git', cwd=rc, status=128,
             GIT_TERMINAL_PROMPT='0')
        guesses = {'Basic ' + base64.b64encode(f'{name}:a-secret'.encode()).decode()
                   for name in ('nobody', 'someone')}
        check((rc/'asked').exists() and
              not any(h.get('Authorization') in guesses for h in server.seen),
              'not the password of another name')

        # Cookies are kept for one command, with http.cookieFile, and may be saved.
        jar = tmp/'jar'
        jar.mkdir()
        for text, sent, kept in (('', [None, None], None),
                                 ('[http]\n\tcookieFile =\n', [None, 'visit=1'], None),
                                 (f'[http]\n\tcookieFile = {jar}/a=b\n', ['old=1', 'both'], 'old'),
                                 (f'[http]\n\tcookieFile = {jar}/a=b\n\tsaveCookies = true\n',
                                  ['old=1', 'both'], 'visit')):
            (jar/'a=b').write_text('127.0.0.1\tFALSE\t/\tFALSE\t0\told\t1\n')
            (jar/'.gitconfig').write_text(text)
            server.seen.clear()
            bgit('ls-remote', f'http://{host}/far.git', cwd=jar)
            got = [h.get('Cookie') for h in server.seen]
            got = ['both' if one and 'old=1' in one and 'visit=1' in one else one for one in got]
            check(got == sent, 'cookies of a server', text, got)
            check(kept != 'visit' or 'visit' in (jar/'a=b').read_text(), 'cookies saved')
            check(kept != 'old' or 'visit' not in (jar/'a=b').read_text(), 'cookies not saved')

        # And at last the terminal, which does not show the password and is
        # left as it was, also by a key that stops git.
        status, said, shown = at_terminal([b'someone\n', b'a-secret\n'], 'ls-remote', private,
                                          cwd=bare)
        check(status == 0 and shown == [True, False] and b'refs/heads/main' in said and
              b'a-secret' not in said, 'asked at the terminal', status, said, shown)
        status, said, shown = at_terminal([b'someone\n', b'a-sec\x03'], 'ls-remote', private,
                                          cwd=bare)
        check(status in (-2, 130) and b'refs/' not in said, 'stopped at the terminal', status, said)

        # What is kept in memory is there for the next one, and not on disk.
        minder = tmp/'minder'
        minder.mkdir()
        (minder/'.gitconfig').write_text('[credential]\n\thelper = cache --timeout=60\n')
        bgit('ls-remote', f'http://someone:a-secret@{host}/private.git', cwd=minder)
        try:
            bgit('ls-remote', private, cwd=minder)
            folder = minder/'.cache/git/credential'
            check(folder.stat().st_mode & 0o777 == 0o700, 'nobody else gets in')
            check(not any(b'a-secret' in p.read_bytes() for p in minder.rglob('*')
                          if p.is_file()), 'a cached secret is not on disk')
        finally:
            # A caller that sends nonsense gets nothing, and ends nothing.
            with socket.socket(socket.AF_UNIX) as line:
                line.connect(str(folder/'socket'))
                line.sendall(b'action=get\ntimeout=9\nurl=http://a%0ab@h\n')
                line.shutdown(socket.SHUT_WR)
                line.recv(100)
            again = bgit('ls-remote', url, cwd=minder)
            check(b'refs/heads/main' in again.stdout, 'a bad request does not end the cache')
            bgit('credential-cache', 'exit', cwd=minder)
        result = bgit('ls-remote', private, cwd=minder, status=128, GIT_TERMINAL_PROMPT='0')
        check(b'could not read Username' in result.stderr, 'and forgotten', result.stderr[:200])

        # One that asks for nothing does not see what the address holds, and
        # settings may be for all hosts of a kind.
        seen_before = len(server.seen)
        bgit('ls-remote', f'http://someone:a-secret@{host}/far.git', cwd=bare)
        check(len(server.seen) > seen_before and
              not any('Authorization' in one for one in server.seen[seen_before:]),
              'a password is only sent when asked for')
        wild = tmp/'wild'
        wild.mkdir()
        (wild/'.gitconfig').write_text('[credential "http://127.*.0.*:%s"]\n\thelper = store\n'
                                       % server.server_address[1])
        (wild/'.git-credentials').write_text(f'http://someone:a-secret@{host}\n')
        bgit('ls-remote', private, cwd=wild)

        # A server that sends on: what follows goes there, and the password
        # is asked and sent for the place it ends at.
        there = f'localhost:{server.server_address[1]}'
        porch = send_on(f'http://{there}')
        try:
            (helped/'asked').unlink()
            moved = tmp/'moved'
            first = f'http://127.0.0.1:{porch.server_address[1]}/private.git'
            result = bgit('clone', first, str(moved), cwd=helped)
            check(porch.seen == [None] and
                  (helped/'asked').read_text() == questions.replace(host, there),
                  'the password goes where the repository is', porch.seen,
                  (helped/'asked').read_text())
            check(git(moved, 'log', '--format=%H').stdout
                  == git(served/'private.git', 'log', '--format=%H').stdout and
                  git(moved, 'config', 'remote.origin.url').stdout.decode().strip() == first,
                  'and all of it comes')
            result = bgit('-c', 'http.followRedirects=false', 'ls-remote', first, cwd=helped,
                          status=128)
            check(b'301' in result.stderr, 'or it is not followed', result.stderr[:200])
        finally:
            porch.shutdown()

        # A secret in the address stays in the configuration, and does not get
        # into reflogs, FETCH_HEAD, messages and the commits of a merge.
        kept = tmp/'kept'
        named = f'http://someone:a-secret@{host}/private.git'
        said = bgit('clone', named, str(kept), cwd=bare).stderr
        git(kept, 'commit', '-q', '--allow-empty', '-m', 'here')
        git(served/'private.git', 'update-ref', 'refs/heads/side', git(
            served/'private.git', 'commit-tree', '-m', 'there', 'HEAD^{tree}',
            '-p', 'HEAD').stdout.decode().strip())
        for words in (('fetch',), ('fetch', named, 'side'), ('fetch', named, 'side:new'),
                      ('pull', '--no-rebase', named, 'side')):
            said += bgit(*words, cwd=kept).stderr
        said += git(kept, 'log', '--format=%B').stdout + git(kept, 'reflog').stdout
        check(b"Merge branch 'side' of http://" + host.encode() + b'/private' in said,
              'a merge of an address', said[-400:])
        check(b'a-secret' not in said, 'a secret in an address is not said', said[-600:])
        held = [str(p.relative_to(kept)) for p in kept.rglob('*')
                if p.is_file() and b'a-secret' in p.read_bytes()]
        check(held == ['.git/config'], 'nor written down again', held)

        # What http.extraHeader says is said with every request.
        marked = tmp/'marked'
        marked.mkdir()
        (marked/'.gitconfig').write_text(
            '[http]\n\textraHeader = X-Bash-Os: hello\n')
        before = len(server.seen)
        bgit('ls-remote', url, cwd=marked)
        check(any(headers.get('X-Bash-Os') == 'hello'
                  for headers in server.seen[before:]),
              'an extra header reaches the far end',
              [h.get('X-Bash-Os') for h in server.seen[before:]])

        # Settings for one address are for that one, wherever a server sends to.
        other = serve(served)
        try:
            port, port2 = server.server_address[1], other.server_address[1]
            here, there = f'http://127.0.0.1:{port}', f'http://127.0.0.1:{port2}'
            scoped = tmp/'scoped'
            scoped.mkdir()

            def headers_of(text, address=url, *more):
                (scoped/'.gitconfig').write_text(text)
                before, before2 = len(server.seen), len(other.seen)
                bgit(*more, 'ls-remote', address, cwd=scoped)
                return ({h.get('X-Bash-Os') for h in server.seen[before:]},
                        {h.get('X-Bash-Os') for h in other.seen[before2:]})

            only = '[http "%s"]\n\textraHeader = X-Bash-Os: %s\n'
            check(headers_of(only % (here, 'one') + only % (there, 'two')) == ({'one'}, set()),
                  'a header for one address')
            check(headers_of(only % (there, 'two')) == ({None}, set()),
                  'a header for another address stays out')
            check(headers_of(only % (here + '/fa', 'part')) == ({None}, set()),
                  'a part of a folder name is another folder')
            check(headers_of('[http]\n\textraHeader = X-Bash-Os: all\n\textraHeader =\n') ==
                  ({None}, set()), 'an empty header takes back those before it')
            # An address with a bare % has no settings of its own, but the others.
            (scoped/'.gitconfig').write_text('[http]\n\textraHeader = X-Bash-Os: all\n')
            server.seen.clear()
            bgit('ls-remote', f'{here}/a%b.git', cwd=scoped, status=128)
            check([h.get('X-Bash-Os') for h in server.seen] == ['all'], 'a bare % in an address')
            (scoped/'secret').write_text('X-Secret: 1\n')
            (scoped/'.gitconfig').write_text(f'[http]\n\textraHeader = @{scoped}/secret\n')
            server.seen.clear()
            bgit('ls-remote', url, cwd=scoped)
            check(server.seen and not any(h.get('X-Secret') for h in server.seen),
                  'a header is not a file to be sent')
            # A proxy for one address: the other server takes the part of it.
            server.seen.clear()
            other.seen.clear()
            (scoped/'.gitconfig').write_text(f'[http "http://none.invalid"]\n\tproxy = {there}\n')
            bgit('ls-remote', url, cwd=scoped)
            check(server.seen and not other.seen, 'a proxy for another address is not asked')
            # It is no proxy and has nothing to say; that it was asked is enough.
            bgit('ls-remote', 'http://none.invalid/far.git', cwd=scoped, status=128, no_proxy='')
            check(other.seen, 'a proxy for an address is asked for it')
            # One with a login gets it once it asks, not with the first request.
            gate = locked_proxy()
            try:
                address = f'http://u:p@127.0.0.1:{gate.server_address[1]}'
                bgit('-c', f'http.proxy={address}', 'ls-remote', 'http://none.invalid/far.git',
                     cwd=bare, status=128, no_proxy='', GIT_TERMINAL_PROMPT='0')
                check(gate.seen == [None, 'Basic dTpw'], 'the login of a proxy', gate.seen)
            finally:
                gate.shutdown()
            # That a request was sent on is said, but not with -q.
            porch = send_on(f'http://127.0.0.1:{server.server_address[1]}')
            try:
                moved = f'http://127.0.0.1:{porch.server_address[1]}/far.git'
                for words, said in ((['ls-remote'], True), (['ls-remote', '-q'], False)):
                    result = bgit(*words, moved, cwd=bare)
                    check((b'redirecting to' in result.stderr) == said, 'word of a redirect',
                          words, result.stderr)
            finally:
                porch.shutdown()
            result = bgit('-c', 'http.pinnedPubkey=sha256//AAAA', 'ls-remote',
                          'https://127.0.0.1:1/far.git', cwd=scoped, status=128)
            check(b'innedpubkey' in result.stderr, 'what cannot be done is said', result.stderr)
        finally:
            other.shutdown()

        # Closed descriptors: what is opened instead must not take their numbers.
        for closed in ('<&-', '<&- 2>&-', '0<&- 1>&2 2>&-'):
            result = subprocess.run([str(binary), '--noprofile', '--norc', '-c',
                                     f'PATH=; git ls-remote "$0" {closed}', url],
                                    capture_output=True, timeout=60, cwd=str(tmp),
                                    env={**ENV, 'HOME': str(tmp), 'PATH': ''})
            check(result.returncode == 0 and b'refs/heads/main' in result.stdout + result.stderr,
                  f'ls-remote with {closed}', result)

        # An address with nothing behind it is refused, not half-cloned.
        missing = f'http://127.0.0.1:{server.server_address[1]}/nothing.git'
        result = bgit('ls-remote', missing, cwd=tmp, status=128)
        check(b'fatal:' in result.stderr and b'nothing.git' in result.stderr,
              'a URL with no repository behind it', result.stderr[:200])
    finally:
        server.shutdown()

    # Reading is free there, and only the request after it is asked for a
    # password. One from the address that was not asked for, or is refused, is
    # not stored and does not take the place of the one that is there.
    late = serve(served, wants='someone:a-secret', only='POST')
    try:
        host = f'127.0.0.1:{late.server_address[1]}'
        keeper = tmp/'keeper'
        keeper.mkdir()
        store = keeper/'.git-credentials'
        (keeper/'.gitconfig').write_text('[credential]\n\thelper = store\n')
        good = f'http://someone:a-secret@{host}\n'
        for kept in good, '':
            for path, given, status, after in (
                    ('private.git', 'someone:not-it', 128, kept),
                    ('far.git', 'someone:not-it', 0, kept),
                    ('private.git', 'someone:a-secret', 0, good)):
                store.write_text(kept)
                bgit('ls-remote', f'http://{given}@{host}/{path}', cwd=keeper, status=status)
                now = store.read_text().replace('%3a', ':')
                check(now == after, 'what is stored', path, given, kept, now)

        # A host in front that asks for a login of its own, takes it and sends
        # on to this one. This one is asked for in its own right, sees nothing
        # of the other's login, and none that is stored for it goes for a
        # request that never carried it.
        front = send_on(f'http://{host}', wants='door:front')
        try:
            first = f'127.0.0.1:{front.server_address[1]}'
            door = f'http://door:front@{first}\n'
            wrong = f'http://someone:not-it@{host}\n'
            second = f'http://another:one@{host}\n'
            for kept, status, after in (
                    (door + good, 0, {door, good}),
                    (door + good + second, 0, {door, good, second}),
                    (door + second + wrong, 128, None),
                    (door, 128, {door})):
                store.write_text(kept)
                late.seen.clear()
                asked = bgit('ls-remote', f'http://{first}/private.git', cwd=keeper,
                             status=status, GIT_TERMINAL_PROMPT='0')
                now = set(store.read_text().replace('%3a', ':').splitlines(True))
                if after is None:
                    # The one that was shown and refused goes, and only that.
                    check(door in now and len(now) == 2, 'only the refused login goes', now)
                else:
                    check(now == after, 'what is stored behind a host in front', kept, now)
                if kept == door:
                    check(b"could not read Username for 'http://%s" % host.encode()
                          in asked.stderr, 'the second host is asked for', asked.stderr)
                import base64
                shown = base64.b64encode(b'door:front').decode()
                check(not any(shown in head.get('Authorization', '') for head in late.seen),
                      'the login of the first host stays there')
        finally:
            front.shutdown()
    finally:
        late.shutdown()

    # A server that names the service before saying what it can do, which
    # git's own backend does not and the large forges do. The client has
    # to read past that line to the version-2 advertisement behind it.
    forge = serve(served, name_the_service=True)
    try:
        url = f'http://127.0.0.1:{forge.server_address[1]}/far.git'
        listed = bgit('ls-remote', url, cwd=tmp)
        check(b'refs/heads/main' in listed.stdout,
              'ls-remote past a named service', listed.stdout[:200])
        cloned = tmp/'from-forge'
        bgit('clone', '-q', url, str(cloned), cwd=tmp)
        check((cloned/'a.txt').is_file(), 'clone past a named service',
              sorted(p.name for p in cloned.iterdir()))
        check(git(cloned, 'fsck', '--no-progress', '--strict').returncode == 0,
              'what it cloned that way is sound')
    finally:
        forge.shutdown()

print(f'git-http: {checks} checks passed')
