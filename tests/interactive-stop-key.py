#!/usr/bin/env python3
"""usage: interactive-stop-key.py BASH

^Z, fg, bg and ^C at a prompt on a pseudo terminal, for builtins that stand in
for programs. Such a command must be a job of its own: when it stays in the
process group of the shell, ^Z stops it while the shell waits for it, and
nobody takes the terminal back. Everything happens in new folders.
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
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BASH = str(Path(sys.argv[1]).resolve())
ENV = {'PATH': '/usr/bin:/bin', 'TERM': 'xterm', 'INPUTRC': '/dev/null', 'LC_ALL': 'C', 'PS1': 'P> ', 'USER': 'user'}
# Commands that wait: for a child, for the terminal, or for a FIFO.
BLOCK = [
    'env sleep 60', 'nice sleep 60', 'nohup sleep 60', 'timeout 60 sleep 60',
    'stdbuf -o0 sleep 60', 'flock lock sleep 60', 'setsid -w sleep 60',
    'xargs', 'find . -maxdepth 0 -exec sleep 60 \\;', 'run-parts d',
    'ssh-agent sleep 60', 'mail -s subject nobody', 'sqlite3', 'bc', 'tsort',
    'cp fifo copy', 'cmp fifo s', 'diff fifo s', 'tar tf fifo', 'zstd -c fifo',
    'openssl base64', 'git hash-object --stdin', 'badblocks fifo',
    'dpkg-deb -I fifo', 'cat', 'sleep 60', 'top', 'ncdu d', 'vi s',
    'less long', '. ./commands', 'builtin find . -exec sleep 60 \\;',
    'eval "find . -exec sleep 60 \\;"',
]
# How to leave those that go on after ^C.
LEAVE = {'mail': '\x03', 'sqlite3': '\n.quit\n', 'bc': '\nquit\n', 'vi': '\x1b:q!\n', 'less': 'q'}


class Shell:
    def __init__(self):
        self.dir = tempfile.TemporaryDirectory(prefix='stop-key-')
        d = Path(self.dir.name)
        os.mkfifo(d / 'fifo')
        (d / 'd').mkdir()
        (d / 'commands').write_text('find . -exec sleep 60 \\;\n')
        (d / 'long').write_text('line\n' * 200)
        for name in ('s', 'd/part'):
            (d / name).write_text('#!/bin/sh\nsleep 60\n')
            (d / name).chmod(0o755)
        self.fd, tty = pty.openpty()
        fcntl.ioctl(tty, termios.TIOCSWINSZ, struct.pack('4H', 24, 80, 0, 0))
        self.proc = subprocess.Popen(
            [BASH, '--norc', '--noprofile', '-i'], stdin=tty, stdout=tty, stderr=tty,
            env={**ENV, 'HOME': str(d)}, cwd=d, start_new_session=True,
            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
        os.close(tty)
        self.marks = 0
        self.wait('P> ', 20)

    def wait(self, text, seconds=8.0):
        """Everything up to TEXT, or None."""
        out, end = '', time.monotonic() + seconds
        while time.monotonic() < end:
            if select.select([self.fd], [], [], 0.05)[0]:
                try:
                    out += os.read(self.fd, 65536).decode('latin1')
                except OSError:
                    break
                if re.search(text, out):
                    return out
        return None

    def keys(self, text):
        os.write(self.fd, text.encode())

    def answer(self, command='true', seconds=8.0):
        """Run COMMAND at the prompt; its output, or None if no prompt is there."""
        self.marks += 1
        self.keys(f'{command}; echo m{self.marks}_$((6*7))\n')
        return self.wait(f'm{self.marks}_42', seconds)

    def close(self):
        for p in Path('/proc').iterdir():
            if p.name.isdigit():
                try:
                    session = int((p / 'stat').read_text().rsplit(')', 1)[1].split()[3])
                    if session == self.proc.pid:
                        os.kill(int(p.name), signal.SIGKILL)
                except (OSError, IndexError, ValueError):
                    pass
        self.proc.wait()
        os.close(self.fd)
        self.dir.cleanup()


def prompt_back(shell):
    """After ^Z. The kernel empties the input of the terminal just after it has
    sent the signal, so the first line may be lost, with every shell."""
    return any(shell.answer(seconds=4) is not None for _ in range(3))


def with_shell(test):
    def run(*args):
        shell = Shell()
        try:
            return test(shell, *args)
        finally:
            shell.close()
    return run


def busy(shell):
    """The foreground process group is not the shell's."""
    end = time.monotonic() + 8
    while time.monotonic() < end:
        if os.tcgetpgrp(shell.fd) != shell.proc.pid:
            time.sleep(0.15)            # past its first signal set-up
            return True
        time.sleep(0.02)
    return False


def idle(shell, check=True):
    """The shell has the terminal again; what is typed before that may be lost."""
    end = time.monotonic() + 8
    while time.monotonic() < end:
        if os.tcgetpgrp(shell.fd) == shell.proc.pid:
            return not check or prompt_back(shell)
        time.sleep(0.02)
    return False


@with_shell
def stop(shell, command):
    shell.keys(command + '\n')
    if not busy(shell):
        return 'has no process group of its own'
    shell.keys('\x1a')
    if shell.wait('Stopped') is None:
        return 'is not stopped by ^Z'
    if not prompt_back(shell):
        return 'keeps the terminal after ^Z'
    if 'Stopped' not in (shell.answer('jobs') or ''):
        return 'is not in the job list'
    shell.keys('fg\n')
    if not busy(shell):
        return 'does not go on with fg'
    shell.keys('\x03')
    time.sleep(0.2)
    shell.keys(LEAVE.get(command.split()[0], ''))
    if not idle(shell):
        return 'keeps the terminal after ^C'
    return None


@with_shell
def background(shell):
    shell.keys('nice sleep 60\n')
    busy(shell)
    shell.keys('\x1a')
    shell.wait('Stopped')
    prompt_back(shell)
    shell.answer('bg')
    if 'Running' not in (shell.answer('jobs') or ''):
        return 'bg does not let it run'
    if 'st=0' not in (shell.answer('kill %1; echo "st=$?"') or ''):
        return 'the job is not known by its number'
    if 'Running' in (shell.answer('wait; jobs') or 'Running'):
        return 'kill does not end the job'
    return None


@with_shell
def modes(shell):
    """A line editor works on after a stop: what is typed comes back once."""
    shell.keys('bc\n')
    busy(shell)
    time.sleep(0.3)
    raw = termios.tcgetattr(shell.fd)[3]
    for back in ('fg\n', 'bg\nfg\n'):
        shell.keys('\x1a')
        if shell.wait('Stopped') is None or not prompt_back(shell):
            return 'does not stop'
        shell.keys(back)
        busy(shell)
        time.sleep(0.3)
        if termios.tcgetattr(shell.fd)[3] != raw:
            return f'other terminal modes after {back!r}'
        shell.keys('40+2\n')
        if shell.wait('42') is None:
            return f'does not read after {back!r}'
    shell.keys('quit\n')
    return None if idle(shell) else 'does not end'


@with_shell
def interrupt(shell):
    shell.keys('env sleep 60\n')
    busy(shell)
    shell.keys('\x03')
    idle(shell, False)
    out = shell.answer('echo "st=$?"')
    return None if out and 'st=130' in out else f'status after ^C: {out!r}'


@with_shell
def no_job_control(shell):
    """After "set +m" nothing could go on after a stop: only ^C counts."""
    shell.keys('set +m; env sleep 60\n')
    time.sleep(1)
    shell.keys('\x1a')
    time.sleep(0.3)
    shell.keys('\x03')
    time.sleep(0.3)
    return None if prompt_back(shell) else 'keeps the terminal after ^C'


@with_shell
def pipeline(shell):
    shell.keys('env sleep 60 | nice cat\n')
    busy(shell)
    shell.keys('\x1a')
    if shell.wait('Stopped') is None or not prompt_back(shell):
        return 'a pipeline does not stop'
    shell.keys('fg\n')
    busy(shell)
    shell.keys('\x03')
    return None if idle(shell) else 'keeps the terminal after ^C'


@with_shell
def other_places(shell):
    """What must stay as it is: status, variables, redirections, no hang."""
    checks = [
        ('env false; echo "st=$?"', 'st=1'),
        ('x=$(env echo in-sub); echo "[$x]"', r'\[in-sub\]'),
        ('printf "a b\\n" > in; cut -d" " -f2 < in', r'[\r\n]b\r'),
        ('cut -a arr -d" " -f1 in; echo "[${arr[0]}]"', r'\[a\]'),
        ('mktemp -u -v name >/dev/null; [ -n "$name" ] && echo named', r'[\r\n]named'),
        ('f() { env sh -c "exit 7"; }; f; echo "st=$?"', 'st=7'),
        ('env echo one && nice echo two', r'one\r\ntwo'),
        ('exec 9>lk; flock 9; flock -n lk true; echo "st=$?"', 'st=1'),
        ('stty -echo; stty echo; stty -a', r'[^-]echo\b'),
    ]
    for command, want in checks:
        out = shell.answer(command)
        if out is None or not re.search(want, out):
            return f'{command!r}: {out!r}'
    # reached through "builtin" there is no job; ^Z must not hang the shell
    shell.keys('builtin nice sleep 2\n')
    time.sleep(0.4)
    shell.keys('\x1a')
    return None if prompt_back(shell) else '"builtin nice" keeps the terminal'


@with_shell
def variables(shell):
    """What stores its result in a variable stays in the shell."""
    folder = Path(shell.dir.name)
    (folder / 'v').write_text('a:b\n')
    for command in ('mktemp -v n', 'mktemp -uvn', 'mktemp -quvn', 'builtin mktemp -uv n', 'stat -LA n v',
                    'builtin stat -A n v', 'realpath -qa n v', 'realpath v -a n', 'realpath -m /x -a n',
                    'jq -n 1 -V n', 'tput query cols -V n', 'cut -d: -f1 -a n v', 'ssh known-hosts verify nohost -V n'):
        out = shell.answer(f'unset n; HOME=$PWD {command} > /dev/null; echo "got=${{#n[@]}}"')
        if out is None or not re.search(r'got=[1-9]', out):
            return f'{command!r}: {out!r}'
    return None


@with_shell
def subshell(shell):
    """^C ends a command in a subshell, and the subshell, without a message."""
    for command in ('(cat fifo; echo on)', '(cp fifo c; echo on)', 'x=$(sort fifo)'):
        shell.answer()
        shell.keys(command + '\n')
        time.sleep(0.5)
        shell.keys('\x03')
        out = shell.answer('echo "st=$?"')
        if out is None:
            out = shell.answer('echo "st=$?"')
        if out is None or 'Interrupted' in out or re.search(r'^on', out, re.M):
            return f'{command!r}: {out!r}'
    return None


@with_shell
def unfinished(shell):
    """A temporary file goes when ^C ends the command that writes it."""
    folder = Path(shell.dir.name)
    (folder / 'big').write_bytes(os.urandom(1 << 20) * 48)
    (folder / 'editor').write_text('#!/bin/sh\nexec sleep 60\n')
    (folder / 'editor').chmod(0o755)
    (folder / 'tmp').mkdir()
    def names():
        return {str(p.relative_to(folder)) for p in folder.rglob('*')}
    before = names()
    for command in ('gzip -9 -k big', 'bzip2 -k big', 'xz -k big', 'zstd -19 -q -k big',
                    "sed -i 's/\\(.*\\)x\\(.*\\)y/a/' big",
                    'TMPDIR=$PWD/tmp VISUAL=$PWD/editor crontab -e'):
        shell.answer()
        shell.keys(command + '\n')
        end = time.monotonic() + 8
        while names() == before and time.monotonic() < end:
            time.sleep(0.01)
        shell.keys('\x03')
        if not idle(shell):
            return f'{command!r} keeps the terminal'
        if names() != before:
            return f'{command!r} leaves {sorted(names() - before)}'
    return None


def cooperation():
    """^C in a script: a program that handles it goes on, and so does the script."""
    program = 'bash -c "trap \'echo caught; exit 7\' INT; echo ready; read -t 20 < fifo; exit 3"'
    for wrapper in ('env', 'nice', 'nohup', 'stdbuf -oL', 'taskset -c 0', 'ionice -c 3', 'chrt -b 0',
                    'prlimit --nofile=64', 'setpriv --nnp'):
        for trap, line, want in (('', program, r'caught\s+after 7'),
                                 ("trap 'echo mine' INT; ", program, r'caught\s+mine\s+after 7'),
                                 ('', 'sh -c "echo ready; exec sleep 20"', None)):
            with tempfile.TemporaryDirectory(prefix='stop-key-') as d:
                os.mkfifo(d + '/fifo')
                keep = os.open(d + '/fifo', os.O_RDWR)
                pid, fd = pty.fork()
                if not pid:
                    os.chdir(d)
                    os.execve(BASH, ['bash', '-c', f'{trap}{wrapper} {line} | (trap "" INT; exec cat); echo "after ${{PIPESTATUS[0]}}"'
                                     if wrapper == 'nohup' else f'{trap}{wrapper} {line}; echo "after $?"'], ENV)
                out, end, sent = '', time.monotonic() + 15, False
                while time.monotonic() < end:
                    if select.select([fd], [], [], 0.05)[0]:
                        try:
                            out += os.read(fd, 4096).decode('latin1')
                        except OSError:
                            break
                    if not sent and 'ready' in out:
                        time.sleep(0.05)
                        os.write(fd, b'\x03')
                        sent = True
                else:
                    os.kill(pid, signal.SIGKILL)
                status = os.waitpid(pid, 0)[1]
                os.close(fd)
                os.close(keep)
                if wrapper == 'nohup' and (trap or not want):
                    continue
                out = out.replace('^C', '')     # the terminal may show it after the program's answer
                if want and not re.search(want, out) or not want and (
                        'after' in out or not os.WIFSIGNALED(status) or os.WTERMSIG(status) != signal.SIGINT):
                    return f'{trap}{wrapper} {line}: {out!r} {status}'
    return None


def script():
    """No job control in a script: one process group for all."""
    with tempfile.TemporaryDirectory(prefix='stop-key-') as d:
        text = ('g() { cut -d" " -f5 /proc/self/stat; }\n'
                'a=$(env cut -d" " -f5 /proc/self/stat)\n'
                'env cut -d" " -f5 /proc/self/stat > f; read -r b < f\n'
                'read -r _ _ _ _ c _ < /proc/$$/stat\n'
                '[ "$a" = "$c" ] && [ "$b" = "$c" ] && echo same\n')
        p = subprocess.run([BASH, '--norc', '-c', text], env=ENV, cwd=d,
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        return None if p.stdout == b'same\n' else f'{p.stdout!r} {p.stderr!r}'


def main():
    tests = [('^Z: ' + c, stop, (c,)) for c in BLOCK]
    tests += [('bg', background, ()), ('terminal modes', modes, ()), ('^C', interrupt, ()), ('pipeline', pipeline, ()),
              ('set +m', no_job_control, ()),
              ('other places', other_places, ()), ('script', script, ()),
              ('variables', variables, ()), ('^C in a subshell', subshell, ()),
              ('unfinished files', unfinished, ()), ('^C in a script', cooperation, ())]
    failed = 0
    with ThreadPoolExecutor(8) as pool:
        for (name, _, _), result in zip(tests, pool.map(lambda t: t[1](*t[2]), tests)):
            failed += result is not None
            print(f'PASS {name}' if result is None else f'FAIL {name}: {result}', flush=True)
    print(f'interactive-stop-key: {len(tests) - failed} passed, {failed} failed')
    return failed != 0


if __name__ == '__main__':
    sys.exit(main())
