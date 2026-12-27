#!/usr/bin/env python3
"""bsdgames-signals.py SHELL: Ctrl-C ends a game with a screen, the same game can
be started again, the terminal is as before, and the shell has its own handling
of TERM and INT again."""
import os
import pty
import select
import sys
import time
from concurrent.futures import ThreadPoolExecutor

SHELL = os.path.realpath(sys.argv[1])
GAMES = 'atc canfield hunt rain robots sail snake tetris worm worms'.split()
SCRIPT = '''trap 'echo TRAPPED' TERM
before=$(stty -g)
builtin bsdgames {0}; echo END1
builtin bsdgames {0}; echo END2
[ "$(stty -g)" = "$before" ] && echo TERMINAL
kill -TERM $$; echo AFTER
kill -INT $$; echo SURVIVED
'''


def play(game):
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(SHELL, [SHELL, '--norc', '--noprofile', '-c', SCRIPT.format(game)],
                  {'PATH': '/usr/bin:/bin', 'TERM': 'xterm', 'LC_ALL': 'C.UTF-8', 'HOME': '/nonexistent'})
    out = b''

    def read(until, seconds, size=1 << 30):
        """At most SECONDS, until the text has come or SIZE bytes."""
        nonlocal out
        end = time.time() + seconds
        while until not in out and len(out) < size and time.time() < end:
            if select.select([fd], [], [], .05)[0]:
                try:
                    out += os.read(fd, 65536)
                except OSError:
                    return

    errors = []
    size = 0
    for until in b'END1', b'END2':
        read(until, 10, size + 40)      # it has drawn something, and goes on
        if until in out:
            errors.append(f'ended by itself before {until.decode()}')
            break
        for _ in range(20):             # it may still be starting
            if until not in out:
                os.write(fd, b'\x03')
                read(until, .5)
        if until not in out:
            errors.append(f'Ctrl-C does not end it ({until.decode()})')
            break
        size = len(out)
    else:
        read(b'SURVIVED', 2)
        for text, what in ((b'TERMINAL', 'the terminal is not as before'),
                           (b'TRAPPED', 'the trap on TERM does not run'), (b'AFTER', 'TERM ended the shell')):
            if text not in out:
                errors.append(what)
        if b'SURVIVED' in out:
            errors.append('INT does not end the shell')
    try:
        os.kill(pid, 9)
    except ProcessLookupError:
        pass
    os.waitpid(pid, 0)
    os.close(fd)
    return errors


with ThreadPoolExecutor(5) as pool:
    results = dict(zip(GAMES, pool.map(play, GAMES)))
for game, errors in results.items():
    for error in errors:
        print(f'FAIL {game}: {error}')
bad = sum(map(bool, results.values()))
print(f'bsdgames-signals: {len(GAMES) - bad} of {len(GAMES)} games passed')
sys.exit(bool(bad))
