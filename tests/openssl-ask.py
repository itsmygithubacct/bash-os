#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The questions of `openssl' for a password that a signal ends.

Usage: python3 tests/openssl-ask.py [BINARY]

Whatever ends the question, the terminal shows again what is typed, and no
file is written. A trap of the shell still runs.
"""
import os
import pty
import re
import select
import signal
import sys
import tempfile
import termios
import time
from pathlib import Path

BINARY = str(Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent/'out/bash').resolve())
COMMANDS = {
    'passwd': 'openssl passwd -6',
    'enc': 'echo x > f; openssl enc -aes-256-cbc -pbkdf2 -in f -out made',
    'genpkey': 'openssl genpkey -algorithm ed25519 -aes256 -out key',
}
ENDS = {'^C': b'\x03', '^\\': b'\x1c', 'TERM': signal.SIGTERM, 'HUP': signal.SIGHUP, 'an end': b'\x04'}
failed = 0


def ask(command, answers, end, folder):
    """Echo or not at the end, the wait status and what was shown."""
    pid, terminal = pty.fork()
    if not pid:
        os.chdir(folder)
        os.execve(BINARY, [BINARY, '--norc', '--noprofile', '-c', command],
                  {'PATH': '/usr/bin:/bin', 'HOME': folder, 'TERM': 'dumb', 'LC_ALL': 'C'})
    shown, seen, left, status = b'', 0, [*answers, end], None
    limit = time.monotonic() + 20
    while time.monotonic() < limit and status is None:
        if select.select([terminal], [], [], .05)[0]:
            try:
                shown += os.read(terminal, 4096)
            except OSError:
                pass
        if left and re.search(rb'(assword|phrase): ?$', shown[seen:]) and not termios.tcgetattr(terminal)[3] & termios.ECHO:
            seen, what = len(shown), left.pop(0)
            if isinstance(what, bytes):
                os.write(terminal, what)
            else:
                os.kill(pid, what)
        done, code = os.waitpid(pid, os.WNOHANG)
        if done:
            status = code
    if status is None:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    while select.select([terminal], [], [], .1)[0]:
        try:
            shown += os.read(terminal, 4096)
        except OSError:
            break
    echo = bool(termios.tcgetattr(terminal)[3] & termios.ECHO)
    os.close(terminal)
    return echo, status, shown


def check(good, *what):
    global failed
    if not good:
        failed += 1
        print('FAIL', *what)


count = 0
with tempfile.TemporaryDirectory(prefix='openssl-ask-') as top:
    for name, command in COMMANDS.items():
        for which, end in ENDS.items():
            for answers in ([], [b'abcd\n']):
                folder = f'{top}/{count}'
                os.mkdir(folder)
                count += 1
                echo, status, shown = ask(command, answers, end, folder)
                # Interrupt keys cancel the question. HUP and TERM reach
                # the shell after the child has restored terminal echo.
                expected = -end if isinstance(end, signal.Signals) else 1
                code = os.waitstatus_to_exitcode(status) if status is not None else None
                check(echo and code == expected and not Path(folder, 'made').exists(),
                      name, which, len(answers), echo, code, shown)
    # A complete line may span several reads. The prompt must stay
    # quiet through both entries and reject a different confirmation.
    sample = b'input-' * 32
    for reply, expected in ((sample, 0), (sample + b'x', 1)):
        folder = f'{top}/line-{expected}'
        os.mkdir(folder)
        echo, status, shown = ask(COMMANDS['passwd'], [sample + b'\n'], reply + b'\n', folder)
        check(echo and status == expected << 8 and sample not in shown and b'Verifying' in shown,
              'complete line', expected, echo, status)
        count += 1
    folder = f'{top}/trap'
    os.mkdir(folder)
    echo, status, shown = ask("trap 'echo trapped' INT; " + COMMANDS['passwd'] + '; echo "then $?"', [], b'\x03', folder)
    check(echo and b'trapped' in shown and b'then ' in shown, 'a trap', echo, status, shown)
    count += 1
    # Send the signal to the shell alone. With a trap, the shell stays
    # alive, so a hangup on shell exit cannot rescue a stranded prompt.
    for which in ('TERM', 'HUP'):
        folder = f'{top}/{which}'
        os.mkdir(folder)
        command = f"trap 'echo trapped' {which}; {COMMANDS['passwd']}; echo done"
        echo, status, shown = ask(command, [], ENDS[which], folder)
        check(echo and status == 0 and shown.count(b'trapped') == 1 and b'done' in shown,
              'trap', which, echo, status, shown)
        count += 1
print(f'openssl-ask: {count - failed} of {count} checks passed')
sys.exit(failed > 0)
