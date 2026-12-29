#!/usr/bin/env python3
"""A stand-in for the adapter: three local shells that differ in one variable.

FIXTURE/TARGET.mode says how a connection goes, FIXTURE/build.status how a
build ends, and FIXTURE/shell may name another Bash for the last two targets.
What happens is written to FIXTURE/adapter.log.
"""
import os
from pathlib import Path
import signal
import sys
import time

fixture = Path(sys.argv[1])
words = sys.argv[2:]


def log(text):
    with open(fixture / 'adapter.log', 'a') as f:
        f.write(text + '\n')


def mode(name, default):
    try:
        return (fixture / name).read_text().strip()
    except FileNotFoundError:
        return default


log(' '.join(words))
if words[0] == 'connect' and len(words) == 2:
    target = words[1]
    how = mode(target + '.mode', 'shell')
    print('fixture', target, how, flush=True)
    if how == 'fail':
        sys.exit(9)
    if how == 'mute':           # never gets to a shell: records what it is sent
        os.set_blocking(0, True)
        signal.signal(signal.SIGINT, lambda *_: (log(target + ' got INT'), os._exit(7)))
        while True:
            log(f'{target} read {os.read(0, 4096)!r}')
    if how == 'old':
        print(f'\033]7733;{os.environ["TWIN3_TOKEN"]};hello;0;x\007', flush=True)
        time.sleep(60)
    home = fixture / ('home-' + target)
    home.mkdir(exist_ok=True)
    os.chdir(home)
    shell = '/bin/bash' if target == 'debian' else mode('shell', '/bin/bash')
    os.execve(shell, ['bash', '--noprofile', '--rcfile', os.environ['TWIN3_INIT'], '-i'], {
        'TWIN3_TREE': mode(target + '.tree', '' if target == 'debian' else 'a' * 40),
        'TWIN3_TOKEN': os.environ['TWIN3_TOKEN'], 'TERM': os.environ['TERM'], 'HOME': str(home),
        'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'PS1': '$ ', 'WHERE': target, 'HISTFILE': '/dev/null',
        'KIND': 'debian' if target == 'debian' else 'bash-os'})
if words in (['rebuild', 'all'], ['rebuild', 'pogo'], ['rebuild', 'bash-os'],
             ['update', 'all'], ['update', 'all', '--dev'], ['update', 'all', '--twin']):
    assert 'TWIN3_TOKEN' not in os.environ and not os.read(0, 1)
    how = mode('build.status', '0')
    print('step one\n\033]0;title\007step two', flush=True)
    if how == 'slow':
        signal.signal(signal.SIGINT, lambda *_: (log('build got INT'), os._exit(5)))
        print('ready for interrupt', flush=True)
        time.sleep(60)
    sys.exit(int(how))
sys.exit(64)
