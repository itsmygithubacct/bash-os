#!/usr/bin/env python3
"""A stand-in for a coding agent: records what it is sent and how it ends."""
import os
import signal
import sys

name, path = sys.argv[1:]


def log(text):
    with open(path, 'a') as f:
        f.write(f'{name} {text}\n')


def leave(number, _):
    log('ends')
    os._exit(0)


signal.signal(signal.SIGHUP, leave)
log(f'starts {os.getcwd()}')
print('agent', name, 'here', flush=True)
while line := sys.stdin.readline():
    log('read ' + repr(line))
