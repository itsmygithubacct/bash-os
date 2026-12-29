#!/usr/bin/env python3
"""Explore Debian, Bash OS and Bash OS on other hardware side by side.

Opens a tmux window with a coding agent on the left, a live shell of each of
the three targets on the right, and an input bar below that sends one command
to all three and compares the results. See README.md in this folder.
"""
import argparse
import json
import os
import signal
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from settings import TARGETS, Problem, Settings, default_path       # noqa: E402


def arguments():
    p = argparse.ArgumentParser(prog='twin3.py', description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--config', default=None, help=f'private settings (default: {default_path()})')
    sub = p.add_subparsers(dest='action', metavar='ACTION')
    s = sub.add_parser('open', help='open the explorer or go back to it (the default)')
    s.add_argument('--detached', action='store_true', help='do not attach this terminal')
    s = sub.add_parser('run', help='send one command and compare, from a script or the coding agent')
    s.add_argument('--targets', default=','.join(TARGETS), help='names separated by commas')
    s.add_argument('--timeout', type=float)
    s.add_argument('--json', action='store_true', help='print the log entry of the command')
    s.add_argument('command', help='one argument, or - to read standard input')
    sub.add_parser('status', help='show the state of the targets')
    s = sub.add_parser('rebuild', help='build the local snapshot, then reconnect')
    s.add_argument('target', nargs='?', default='all', choices=('all', 'bash-os', 'pogo'))
    s = sub.add_parser('update', help='update both Bash OS targets, then reconnect')
    source = s.add_mutually_exclusive_group()
    source.add_argument('--dev', action='store_const', const='--dev', dest='source',
                        help='newest development branch')
    source.add_argument('--twin', action='store_const', const='--twin', dest='source',
                        help='match the recorded twin snapshot')
    s = sub.add_parser('stop', help='end the connections and the session')
    s.add_argument('--agent', action='store_true', help='also when a coding agent is running')
    s = sub.add_parser('pane')              # what the panes run
    s.add_argument('role', choices=('agent', 'bar', *TARGETS))
    return p.parse_args()


def run(settings, a):
    from engine import Engine
    from repl import summary
    command = sys.stdin.read().removesuffix('\n') if a.command == '-' else a.command
    roles = a.targets.split(',')
    if not roles or set(roles) - set(TARGETS):
        raise Problem('the targets are ' + ', '.join(TARGETS))
    timeout = settings.timeout if a.timeout is None else a.timeout
    if not 1 <= timeout <= 86400:
        raise Problem('the timeout is a number of seconds from 1 to 86400')
    record = Engine(settings, 'run').send(command, roles, timeout, wait=600)
    if a.json:
        print(json.dumps(record))
    else:
        for line in summary(record, settings.labels):
            if not sys.stdout.isatty():
                for code in ('31', '32', '33', '2', '0'):
                    line = line.replace(f'\033[{code}m', '')
            print(line)
    from results import complete
    if not all(complete(r) for r in record['results'].values()):
        return 3
    return 1 if any(record['differs'].values()) else 0


def main():
    a = arguments()
    settings = Settings(a.config).prepare()
    from screen import Screen
    screen = Screen(settings)
    if a.action == 'pane':
        if a.role == 'bar':
            import repl
            repl.main(settings, screen)
        else:
            import panes
            panes.main(settings, a.role)
        return 0
    if a.action in (None, 'open'):
        from results import Log
        with settings.lock('open', 30, 'it is being opened by another program'):
            if not screen.session():
                Log(settings, fresh=True)
            screen.open()
        if getattr(a, 'detached', False) or not sys.stdin.isatty():
            print(f'open: tmux attach -t {settings.session}')
        else:
            screen.attach()
        return 0
    screen.require()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    from engine import Engine
    engine = Engine(settings, a.action)
    if a.action == 'run':
        return run(settings, a)
    if a.action == 'status':
        for role in TARGETS:
            s = engine.status(role)
            tree = f' tree {s["tree"]}' if s.get('tree') else ''
            print(role, s['state'] + (' (unsent text)' if s.get('pending') else '') + tree)
        print('agent', engine.agent()['agent'] or 'none')
    elif a.action in ('rebuild', 'update'):
        extra = [a.source] if a.action == 'update' and a.source else []
        status, path, roles = engine.build(a.action, getattr(a, 'target', 'all'), extra,
                                           lambda t: print(t, end='', flush=True))
        print(f'{a.action} ended with status {status}, log: {path}')
        return 1 if status else 0
    elif a.action == 'stop':
        try:
            agent = engine.agent()['agent']
        except Problem:
            agent = None
        if agent and not a.agent:
            raise Problem(f'{agent} is running in the agent pane; add --agent to end it as well')
        engine.shutdown()
        screen.close()
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Problem as e:
        sys.exit(f'twin3: {e}')
    except KeyboardInterrupt:
        sys.exit(130)
