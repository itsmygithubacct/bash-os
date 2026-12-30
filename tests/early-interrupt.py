#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""^C and ^\\ at the first question of a command, before the shell has begun to
wait for it: they are for the command, which restores the terminal, and then the
script goes on. A small library makes both slow, the shell after the fork (the
one that has noted its number in the file `slow`) and the command before it
restores the terminal, so that the moment is met every time.

usage: early-interrupt.py BASH     BASH: linked dynamically, with zip and zipcloak
"""
import fcntl
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time

SLOW = r'''
#define _GNU_SOURCE
#define REST 400
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
static void rest (long ms, const char *mark)
{
    struct timespec left = { ms / 1000, ms % 1000 * 1000000 };
    int fd = open (mark, O_WRONLY | O_CREAT, 0600);
    if (fd >= 0) close (fd);
    while (nanosleep (&left, &left) < 0) ;
}
pid_t fork (void)
{
    pid_t (*real) (void) = (pid_t (*) (void)) dlsym (RTLD_NEXT, "fork"), pid = real ();
    FILE *f = pid > 0 ? fopen ("slow", "r") : NULL;
    int chosen = 0;
    if (f && fscanf (f, "%d", &chosen) == 1 && chosen == getpid ()) rest (REST, "slow-fork");
    if (f) fclose (f);
    return pid;
}
int tcsetattr (int fd, int when, const struct termios *to)
{
    int (*real) (int, int, const struct termios *) = (int (*) (int, int, const struct termios *)) dlsym (RTLD_NEXT, "tcsetattr");
    if (to->c_lflag & ECHO) rest (600, "slow-terminal");
    return real (fd, when, to);
}
'''
shell = os.path.abspath(sys.argv[1])


def foreground():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def run(command, key):
    """Send KEY as soon as COMMAND asks: status, what was said then, is the terminal as before?"""
    master, slave = os.openpty()
    saved = termios.tcgetattr(slave)
    p = subprocess.Popen([shell, '--norc', '--noprofile', '-c', command], stdin=slave, stdout=slave, stderr=slave,
                         env={**os.environ, 'LD_PRELOAD': os.path.abspath('slow.so')}, preexec_fn=foreground)
    out, sent, end = b'', False, time.monotonic() + 30
    try:
        while time.monotonic() < end:
            if select.select([master], [], [], .02)[0]:
                out += os.read(master, 4096)
            elif p.poll() is not None:
                break
            if not sent and b'password: ' in out:
                os.write(master, key)
                sent = True
        assert p.poll() is not None, (command, 'does not end', out)
        same = termios.tcgetattr(slave) == saved
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        os.close(slave)
        os.close(master)
    said = re.sub(rb'\^[C\\]', b'', out).replace(b'\r\n', b'\n').split(b'password: ')[-1].strip()
    return p.returncode, said.decode(), same


bad = 0
with tempfile.TemporaryDirectory(prefix='early-interrupt-') as tmp:
    os.chdir(tmp)
    with open('slow.c', 'w') as f:
        f.write(SLOW)
    subprocess.run(['cc', '-shared', '-fPIC', '-o', 'slow.so', 'slow.c', '-ldl'], check=True)
    with open('a', 'w') as f:
        f.write('line\n')
    subprocess.run([shell, '-c', 'zip -P test z a'], stdout=subprocess.DEVNULL, check=True)
    stopped = 'zipcloak error: Interrupted (aborting)\n'
    cases = (
        ('^C', 'echo $BASHPID >slow; zipcloak -d z; echo after $?', b'\x03', stopped + 'after 9'),
        ('^C and a trap', "trap 'echo trap' INT; echo $BASHPID >slow; zipcloak -d z; echo after $?", b'\x03', stopped + 'trap\nafter 9'),
        ('^C and a trap on EXIT', "trap 'echo end' EXIT; echo $BASHPID >slow; zipcloak -d z; echo after $?", b'\x03', stopped + 'after 9\nend'),
        ('^\\', 'ulimit -c 0; echo $BASHPID >slow; zipcloak -d z; echo after $?', b'\x1c', None))
    for name, command, key, want in cases:
        for mark in ('slow', 'slow-fork', 'slow-terminal'):
            if os.path.exists(mark):
                os.unlink(mark)
        status, said, same = run(command, key)
        assert os.path.exists('slow-fork') and os.path.exists('slow-terminal'), 'the library has no effect: is this shell static?'
        if status or not same or (said != want if want else not said.endswith('after 131')):
            bad += 1
            print(f'FAIL {name}: status {status}, terminal restored: {same}, said {said!r}')
print(f'early-interrupt: {len(cases) - bad} passed, {bad} failed')
sys.exit(bad > 0)
