#!/usr/bin/env python3
"""Damaged streams for the rsync builtin, in all four roles.

Real sessions of the builtin with itself are recorded. Then, half of the time,
one side is replaced by its recording with some bytes changed, dropped or
added; else a real session runs and the same is done to the bytes on their
way to one side. That side must end by itself: no report of a sanitizer, no
signal, no hang, and nothing written outside the destination. Sessions that
are left alone must succeed.

Usage: tests/rsync-damage.py BASH [--load RSYNC.so --preload LIBASAN]
                             [--seconds 40] [--seed 1] [--jobs 4]
"""
import argparse
import collections
import os
import random
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time

SETS = [['-aH', '--delete'], ['-aHX', '--no-inc-recursive', '-c'], ['-azH', '--compress-choice=zlib'],
        ['-az', '--compress-choice=zstd', '--delete-delay'], ['-az', '--compress-choice=lz4', '-u'],
        ['-aHvvi', '--protocol=30', '--stats'], ['-aR', '--delete-after'], ['-ay', '--link-dest=../other']]

TEE = '''import os, subprocess, sys, threading
out = sys.argv[1]
open(out + '.args', 'w').write('\\0'.join(sys.argv[3:]))
p = subprocess.Popen(['/bin/sh', '-c', ' '.join(sys.argv[3:])], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
def pump(a, b, name):
    with open(out + name, 'wb', buffering=0) as f:
        while True:
            data = os.read(a, 65536)
            if not data:
                break
            f.write(data)
            try:
                while data:
                    data = data[os.write(b, data):]
            except OSError:
                break
    os.close(b)
t = [threading.Thread(target=pump, args=x) for x in ((0, p.stdin.fileno(), '.client'), (p.stdout.fileno(), 1, '.server'))]
for x in t:
    x.daemon = True
    x.start()
p.wait()
t[1].join()
os._exit(p.returncode)
'''


# Runs the server and passes both streams on; argv: file with the edits, who
# gets the damage, a file for the status, the command.
LIVE = '''import ast, os, subprocess, sys, threading, time
edits, victim, status = ast.literal_eval(open(sys.argv[1]).read()), sys.argv[2], sys.argv[3]
p = subprocess.Popen(['/bin/sh', '-c', 'exec ' + ' '.join(sys.argv[5:])], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
last = [time.monotonic()]
def pump(a, b, todo):
    at = 0
    todo = sorted(todo)
    while True:
        try:
            data = os.read(a, 65536)
        except OSError:
            break
        if not data:
            break
        last[0] = time.monotonic()
        end, out, cut = at + len(data), bytearray(data), False
        for where, drop, add in reversed([e for e in todo if at <= e[0] < end]):
            if drop < 0:
                del out[where - at:]
                cut = True
            else:
                out[where - at:where - at + drop] = add
        at = end
        try:
            while out:
                out = out[os.write(b, out):]
                last[0] = time.monotonic()
        except OSError:
            break
        if cut:
            break
    if b == 1:
        os.close(b)
    else:
        # The idle path below can close the same pipe. Close it through
        # the file object on both paths so a second close is harmless.
        p.stdin.close()
to = pump, (0, p.stdin.fileno(), edits if victim == 'server' else [])
back = pump, (p.stdout.fileno(), 1, edits if victim == 'client' else [])
threads = [threading.Thread(target=f, args=a, daemon=True) for f, a in (to, back)]
for t in threads:
    t.start()
# Two sides that wait for each other are no fault of theirs. Without damage
# they do not, and a busy machine may keep them silent for longer.
while p.poll() is None and time.monotonic() < last[0] + (1.5 if edits else 15):
    time.sleep(.005)
if p.poll() is None:
    for fd in 0, 1:
        os.dup2(os.open('/dev/null', os.O_RDWR), fd)
    p.stdin.close()
    p.stdout.close()
    try:
        p.wait(20)
    except subprocess.TimeoutExpired:
        open(status, 'w').write('timeout')
        p.kill()
        os._exit(1)
else:
    threads[1].join(5)
open(status, 'w').write(str(p.returncode))
os._exit(p.returncode if p.returncode >= 0 else 1)
'''


def build(root, new):
    rnd = random.Random(5)
    os.makedirs(root + '/sub/deep')
    blob = bytes(rnd.randrange(256) for _ in range(40000))
    files = {'blob': blob if new else blob[:9000] + b'changed' + blob[11000:],
             'sub/text': b'some text of a file\n' * (3000 if new else 2500), 'sub/deep/z': b'z'}
    if new:
        files.update({'sub/f%d' % i: b'%d' % i * i for i in range(40)})
        files['empty'] = b''
    else:
        files['gone'] = b'x'
    for name, data in files.items():
        with open(root + '/' + name, 'wb') as f:
            f.write(data)
        os.utime(root + '/' + name, (10**9, 10**9 if new else 9 * 10**8))
    if new:
        os.link(root + '/blob', root + '/hard')
        os.symlink('sub/text', root + '/link')
        os.mkfifo(root + '/pipe')
        os.setxattr(root + '/blob', 'user.note', b'a value')
        os.setxattr(root + '/sub/text', 'user.long', b'v' * 300)


def damage(rnd, data):
    data = bytearray(data)
    if rnd.random() < .02:
        return bytes(data)
    low = rnd.choice([0, 0, 8, 50])
    for _ in range(rnd.choice([1, 1, 1, 2, 3, 8])):
        if len(data) <= low + 1:
            break
        at = rnd.randrange(low, min(len(data), 2500) if rnd.random() < .6 else len(data))
        what = rnd.random()
        if what < .5:
            data[at] = rnd.choice([0, 1, 0x2e, 0x2f, 0x7f, 0x80, 0xff, rnd.randrange(256), data[at] ^ 1 << rnd.randrange(8)])
        elif what < .65:
            del data[at:at + rnd.choice([1, 1, 2, 4, 100])]
        elif what < .8:
            data[at:at] = bytes(rnd.choice([0, 0xff, rnd.randrange(256)]) for _ in range(rnd.choice([1, 1, 2, 4, 300])))
        elif what < .9:
            data[at:at + 4] = rnd.choice([b'\xff\xff\xff\xff', b'\0\0\0\x80', b'\xff\xff\xff\x7f', b'../.'])
        else:
            del data[at:]
    return bytes(data)


def edits_for(rnd, size):
    """The same kinds of damage, as (offset, bytes to drop or -1 for all, bytes to add)."""
    out = {}
    if rnd.random() < .04:
        return []
    for _ in range(rnd.choice([1, 1, 1, 2, 3, 8])):
        at = rnd.randrange(min(size, 2500) if rnd.random() < .5 else size)
        what = rnd.random()
        if what < .5:
            out[at] = at, 1, bytes([rnd.choice([0, 1, 0x2e, 0x2f, 0x7f, 0x80, 0xff, rnd.randrange(256)])])
        elif what < .65:
            out[at] = at, rnd.choice([1, 1, 2, 4, 100]), b''
        elif what < .8:
            out[at] = at, 0, bytes(rnd.choice([0, 0xff, rnd.randrange(256)]) for _ in range(rnd.choice([1, 1, 2, 4, 300])))
        elif what < .97:
            out[at] = at, 4, rnd.choice([b'\xff\xff\xff\xff', b'\0\0\0\x80', b'\xff\xff\xff\x7f', b'../.'])
        else:
            out[at] = at, -1, b''
    return list(out.values())


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('binary')
    ap.add_argument('--load')
    ap.add_argument('--preload')
    ap.add_argument('--seconds', type=float, default=40)
    ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--jobs', type=int, default=4)
    ap.add_argument('--keep', action='store_true', help='keep the inputs that failed')
    a = ap.parse_args()
    top = tempfile.mkdtemp(prefix='rsync-damage.')
    enable = 'enable -f %s rsync || exit 93; ' % shlex.quote(os.path.realpath(a.load)) if a.load else ''
    plain, builtin = ([os.path.realpath(a.binary), '--norc', '--noprofile', '-c', s + 'rsync "$@"', 'rsync']
                      for s in ('', enable))
    env = {'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'LC_ALL': 'C'}
    checked = dict(env, ASAN_OPTIONS='detect_leaks=0:exitcode=99:allocator_may_return_null=1:max_allocation_size_mb=2000',
                   UBSAN_OPTIONS='print_stacktrace=1')
    if a.preload:
        checked['LD_PRELOAD'] = os.path.realpath(a.preload)
    new, old = top + '/new', top + '/old'
    build(new, True)
    build(old, False)
    with open(top + '/tee.py', 'w') as f:
        f.write(TEE)
    with open(top + '/live.py', 'w') as f:
        f.write(LIVE)
    for name, command, more in ('own', plain, ''), ('checked', builtin, ' '.join(
            '%s=%s' % (k, shlex.quote(v)) for k, v in checked.items() if k not in env)):
        with open(top + '/' + name, 'w') as f:
            f.write('#!/bin/sh\nexec /usr/bin/env %s %s "$@"\n' % (more, ' '.join(map(shlex.quote, command))))
        os.chmod(top + '/' + name, 0o755)
    sessions = []
    for i, options in enumerate(SETS):
        for way in 'push', 'pull':
            box = '%s/r%d%s' % (top, i, way)
            for name in 'dst', 'other':
                shutil.copytree(old, box + '/' + name, symlinks=True)
            src, dst = (new + '/', 'h:' + box + '/dst/') if way == 'push' else ('h:' + new + '/', box + '/dst/')
            p = subprocess.run([*plain, *options, '--rsync-path=' + top + '/own', '-e',
                                'python3 -I %s/tee.py %s/log' % (top, box), src, dst],
                               env=env, capture_output=True, timeout=30)
            if p.returncode:
                print('FAIL recording', options, way, p.returncode, p.stderr.decode(errors='replace')[:400])
                return 1
            data = [open(box + '/log.' + x, 'rb').read() for x in ('client', 'server')]
            args = open(box + '/log.args').read().split('\0')[1:]
            sessions.append((options, way, args, *data))
            shutil.rmtree(box)
    lock, ends, bad, number = threading.Lock(), collections.Counter(), [], [0]
    end = time.time() + a.seconds

    def one(n):
        rnd = random.Random(a.seed * 1000003 + n)
        options, way, args, client, server = rnd.choice(sessions)
        victim = rnd.choice(['client', 'server'])
        live = rnd.random() < .5
        box = '%s/x%d' % (top, n)
        os.mkdir(box)
        for name in 'dst', 'other':
            shutil.copytree(old, box + '/in/' + name, symlinks=True)
        stream = server if victim == 'client' else client
        edits = edits_for(rnd, len(stream))
        with open(box + '/stream', 'wb') as f:
            f.write(repr(edits).encode() if live else damage(rnd, stream))
        with open(box + '/rsh', 'w') as f:
            f.write('#!/bin/sh\nexec python3 -I %s/live.py %s/stream %s %s/status "$@"\n' % (top, box, victim, box) if live
                    else '#!/bin/sh\ncat >/dev/null &\ncat %s/stream\nsleep .1\n' % box)
        os.chmod(box + '/rsh', 0o755)
        if live:
            places = [new + '/', 'h:' + box + '/in/dst/'] if way == 'push' else ['h:' + new + '/', 'dst/']
            command = [*(builtin if victim == 'client' else plain), *options, '-e', box + '/rsh',
                       '--rsync-path=' + top + ('/checked' if victim == 'server' else '/own'), *places]
            source = subprocess.DEVNULL
        elif victim == 'client':
            places = [new + '/', 'h:dst/'] if way == 'push' else ['h:' + new + '/', 'dst/']
            command, source = [*builtin, *options, '-e', box + '/rsh', *places], subprocess.DEVNULL
        else:
            command = [*builtin, *args[:args.index('.') + 1], 'dst/' if way == 'push' else new + '/']
            source = open(box + '/stream', 'rb')
        why = None
        try:
            p = subprocess.run(command, cwd=box + '/in', env=env if live and victim == 'server' else checked, stdin=source, capture_output=True, timeout=30)
            status, text = p.returncode, p.stderr
            if live and victim == 'server':
                try:
                    with open(box + '/status') as f:
                        status = f.read()
                    status = int(status) if status != 'timeout' else status
                except OSError:
                    status = 'none'     # the client ended first
            if live and not edits and p.returncode:
                why = 'undamaged session failed'
            elif status == 'timeout':
                why = 'timeout'
            elif b'Exception in thread' in text:
                why = 'relay thread failed'
            elif b'Sanitizer' in text or b'runtime error' in text:
                why = 'sanitizer'
            elif status != 'none' and (status < 0 or status >= 128):
                why = 'signal'
        except subprocess.TimeoutExpired as e:
            status, text, why = 'timeout', e.stderr or b'', 'timeout'
        if set(os.listdir(box)) - {'status'} != {'in', 'stream', 'rsh'} or set(os.listdir(box + '/in')) != {'dst', 'other'}:
            why = 'wrote outside'
        with lock:
            ends[('live ' * live + victim, way, status)] += 1
            if why:
                bad.append(n)
                print('FAIL %s: number %d, %s %s %s, status %s\n%s'
                      % (why, n, victim, way, ' '.join(options), status, text.decode(errors='replace')[:3000]))
                if a.keep:
                    shutil.copy(box + '/stream', 'rsync-damage-%d.stream' % n)
        subprocess.run(['chmod', '-R', 'u+rwx', box])
        shutil.rmtree(box, ignore_errors=True)

    def work():
        while time.time() < end and len(bad) < 10:
            with lock:
                n = number[0]
                number[0] += 1
            one(n)
    threads = [threading.Thread(target=work) for _ in range(a.jobs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    shutil.rmtree(top, ignore_errors=True)
    print('statuses:', ', '.join('%s/%s %s: %d' % (*k, v) for k, v in sorted(ends.items(), key=str)))
    print('%d damaged sessions, %d failures' % (sum(ends.values()), len(bad)))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
