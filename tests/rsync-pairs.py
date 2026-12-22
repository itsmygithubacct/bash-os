#!/usr/bin/env python3
"""The rsync builtin with Debian's rsync on the other side, and with itself.

Every option set runs as a push and as a pull through a remote shell that
runs the command here. The client and the server are each the builtin or the
stock rsync; the result of stock with stock is what the others must give: the
exit status, the resulting tree with times, modes, links and hard links, and
the lines that name what was done (in any order).

Usage: tests/rsync-pairs.py BASH [--stock /usr/bin/rsync] [--jobs 6]
"""
import argparse
import concurrent.futures
import hashlib
import os
import random
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile

SETS = '''-av
-avH --delete
-avz --compress-choice=zlib
-avz --compress-choice=zlibx
-avz --compress-choice=zstd
-avz --compress-choice=lz4
-avc --checksum-choice=xxh3
-avc --checksum-choice=xxh64
-avc --checksum-choice=md5
-avcI --checksum-choice=sha1
-avI --protocol=30
-avH --protocol=31 --delete-after
-avII --no-whole-file -B 900
-avi --no-inc-recursive --delete-before
-avi --delete-delay --delay-updates
-av --inplace
-avS --sparse
-av --append-verify
-avR
-avR --no-implied-dirs
-dv
-dvR --delete
-rlptv --chmod=D755,F640
-avL
-av --copy-unsafe-links
-avu --existing
-av --ignore-existing
-avm --include=*/ --include=*.txt --exclude=*
-avC --delete-excluded
-av --max-size=3k --min-size=2
-avb --backup-dir=../kept --delete
-av --link-dest=../other
-av --copy-dest=../other
-av --compare-dest=../other
-ayv --delete-after
-avX
-av --numeric-ids --omit-dir-times
-rv --size-only
-an --delete -v -i
-aii'''.splitlines()


def build(root, new):
    rnd = random.Random(7)
    blob = bytes(rnd.randrange(256) for _ in range(60000))
    text = b''.join(b'line %d of the text\n' % i for i in range(4000))
    files = {'blob': blob if new else blob[:9000] + b'changed' + blob[9500:],
             'text.txt': text if new else text[:50000],
             'zeros': b'\0' * 300000 + b'end' if new else b'\0' * 100000,
             'sub/a.txt': b'a\n', 'sub/deep/er/b.o': b'b' * 5000,
             "odd name's \"x\"; $y": b'odd\n', 'new\nline': b'n\n', '-dash': b'd\n'}
    if new:
        files.update({'sub/many/%03d-a rather long name of a file' % i: b'%d' % i * (i % 50) for i in range(300)})
        files['renamed-blob'] = blob
    else:
        files.update({'sub/many/%03d-a rather long name of a file' % i: b'old' for i in range(250, 320)})
        files.update({'gone/x/y': b'1', 'gone/z.o': b'2'})
    for name, data in files.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as out:
            out.write(data)
        os.utime(path, ns=(10**18, (10**18 + 123456789) if new or name in ('sub/a.txt', '-dash') else 9 * 10**17))
    if new:
        os.link(root + '/blob', root + '/sub/hard')
        os.chmod(root + '/-dash', 0o600)
        os.setxattr(root + '/text.txt', 'user.note', b'a note')
        for name, to in ('link', 'text.txt'), ('dead', 'nowhere'), ('up', '../../far'), ('dir', 'sub'):
            os.symlink(to, root + '/' + name)
            os.utime(root + '/' + name, ns=(10**18, 10**18), follow_symlinks=False)
        os.mkdir(root + '/empty')
    for where, _, _ in os.walk(root, topdown=False):
        os.utime(where, ns=(10**18, 10**18 if new else 8 * 10**17))


def tree(root):
    out, groups = [], {}
    for where, dirs, files in os.walk(root):
        for name in sorted(dirs + files):
            path = os.path.join(where, name)
            rel = os.path.relpath(path, root)
            st = os.lstat(path)
            when = st.st_mtime_ns if st.st_mtime_ns < 15 * 10**17 else 'now'
            kind = stat.S_IFMT(st.st_mode)
            data = os.readlink(path) if kind == stat.S_IFLNK else ''
            if kind == stat.S_IFREG:
                with open(path, 'rb') as f:
                    data = hashlib.md5(f.read()).hexdigest()
                try:
                    data += repr([(k, os.getxattr(path, k)) for k in os.listxattr(path) if k.startswith('user.')])
                except OSError:
                    pass
                groups.setdefault((st.st_dev, st.st_ino), []).append(rel)
            out.append((rel, oct(st.st_mode), when, data))
    return sorted(out), sorted(sorted(g) for g in groups.values() if len(g) > 1)


def lines(text, top):
    text = text.replace(top, 'TOP')
    keep = [s for s in text.split('\n') if s and not re.match(r'sent |total size|delta-|total: ', s)]
    return sorted(re.sub(r'\[(\w+)=[0-9.]+\]', r'[\1]', s) for s in keep)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('binary')
    ap.add_argument('--stock', default='/usr/bin/rsync')
    ap.add_argument('--jobs', type=int, default=6)
    a = ap.parse_args()
    top = tempfile.mkdtemp(prefix='rsync-pairs.')
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': '/nonexistent', 'TZ': 'UTC'}
    try:
        own = top + '/own'
        with open(own, 'w') as f:
            f.write('#!/bin/sh\nexec %s --norc --noprofile -c \'rsync "$@"\' rsync "$@"\n'
                    % shlex.quote(os.path.realpath(a.binary)))
        with open(top + '/rsh', 'w') as f:
            f.write('#!/bin/sh\nshift\nexec /bin/sh -c "$*"\n')
        os.chmod(own, 0o755)
        os.chmod(top + '/rsh', 0o755)
        build(top + '/new', True)
        build(top + '/old', False)

        def run(number, options, way, client, server, again=0):
            box = '%s/%d-%s-%s%s%d' % (top, number, way, client, server, again)
            for name in 'dst', 'other':
                shutil.copytree(top + '/old', box + '/' + name, symlinks=True)
            shutil.copytree(top + '/new/sub', box + '/other/sub', symlinks=True, dirs_exist_ok=True)
            program = {'D': a.stock, 'O': own}
            src, dst = (top + '/new/', 'h:' + box + '/dst/') if way == 'push' else ('h:' + top + '/new/', box + '/dst/')
            if '-avR' in options or '-dvR' in options:
                src = src.replace('/new/', '/new/./sub/')
            # A fixed seed: short block sums may agree by chance, and then a file is sent again.
            p = subprocess.run([program[client], '--checksum-seed=1', *shlex.split(options), '--rsh=' + top + '/rsh',
                                '--rsync-path=' + program[server], src, dst], env=env, capture_output=True, timeout=50)
            text = (p.stdout + p.stderr).decode(errors='replace')
            # With -y the stock receiver can trip over its own temporary file.
            if (again < 3 and p.returncode == 24 and (server if way == 'push' else client) == 'D'
                    and re.search(r'file has vanished: ".*/\.[^/]*\.\w{6}"', text)):
                return run(number, options, way, client, server, again + 1)
            return p.returncode, tree(box + '/dst'), tree(box + '/kept') if os.path.isdir(box + '/kept') else None, lines(text, box)

        def compare(job):
            number, options, way = job
            want = run(number, options, way, 'D', 'D')
            bad = []
            for client, server in 'DO', 'OD', 'OO':
                got = run(number, options, way, client, server)
                for what, x, y in zip(('status', 'tree', 'backups', 'output'), want, got):
                    if x != y:
                        if what == 'output':
                            x, y = [s for s in x if s not in y], [s for s in y if s not in x]
                            if not x and not y:
                                continue
                        elif what == 'tree':
                            x, y = [s for s in x[0] if s not in y[0]] or x[1], [s for s in y[0] if s not in x[0]] or y[1]
                        bad.append('%s with %s: %s\n    stock: %.300s\n    here:  %.300s' % (client, server, what, x, y))
            return options, way, want[0], bad

        jobs = [(i, s, w) for i, s in enumerate(SETS) for w in ('push', 'pull')]
        failures = 0
        with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
            for options, way, status, bad in pool.map(compare, jobs):
                failures += bool(bad)
                print('%s %s %s -> %d' % ('FAIL' if bad else 'ok  ', way, options, status))
                for b in bad:
                    print('   ', b)
        print('%d option sets, %d failures' % (len(jobs), failures))
        return 1 if failures else 0
    finally:
        shutil.rmtree(top, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
