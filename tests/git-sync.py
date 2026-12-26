#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""What git has on the disk before it goes on, by core.fsync.

The table is what git 2.47 of Debian does, watched with strace: nothing but packs
and their indexes without a setting. Usage: git-sync.py BASH"""
import os, re, shutil, subprocess, sys, tempfile

BASH = os.path.abspath(sys.argv[1])
if not shutil.which('strace'):
    print('git-sync: skipped, there is no strace')
    sys.exit(0)

ENV = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'GIT_CONFIG_NOSYSTEM': '1',
       'GIT_AUTHOR_NAME': 'A', 'GIT_AUTHOR_EMAIL': 'a@example.org',
       'GIT_COMMITTER_NAME': 'C', 'GIT_COMMITTER_EMAIL': 'c@example.org'}
KINDS = (('bulk', '/bulk_fsync_'), ('loose', r'/tmp_obj_|/objects/[0-9a-f]{2}/'), ('packindex', r'\.idx|tmp_idx'),
         ('pack', r'/objects/pack|tmp_pack'), ('index', r'/index'),
         ('log', '/logs/'), ('stash', '/MERGE_AUTOSTASH'), ('head', r'/[A-Z_]+_HEAD|/AUTO_MERGE'), ('HEAD', '/HEAD'), ('ref', r'/refs/|packed-refs'))
STEPS = (('add', 'add new'), ('commit', 'commit -q -a -m x'), ('repack', 'repack -a -d -q'),
         ('ref', 'update-ref refs/heads/other HEAD'), ('config', 'config a.b c'),
         ('bundle', 'bundle create -q ../out.bundle main'), ('reflog', 'reflog expire --expire=now --all'),
         ('reset', 'reset -q --hard HEAD~1'),
         # A HEAD that names a branch is not waited for; one that holds an id is.
         ('branch', 'symbolic-ref HEAD refs/heads/side'), ('detach', 'switch -q --detach'),
         ('drop', 'reflog delete --updateref HEAD@{0}'), ('copy', 'branch -c main copy'),
         ('push', 'push -q ../bare.git main'), ('stashed', 'merge -q --autostash side2'))
PACKS = {'pack', 'packindex'}
# setting: what is flushed by add, commit, repack and update-ref. With batch the objects of an
# add are given to the disk one by one, and one file is flushed for all of them.
TABLE = {
    (): (set(), set(), PACKS, set()),
    ('core.fsync=none',): (set(), set(), set(), set()),
    ('core.fsync=-pack',): (set(), set(), set(), set()),
    ('core.fsync=index,-pack-metadata',): ({'index'}, set(), {'pack'}, set()),
    ('core.fsync=reference',): (set(), {'ref'}, PACKS, {'ref'}),
    ('core.fsync=committed',): ({'loose'}, {'loose', 'ref'}, PACKS, {'ref'}),
    ('core.fsync=objects,-loose-object',): ({'loose'}, {'loose'}, PACKS, set()),
    ('core.fsync=loose-object,none',): ({'loose'}, {'loose'}, set(), set()),
    ('core.fsync=all',): ({'loose', 'index'}, {'loose', 'ref'}, PACKS, {'ref'}),
    ('core.fsync=loose-object', 'core.fsyncObjectFiles=false'): ({'loose'}, {'loose'}, PACKS, set()),
    ('core.fsync=none', 'core.fsyncObjectFiles=true'): ({'loose'}, {'loose'}, set(), set()),
    ('core.fsync=all', 'core.fsyncMethod=writeout-only'): (set(), set(), set(), set()),
    ('core.fsync=all', 'core.fsyncMethod=batch'): ({'bulk', 'index'}, {'bulk', 'loose', 'ref'}, PACKS, {'ref'}),
    ('core.fsync=reference', 'core.fsyncMethod=batch'): (set(), {'ref'}, PACKS, {'ref'}),
}

def run(where, words, trace=None):
    call = [BASH, '--norc', '-c', 'git "$@"', 'git', *words]
    if trace:
        call = ['strace', '-f', '-y', '-o', trace, '-e', 'trace=fsync,fdatasync', *call]
    return subprocess.run(call, cwd=where, env={**ENV, 'HOME': where, 'GIT_CONFIG_GLOBAL': where + '/../config'}, capture_output=True, timeout=60)

bad = checks = 0
with tempfile.TemporaryDirectory() as top:
    first = top + '/first'
    os.mkdir(first)
    open(first + '/a', 'w').write('a\n')
    for words in ('init -q -b main .', 'add a', 'commit -qm base', 'branch side', 'commit -q --allow-empty -m two',
                  'checkout -q -b side2', 'commit -q --allow-empty -m three', 'checkout -q main'):
        run(first, words.split()).check_returncode()
    for number, (settings, wanted) in enumerate(TABLE.items()):
        for step, (name, words) in enumerate(STEPS):
            where = '%s/%d.%d' % (top, number, step)
            shutil.copytree(first, where + '/w')
            where += '/w'
            run(where, 'init -q --bare ../bare.git'.split()).check_returncode()
            open(where + '/new', 'w').write('new\n')
            open(where + '/a', 'a').write('more\n')
            trace = where + '/../trace'
            # In a file, so that the repository at the other end has them as well.
            with open(where + '/../config', 'w') as config:
                config.writelines('[core]\n%s = %s\n' % tuple(s[5:].split('=', 1)) for s in settings)
            done = run(where, words.split(), trace)
            seen = set()
            for path in re.findall(r'(?:fsync|fdatasync)\(\d+<([^>]*)>', open(trace).read()):
                seen.add(next((k for k, p in KINDS if re.search(p, path[len(top):])), path))
            want = wanted[step] if step < 4 else set()
            if name == 'reset' and 'ref' in wanted[3]:
                want = {'ref', 'head'} | (wanted[0] & {'index'})
            elif name == 'reset':
                want = wanted[0] & {'index'}
            elif name == 'detach' and 'ref' in wanted[3]:
                want = {'HEAD'}
            elif name == 'stashed':         # a fast-forward: objects of the stash, MERGE_AUTOSTASH, main
                want = wanted[1] | (wanted[0] & {'index'}) | (wanted[3] and {'head', 'stash'})
            elif name == 'copy':
                want = wanted[3]
            elif name == 'push':
                want = (wanted[0] - {'index'}) | wanted[3]
            checks += 1
            if done.returncode or seen != want:
                bad += 1
                print('git-sync:', ' '.join(settings) or 'no setting', name, 'status', done.returncode,
                      'flushed', sorted(seen), 'instead of', sorted(want))
print('git-sync: %d checks, %d wrong' % (checks, bad))
sys.exit(bad != 0)
