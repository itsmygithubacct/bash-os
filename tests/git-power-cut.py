#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The power goes in the middle of a git command, at each change of a name
and each new entry of a reflog: only
what was synced is on the disk then. And the command is killed at any moment.
Debian's git has to find the repository sound afterwards, with all that was in
it before, and the command has to work when it is given again.

Power cuts are tried with core.fsync=all: without a setting only packs are
synced, as with Debian's git, which promises nothing about the last seconds.
Some files git waits for with no setting; what it loses with them is in LOSES.
Kills are tried both ways, as a killed program leaves what it wrote.

usage: git-power-cut.py BASH [MODULE]     MODULE: a git.so to load first
"""
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

SHELL = os.path.abspath(sys.argv[1])
MODULE = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else ''
GIT = shutil.which('git', path='/usr/bin:/bin')
HERE = os.path.dirname(os.path.abspath(__file__))
failed = []

# what is done
CASES = (
    ('add', 'git add .'),
    ('commit -a', 'git commit -qam next'),
    ('add and commit', 'git add . && git commit -qm next'),
    ('amend', 'git add . && git commit -q --amend -m other'),
    ('stash', 'git stash -q'),
    ('add -p', 'printf "y\\ny\\ny\\ny\\n" | git add -p >/dev/null'),
    ('commit -p', 'printf "y\\ny\\ny\\ny\\n" | git commit -p -m next'),
    ('stash -p', 'printf "y\\ny\\ny\\ny\\n" | git stash push -p >/dev/null'),
    ('stash drop', 'git stash drop -q 1'),
    ('branch -m', 'git branch -m side other 2>/dev/null || git rev-parse -q --verify other >/dev/null'),
    ('merge', 'git checkout -q -- . && git merge -q -m merged side'),
    ('rebase', 'git checkout -q -- . && git rebase -q side'),
    ('cherry-pick', 'git checkout -q -- . && git cherry-pick side >/dev/null'),
    ('reset', 'git reset -q --hard side'),
    ('commit-graph', 'git commit-graph write --reachable'),
    ('fast-import', 'printf "commit refs/heads/imported\\ncommitter T <t@t> 1700000000 +0000\\n'
                    'data 4\\ntest\\nM 100644 inline a\\ndata 3\\nabc\\n\\ndone\\n" | git fast-import --quiet'),
    ('update-ref', 'git update-ref -m moved refs/heads/side "$(git commit-tree -p side -m made side^{tree})"'),
    ('update-ref --stdin', 'printf "option no-deref\\nsymref-update refs/heads/link refs/heads/side\\nupdate refs/heads/side '
                           'main\\nupdate refs/heads/new main\\ndelete refs/tags/gone\\n" | git update-ref --stdin'),
    ('new name', 'printf "delete refs/heads/side\\ncreate refs/heads/other side\\n" | git update-ref --stdin 2>/dev/null '
                 '|| git rev-parse -q --verify other >/dev/null'),
    ('fetch', 'git fetch -q ../o main:refs/heads/got'),
    ('repack', 'git repack -q -a -d'),
    ('gc', 'git gc -q --prune=now'),
)


# What Debian's git 2.47 loses in the same places, tried with the same cuts: the
# file that it does not wait for, and whether that is all is checked below.
LOSES = {'commit -a': 'index', 'commit -p': 'index', 'stash drop': 'logs/refs/stash', 'rebase': 'HEAD'}


def git(line, top, **more):
    return subprocess.run([GIT] + line.split(), cwd=top, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, errors='replace', **more)


SYNCED = {'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.fsync', 'GIT_CONFIG_VALUE_0': 'all'}


def ours(line, top, more={}, limit=60, wait=None):
    load = f'enable -f "{MODULE}" git && ' if MODULE else ''
    p = subprocess.Popen([SHELL, '--norc', '--noprofile', '-c', f'{load}[[ $(type -t git) == builtin ]] || exit 120; {line}'],
                         cwd=top, env={**ENV, **more}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         start_new_session=True)
    try:
        said = p.communicate(timeout=limit if wait is None else wait)[0]
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        said = p.communicate()[0]
    return p.returncode, said.decode(errors='replace')


def prepare(top):
    """Two branches, a stash, a second worktree with something staged, and a
    commit that only a reflog knows; and changes that are not added yet."""
    os.makedirs(top + '/r/a/b')
    r = top + '/r'
    git('init -q -b main .', r)
    for i in range(6):
        open(f'{r}/a/f{i}', 'w').write(f'{i}\n' * 40)
        open(f'{r}/a/b/g{i}', 'w').write(f'{i}\n' * 40)
    git('add .', r), git('commit -qm one', r), git('branch side', r)
    open(r + '/a/f1', 'a').write('main\n')
    git('commit -qam two', r), git('checkout -q side', r)
    open(r + '/a/f2', 'a').write('side\n')
    open(r + '/new', 'w').write('side\n')
    git('add .', r), git('commit -qm three', r)
    open(r + '/new', 'w').write('only in a reflog\n')
    git('commit -qam lost', r), git('reset -q --hard HEAD~1', r), git('checkout -q main', r)
    for i in range(3):
        open(r + '/a/f3', 'a').write(f'stashed {i}\n')
        git('stash -q', r)
    git('worktree add -q --detach ../w', r)
    open(top + '/w/staged', 'w').write('staged\n')
    git('add staged', top + '/w')
    git(f'clone -q --no-local -b main {r} {top}/o', top), open(top + '/o/far', 'w').write('far\n')
    git('add far', top + '/o'), git('commit -qm far', top + '/o')
    for i in range(6):
        open(f'{r}/a/f{i}', 'a').write('changed\n')
        open(f'{r}/a/b/new{i}', 'w').write(f'new {i}\n')


def held(top):
    """Every object that has to be there still: reachable from refs, reflogs,
    the stash and the index of each worktree."""
    out = set(git('rev-list --objects --all --reflog --no-object-names', top + '/r').stdout.split())
    for tree in ('/r', '/w'):
        out |= set(re.findall(r'^\d+ ([0-9a-f]{40})', git('ls-files -s', top + tree).stdout, re.M))
    return out


def names(top):
    """What each branch and each stash names."""
    return set(git('for-each-ref --format=%(objectname) refs/heads', top + '/r').stdout.split()), \
        git('stash list --format=%H', top + '/r').stdout.split()


def mend(name, top):
    """Put back by hand what git loses as well; is it the list of the stashes?"""
    path = f'{top}/r/.git/{LOSES.get(name, "")}'
    if name not in LOSES or not os.path.exists(path) or open(path, 'rb').read().strip(b'\0'):
        return False
    if name == 'rebase':
        open(path, 'w').write('ref: refs/heads/main\n')
    elif name != 'stash drop':
        os.unlink(path)
        git('reset -q', top + '/r')
    return name == 'stash drop'


def sound(name, top, before, line, named):
    if mend(name, top):
        named = named[0], []
        line = 'git stash list'
    heads, stashes = names(top)
    if name != 'stash drop' and [x for x in named[1] if x not in stashes] or len(stashes) < len(named[1]) - (name == 'stash drop'):
        return f'stashes: {len(stashes)} of {len(named[1])}'
    if name in ('branch -m', 'new name') and named[0] - heads:
        return 'a branch is gone'
    said = git('fsck --full --strict', top + '/r')
    wrong = [x for x in said.stdout.split('\n') if x and not re.match(r'dangling |notice:|Checking', x)]
    if said.returncode or wrong:
        return f'fsck {said.returncode}: {wrong[:4]}'
    there = subprocess.run([GIT, 'cat-file', '--batch-check'], cwd=top + '/r', env=ENV, input='\n'.join(before) + '\n',
                           stdout=subprocess.PIPE, text=True).stdout
    if ' missing' in there:
        return 'lost: ' + [x for x in there.split('\n') if 'missing' in x][0]
    for pack in os.listdir(top + '/r/.git/objects/pack'):
        if pack.endswith('.idx') and git(f'verify-pack .git/objects/pack/{pack}', top + '/r').returncode:
            return 'a damaged pack ' + pack
    for x in ('/r', '/w'):
        s = git('status --porcelain', top + x)
        if s.returncode:
            return 'status: ' + s.stdout[:200]
    for root, _, files in os.walk(top + '/r/.git'):         # as git says it: nobody uses it any more
        for f in files:
            if f.endswith('.lock'):
                os.unlink(os.path.join(root, f))
    for state in ('rebase --abort', 'merge --abort', 'cherry-pick --abort'):
        git(state, top + '/r')
    if name in ('merge', 'rebase', 'cherry-pick'):         # files may be written already, and are in the way then, as with git
        shutil.rmtree(top + '/r/.git/rebase-merge', ignore_errors=True)
        git('reset -q --hard', top + '/r'), git('clean -fdq', top + '/r')
    code, said = ours(line, top + '/r')
    if code and not re.search('nothing (added )?to commit|no changes added to commit|No local changes|working tree clean|cherry-pick is now empty', said):
        return f'again: {code} {said[:300]}'
    return git('fsck --full --strict', top + '/r').returncode and 'fsck after the second try'


def main():
    global ENV
    top = tempfile.mkdtemp(prefix='git-power-cut.')
    try:
        ENV = {'PATH': '/usr/bin:/bin', 'HOME': top + '/home', 'LC_ALL': 'C', 'TZ': 'UTC', 'GIT_CONFIG_NOSYSTEM': '1',
               'GIT_AUTHOR_NAME': 'T', 'GIT_AUTHOR_EMAIL': 't@example.com', 'GIT_COMMITTER_NAME': 'T',
               'GIT_COMMITTER_EMAIL': 't@example.com'}
        os.mkdir(top + '/home')
        shim = top + '/cut.so'
        if subprocess.run(['cc', '-O1', '-shared', '-fPIC', '-o', shim, HERE + '/git-power-cut.c', '-ldl']).returncode:
            sys.exit('git-power-cut: the shim cannot be built')
        prepare(top + '/base')
        dice = random.Random(7)
        only = os.environ.get('GIT_POWER_CUT', '').split(',')

        def once(name, line, at, more=None, wait=None):
            """0 done, 1 cut or killed; and what is wrong afterwards."""
            work = tempfile.mkdtemp(dir=top) + '/t'
            shutil.copytree(top + '/base', work, symlinks=True)
            for w in (work + '/w/.git', work + '/r/.git/worktrees/w/gitdir'):
                text = open(w).read().replace(top + '/base', work)
                open(w, 'w').write(text)
            before, named = held(work), names(work)
            if wait is None:
                with open(work + '/state', 'wb') as f:
                    f.truncate(8 << 20)
                more = {'LD_PRELOAD': shim, 'CUT_AT': str(at), 'CUT_STATE': work + '/state', **SYNCED, **(more or {})}
            code, said = ours(line, work + '/r', more or {}, wait=wait)
            wrong = f'status {code}: {said[:300]}' if code not in (0, -signal.SIGKILL) else sound(name, work, before, line, named)
            shutil.rmtree(os.path.dirname(work))
            return code != 0, wrong

        # As if nothing were ever synced: this has to be seen.
        if not any(once('control', 'git add . && git commit -qm next', at, {'CUT_DEAF': '1'})[1] for at in range(10, 24, 2)):
            failed.append('control')
            print('git-power-cut: FAIL the damage without a sync is not seen')
        for name, line in CASES:
            if only != [''] and name not in only:
                continue
            cuts, kills, whole = 0, int(os.environ.get('GIT_POWER_CUT_KILLS', 30)), 0
            for at in range(1, 400):
                begin = time.time()
                cut, wrong = once(name, line, at)
                if wrong:
                    failed.append(name)
                    print(f'git-power-cut: FAIL {name}, change {at}: {wrong}')
                if not cut:
                    break
                cuts += 1
            begin = time.time()
            ours(line.replace('git ', 'git --version; : ', 1), top)
            start = time.time() - begin
            shutil.copytree(top + '/base', top + '/time', symlinks=True)
            begin = time.time()
            ours(line, top + '/time/r')
            whole = max(time.time() - begin, .02)
            shutil.rmtree(top + '/time')
            for i in range(kills):
                cut, wrong = once(name, line, 0, SYNCED if i % 2 else {}, wait=start * .5 + dice.random() * (whole - start * .5))
                if wrong:
                    failed.append(name)
                    print(f'git-power-cut: FAIL {name}, killed: {wrong}')
            if not cuts:
                failed.append(name)
            print(f'git-power-cut: {name}: {cuts} cuts, {kills} kills', flush=True)
    finally:
        shutil.rmtree(top, ignore_errors=True)
    print('git-power-cut:', f'{len(failed)} FAILED' if failed else 'PASS')
    return bool(failed)


sys.exit(main())
