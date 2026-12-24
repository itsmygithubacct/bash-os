#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""bash-os and git read and write each other's refs, packed or loose.

Usage: python3 tests/git-refs.py [BINARY]

Real git builds a repository, packs its refs away into packed-refs, and
bash-os's git must still resolve, list and delete them. Then bash-os writes
refs and reflog entries, and git must read those back and pass fsck.
"""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
binary = Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash')
if not binary.is_absolute():
    binary = (ROOT/binary).resolve()
GIT = shutil.which('git')
if not GIT:
    raise SystemExit('git-refs: real git is required as the reference')
checks = 0

ENV = {'LC_ALL': 'C', 'TZ': 'UTC', 'GIT_CONFIG_NOSYSTEM': '1',
       'GIT_AUTHOR_NAME': 'Refs Author', 'GIT_AUTHOR_EMAIL': 'author@bash-os.test',
       'GIT_AUTHOR_DATE': '1750000000 +0000',
       'GIT_COMMITTER_NAME': 'Refs Committer', 'GIT_COMMITTER_EMAIL': 'committer@bash-os.test',
       'GIT_COMMITTER_DATE': '1750000100 +0000'}


def check(condition, *context):
    global checks
    assert condition, context
    checks += 1


def git(directory, *args, status=0):
    result = subprocess.run([GIT, '-C', str(directory), *map(str, args)],
                            capture_output=True, timeout=120,
                            env={**os.environ, **ENV, 'HOME': str(directory)})
    assert result.returncode == status, (args, result.returncode, result.stderr[:400])
    return result.stdout.decode()


def bgit(directory, *args, status=0):
    """bash-os's git, with an empty PATH so only its own builtins answer."""
    result = subprocess.run(
        [str(binary), '--noprofile', '--norc', '-c', 'PATH=; git "$@"', 'git', *map(str, args)],
        capture_output=True, timeout=120, cwd=directory,
        env={**ENV, 'HOME': str(directory)})
    assert result.returncode == status, (args, result.returncode, result.stdout[:200], result.stderr[:400])
    return result.stdout.decode()


with tempfile.TemporaryDirectory(prefix='git-refs-') as directory:
    tmp = Path(directory)
    repo = tmp/'repo'
    repo.mkdir()
    git(repo, 'init', '-q', '-b', 'main')
    (repo/'a.txt').write_text('one\n')
    git(repo, 'add', '.')
    git(repo, 'commit', '-q', '-m', 'first commit')
    git(repo, 'branch', 'topic')
    git(repo, 'tag', 'light')
    git(repo, 'tag', '-a', 'annotated', '-m', 'an annotated tag')
    (repo/'a.txt').write_text('two\n')
    git(repo, 'commit', '-q', '-a', '-m', 'second commit')

    head = git(repo, 'rev-parse', 'HEAD').strip()
    first = git(repo, 'rev-parse', 'HEAD~1').strip()

    # Loose refs first.
    check(bgit(repo, 'rev-parse', 'HEAD').strip() == head, 'rev-parse HEAD')
    check(bgit(repo, 'show-ref') == git(repo, 'show-ref'), 'show-ref, loose')
    check(bgit(repo, 'for-each-ref') == git(repo, 'for-each-ref'), 'for-each-ref, loose')

    # git packs the refs away; the loose files are gone.
    git(repo, 'pack-refs', '--all')
    check((repo/'.git/packed-refs').is_file(), 'packed-refs written')
    loose = [p for p in (repo/'.git/refs').rglob('*') if p.is_file()]
    check(not loose, 'refs still loose after pack-refs', loose)

    check(bgit(repo, 'show-ref') == git(repo, 'show-ref'), 'show-ref, packed')
    check(bgit(repo, 'for-each-ref') == git(repo, 'for-each-ref'), 'for-each-ref, packed')
    check(bgit(repo, 'rev-parse', 'topic').strip() == git(repo, 'rev-parse', 'topic').strip(),
          'rev-parse a packed branch')
    check(bgit(repo, 'rev-parse', 'light').strip() == git(repo, 'rev-parse', 'light').strip(),
          'rev-parse a packed lightweight tag')
    check(bgit(repo, 'rev-parse', 'annotated^{commit}').strip()
          == git(repo, 'rev-parse', 'annotated^{commit}').strip(), 'peel a packed annotated tag')
    check(bgit(repo, 'show-ref', '--verify', 'refs/heads/topic')
          == git(repo, 'show-ref', '--verify', 'refs/heads/topic'), 'show-ref --verify, packed')

    # bash-os updates a packed ref: the new value wins, and git sees it.
    # To what it holds already nothing is written, as with git.
    bgit(repo, 'update-ref', 'refs/heads/topic', first)
    check(not (repo/'.git/refs/heads/topic').exists(), 'no loose ref without a change')
    bgit(repo, 'update-ref', 'refs/heads/topic', head)
    bgit(repo, 'update-ref', 'refs/heads/topic', first)
    check(git(repo, 'rev-parse', 'topic').strip() == first, 'git reads a ref bash-os updated')
    check((repo/'.git/refs/heads/topic').is_file(), 'the update is a loose ref')

    # bash-os deletes one that is only packed, and git agrees it is gone.
    bgit(repo, 'update-ref', '-d', 'refs/tags/light')
    git(repo, 'rev-parse', 'light', status=128)
    check('refs/tags/light' not in git(repo, 'show-ref'), 'deleted from packed-refs')
    check(git(repo, 'fsck', '--strict', '--no-progress') == '', 'fsck after the deletions')

    # A reflog bash-os wrote, read by git.
    bgit(repo, 'update-ref', '-m', 'moved by bash-os', 'refs/heads/topic', head)
    entries = git(repo, 'log', '-g', '--format=%gd %gn %ge %gs', 'refs/heads/topic').splitlines()
    check(any('moved by bash-os' in line for line in entries), 'git reads the reflog message', entries)
    check(any('Refs Committer' in line and 'committer@bash-os.test' in line for line in entries),
          'the identity is the configured one', entries)
    check(bgit(repo, 'reflog', 'topic').splitlines()[0].endswith('moved by bash-os'),
          'bash-os reads its own reflog')
    check(git(repo, 'rev-parse', 'topic@{1}').strip() == first, 'git resolves the previous value')
    check(bgit(repo, 'rev-parse', 'topic@{1}').strip() == first, 'bash-os resolves it too')

    # A symbolic ref written by bash-os, and HEAD still resolving for both.
    bgit(repo, 'symbolic-ref', 'HEAD', 'refs/heads/topic')
    check(git(repo, 'symbolic-ref', 'HEAD').strip() == 'refs/heads/topic', 'git reads the symref')
    check(git(repo, 'rev-parse', 'HEAD').strip() == head, 'HEAD resolves through it')
    check(bgit(repo, 'rev-parse', '--abbrev-ref', 'HEAD').strip() == 'topic', 'abbrev-ref')

    # A locked ref is refused, with git's message.
    (repo/'.git/refs/heads/topic.lock').write_text('')
    result = subprocess.run(
        [str(binary), '--noprofile', '--norc', '-c',
         'PATH=; git update-ref refs/heads/topic "$1"', 'git', first],
        capture_output=True, cwd=repo, env={**ENV, 'HOME': str(repo)}, timeout=60)
    check(result.returncode == 128, 'a held lock fails', result.returncode)
    check(b'File exists' in result.stderr, 'the message names the lock', result.stderr[:200])
    (repo/'.git/refs/heads/topic.lock').unlink()
    check(git(repo, 'rev-parse', 'topic').strip() == head, 'the ref is unchanged')

    # Two that pack all the time, and two that write: one makes a branch and
    # takes it away again, one moves another to and fro. What update-ref said
    # it did is there afterwards, whatever a packer had read before. Real git
    # is no part of this: beside its pack-refs a branch can be lost.
    busy = tmp/'busy'
    git(tmp, 'init', '-q', '-b', 'main', str(busy))
    git(busy, 'config', 'core.filesRefLockTimeout', '20000')
    git(busy, 'config', 'core.packedRefsTimeout', '20000')
    ids = [git(busy, 'commit-tree', '-m', str(i), git(busy, 'write-tree').strip()).strip()
           for i in range(3)]
    pack = 'while ((SECONDS < 4)); do git pack-refs --all 2> /dev/null; done'
    write = 'ids=($1); while ((SECONDS < 4)); do id=${ids[n++ %% 3]}; ' \
            'git update-ref refs/heads/$0 $id && [[ $(git rev-parse -q --verify refs/heads/$0) = $id ]] || ' \
            'echo "$0 $n"; %s; done'
    running = [subprocess.Popen([str(binary), '--noprofile', '--norc', '-c', script, name, ' '.join(ids)],
                                cwd=busy, env={**ENV, 'HOME': str(busy), 'PATH': ''},
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
               for name, script in (('pack', pack), ('pack', pack),
                                    ('u/x', write % ':'),
                                    ('v/y', write % 'git update-ref -d refs/heads/$0'))]
    said = [one.communicate(timeout=60)[0] for one in running]
    check(said == [b''] * 4, 'no branch is lost while others pack', said)

    # A repository for a group: whatever is made in it has git's modes.
    def modes(run, name, umask, *option):
        """The modes of a repository RUN made and worked in, without the names
        of its objects."""
        repo = tmp/f'shared-{name}'
        repo.mkdir()
        old = os.umask(umask)
        try:
            run(repo, 'init', '-q', '-b', 'main', *option)
            for n in range(2):
                (repo/'a').write_text(f'{n}\n')
                run(repo, 'add', 'a')
                run(repo, 'commit', '-q', '-m', 'm')
            run(repo, 'branch', 'b/c')
            run(repo, 'tag', 't')
            run(repo, 'reset', '-q', '--hard', 'HEAD~1')
            run(repo, 'pack-refs', '--all')
        finally:
            os.umask(old)
        found = set()
        for path in (repo/'.git').rglob('*'):
            where = str(path.relative_to(repo/'.git'))
            if where.startswith(('hooks', 'branches', 'info', 'description')):
                continue
            if where.startswith('objects/') and where[8:10] not in ('in', 'pa'):
                where = 'object' if path.is_file() else 'folder'
            found.add((where, oct(path.stat().st_mode & 0o7777)))
        return found

    # And what comes in with a push, from somebody whose umask shuts the group out.
    def pushed(run, name):
        repo, work = tmp/f'{name}.git', tmp/f'{name}-work'
        repo.mkdir()
        work.mkdir()
        old = os.umask(0o022)
        try:
            run(tmp, 'init', '-q', '--bare', '--shared', str(repo))
            run(work, 'init', '-q', '-b', 'main')
            (work/'a').write_text('1\n')
            run(work, 'add', 'a')
            run(work, 'commit', '-q', '-m', 'm')
            run(work, 'push', '-q', str(repo), 'main:refs/heads/x/y')
        finally:
            os.umask(old)
        return {(name, oct((repo/name).stat().st_mode & 0o7777))
                for name in ('.', 'HEAD', 'config', 'description', 'objects', 'refs/heads/x',
                             'refs/heads/x/y')} | {
            oct(one.stat().st_mode & 0o7777) for one in repo.glob('objects/??')}

    ours, theirs = pushed(bgit, 'ours-push'), pushed(git, 'git-push')
    check(ours == theirs, 'modes after a push', sorted(map(str, ours ^ theirs)))

    for name, umask, option in (('none', 0o027, ()), ('group', 0o077, ('--shared',)),
                                ('all', 0o022, ('--shared=all',)), ('mode', 0o002, ('--shared=0640',))):
        ours, theirs = modes(bgit, 'ours-' + name, umask, *option), modes(git, 'git-' + name, umask, *option)
        check(ours == theirs, f'modes, shared {name}', sorted(ours ^ theirs))

    # Many refs: a clone has them in one file, and each command that goes over
    # them leaves the same files as git's
    def told(repo):
        base = repo if (repo/'HEAD').is_file() else repo/'.git'
        files = {str(p.relative_to(base)): p.read_text() for p in (base/'refs').rglob('*') if p.is_file()}
        files['packed-refs'] = (base/'packed-refs').read_text() if (base/'packed-refs').exists() else ''
        files['logs'] = sorted(str(p.relative_to(base)) for p in (base/'logs').rglob('*') if p.is_file())
        return files

    def differ(one, two):
        return [(k, one.get(k), two.get(k)) for k in {**one, **two} if one.get(k) != two.get(k)
                ] if isinstance(one, dict) else (one[:300], two[:300])

    def stream(run, repo, text):
        done = subprocess.run([GIT, '-C', str(repo), *run], input=text.encode(), capture_output=True,
                              env={**os.environ, **ENV, 'HOME': str(tmp)}, timeout=120)
        assert done.returncode == 0, done.stderr

    far = tmp/'far'
    git(tmp, 'clone', '-q', str(repo), str(far))
    stream(('update-ref', '--stdin'), far, ''.join(f'create refs/heads/n/{i:03} {(head, first)[i % 2]}\n'
                                                    for i in range(600)))
    git(far, 'tag', '-a', 'v1', '-m', 'v1', first)
    git(far, 'tag', '-a', 'of-a-tag', '-m', 'again', 'v1')
    git(far, 'bundle', 'create', '-q', str(tmp/'bundle'), '--all')
    git(far, 'update-ref', 'refs/other/one', head)
    for name, source, options in (
            ('plain', far, ()), ('bare', far, ('--bare',)), ('mirror', far, ('--mirror',)),
            ('single', far, ('--single-branch',)), ('no-tags', far, ('--no-tags',)),
            ('at-tag', far, ('-b', 'v1')), ('branch', far, ('-b', 'n/007', '-o', 'up')),
            ('bundle', tmp/'bundle', ()), ('file', f'file://{far}', ('--depth', '1'))):
        both = {}
        for who, run in (('ours', bgit), ('git', git)):
            run(tmp, 'clone', '-q', *options, str(source), str(tmp/f'{who}-{name}'))
            both[who] = told(tmp/f'{who}-{name}')
        # git gives the tags that come along with one branch a file each
        if name in ('single', 'file'):
            both = {who: git(tmp/f'{who}-{name}', 'for-each-ref') for who in both}
        check(both['ours'] == both['git'], 'the refs of a clone', name, differ(both['ours'], both['git']))
    ours, theirs = tmp/'ours-plain', tmp/'git-plain'
    check(bgit(ours, 'remote', 'show', 'origin') == git(theirs, 'remote', 'show', 'origin'),
          'remote show with many branches')
    check(bgit(ours, 'remote', 'show', '-n', 'origin') == git(theirs, 'remote', 'show', '-n', 'origin'),
          'remote show -n with many branches')
    for repo_, run in ((ours, bgit), (theirs, git)):
        git(repo_, 'config', 'branch.w0.remote', 'origin')
        run(repo_, 'branch', '-q', 'w0', first)
        git(repo_, 'config', 'branch.w0.merge', 'refs/heads/n/001')
    check(bgit(ours, 'remote', 'show', 'origin') == git(theirs, 'remote', 'show', 'origin'),
          'remote show with a branch of ours')

    def step(what, *args):
        check(bgit(ours, *args) == git(theirs, *args), what, 'what is said')
        check(told(ours) == told(theirs), what, 'the files', differ(told(ours), told(theirs)))

    stream(('update-ref', '--stdin'), far, ''.join(f'delete refs/heads/n/{i:03}\n' for i in range(100)))
    step('prune', 'remote', 'prune', 'origin')
    stream(('update-ref', '--stdin'), far, ''.join(f'delete refs/heads/n/{i:03}\n' for i in range(100, 200)))
    stream(('update-ref', '--stdin'), far, f'update refs/heads/n/300 {first}\ncreate refs/heads/n/100/below {first}\n')
    step('fetch --prune', 'fetch', '-q', '--prune')
    step('remote rename', 'remote', 'rename', 'origin', 'other')
    step('remote rename into itself', 'remote', 'rename', 'other', 'other/n')
    step('pack-refs', 'pack-refs', '--all')
    step('remote rename when they are packed', 'remote', 'rename', 'other/n', 'other')
    step('remote rm', 'remote', 'rm', 'other')
    # gc puts them together, unless it is told not to
    for value in ('false', 'notbare', 'true'):
        for name in ('ours-plain', 'ours-bare'):
            one, two = tmp/name, tmp/name.replace('ours', 'git')
            for repo_, run in ((one, bgit), (two, git)):
                git(repo_, 'update-ref', f'refs/heads/{value}', head)
                git(repo_, 'config', 'gc.packRefs', value)
                run(repo_, 'gc', '-q')
            check(told(one) == told(two), 'gc.packRefs', value, name, differ(told(one), told(two)))
    # A line of a packed file that somebody else wrote since is seen
    one = tmp/'ours-single'
    script = ('git rev-parse refs/heads/x; "$1" update-ref refs/heads/x "$2"; "$1" pack-refs --all; '
              'git rev-parse refs/heads/x; "$1" update-ref refs/heads/x "$3"; "$1" pack-refs --all; '
              'git rev-parse refs/heads/x')
    git(one, 'update-ref', 'refs/heads/x', first)
    git(one, 'pack-refs', '--all')
    done = subprocess.run([str(binary), '--noprofile', '--norc', '-c', script, '_', GIT, head, first], cwd=one,
                          env={**ENV, 'HOME': str(tmp)}, capture_output=True, timeout=60)
    check(done.stdout.decode().split() == [first, head, first], 'packed refs that change', done.stdout, done.stderr)
    # A far end with names that cannot be beside each other: no clone
    odd = tmp/'odd'
    git(tmp, 'clone', '-q', '--bare', str(repo), str(odd))
    git(odd, 'pack-refs', '--all')
    with open(odd/'packed-refs', 'w') as f:
        f.write(f'# pack-refs with: peeled fully-peeled sorted \n{head} refs/heads/main\n{head} refs/heads/main/in\n')
    done = subprocess.run([str(binary), '--noprofile', '--norc', '-c', 'git clone -q "$1" "$2"', '_',
                           str(odd), str(tmp/'odd-clone')], env={**ENV, 'HOME': str(tmp)},
                          capture_output=True, timeout=60)
    check(done.returncode == 128 and not (tmp/'odd-clone').exists(), 'names in the way of each other',
          done.returncode, done.stderr)

# What is in the way of a ref counts the same for one with a file and one that
# is in packed-refs only: a lock of it, a folder with nothing in it, a line of
# packed-refs that is none.
with tempfile.TemporaryDirectory(prefix='git-refs.') as folder:
    tmp = Path(folder)
    far = tmp/'far'
    git(tmp, 'init', '-q', '-b', 'main', str(far))
    git(far, 'commit', '-q', '--allow-empty', '-m', 'one')
    for name in ('a', 'b', 'd/x'):
        git(far, 'branch', name)
    git(tmp, 'clone', '-q', str(far), str(tmp/'start'))
    for name in ('one', 'two', 'd/s'):
        git(tmp/'start', 'branch', '--no-track', name)
        git(tmp/'start', 'tag', f't/{name}')
    git(far, 'branch', '-D', 'a', 'd/x')

    def state(where):
        return (git(where, 'for-each-ref'), git(where, 'remote'), git(where, 'symbolic-ref', 'HEAD'))

    def outcome(kind, hinder, words, number):
        got = []
        for who in ('ours', 'git'):
            where = tmp/f'{who}-{number}'
            subprocess.run(['cp', '-a', str(tmp/'start'), str(where)], check=True)
            if kind == 'packed':
                git(where, 'pack-refs', '--all')
            hinder(where/'.git')
            program = [GIT] if who == 'git' else [str(binary), '--noprofile', '--norc', '-c',
                                                  'PATH=; git "$@"', 'git']
            done = subprocess.run([*program, *words], cwd=where, capture_output=True, timeout=120,
                                  env={**ENV, 'HOME': str(tmp), 'PATH': '/usr/bin:/bin'})
            for lock in (where/'.git').rglob('*.lock'):
                lock.unlink()
            packed = where/'.git/packed-refs'
            if packed.exists():
                packed.write_text(packed.read_text().replace('no line\n', ''))
            got.append((done.returncode, state(where)))
        return got

    def lock(name):
        def make(at):
            (at/name).parent.mkdir(parents=True, exist_ok=True)
            (at/f'{name}.lock').touch()
        return make

    def folder_at(name):
        def make(at):
            if not (at/name).is_file():
                (at/name/'left').mkdir(parents=True)
        return make

    def bad_line(at):
        if (at/'packed-refs').exists():
            with open(at/'packed-refs', 'a') as f:
                f.write('no line\n')

    one, tag, theirs = 'refs/heads/one', 'refs/tags/t/one', 'refs/remotes/origin/a'
    cases = [(lock(theirs), words) for words in (
                 ('remote', 'rm', 'origin'), ('remote', 'rename', 'origin', 'up'), ('remote', 'prune', 'origin'),
                 ('fetch', '-q', '--prune'), ('gc', '-q'), ('pack-refs', '--all'))]
    cases += [(lock(one), words) for words in (
                 ('branch', '-D', 'two', 'one', 'd/s'), ('update-ref', '-d', one), ('branch', '-m', 'one', 'new'))]
    cases += [(lock(tag), ('tag', '-d', 't/two', 't/one')), (lock('packed-refs'), ('branch', '-D', 'one', 'two')),
              (lock('packed-refs'), ('remote', 'rm', 'origin'))]
    cases += [(folder_at(one), words) for words in (
                 ('branch', '-D', 'd/s', 'one'), ('branch', '-f', 'one', 'HEAD'), ('update-ref', one, 'HEAD'),
                 ('update-ref', '-d', one), ('branch', '-m', 'one', 'new'), ('branch', '-M', 'two', 'one'))]
    cases += [(folder_at(tag), ('tag', '-d', 't/one', 't/two')), (folder_at(tag), ('tag', '-f', 't/one', 'HEAD'))]
    cases += [(folder_at(theirs), words) for words in (
                 ('fetch', '-q', '--prune'), ('remote', 'prune', 'origin'), ('remote', 'rm', 'origin'),
                 ('remote', 'rename', 'origin', 'up'))]
    cases += [(bad_line, words) for words in (
                 ('fetch', '-q', '--prune'), ('remote', 'prune', 'origin'), ('remote', 'rm', 'origin'),
                 ('remote', 'rename', 'origin', 'up'), ('branch', '-D', 'one'), ('tag', '-d', 't/one'),
                 ('pack-refs', '--all'))]
    nothing = lambda at: None
    cases += [(nothing, words) for words in (
                 ('update-ref', '-d', 'refs/heads/nope'), ('update-ref', '-d', 'refs/heads/nope', 'HEAD'),
                 ('branch', '-D', 'one', 'nope', 'two'), ('branch', '-D', 'one', 'one'),
                 ('tag', '-d', 't/one', 't/one'), ('-c', 'gc.packRefs=x', 'gc', '-q'),
                 ('-c', 'gc.packRefs=2', 'gc', '-q'))]
    number = 0
    for hinder, words in cases:
        for kind in ('loose', 'packed'):
            number += 1
            ours, theirs_ = outcome(kind, hinder, words, number)
            # A remote that cannot be renamed stays as it was, where git has
            # its settings changed already
            if 'rename' in words and theirs_[0] == 128:
                theirs_ = (128, state(tmp/'start'))
            check(ours == theirs_, kind, words, number, ours, theirs_)

print(f'git-refs: {checks} checks passed')
