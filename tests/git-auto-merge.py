#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""When git writes AUTO_MERGE, which tree it names and when it goes, beside Debian's git.

Each sequence runs twice in repositories of the same content. After each command
the status, AUTO_MERGE with its tree, the other files of the state and the logs
are compared, and what the commands say that read AUTO_MERGE.

usage: git-auto-merge.py BASH"""
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

BASH = os.path.abspath(sys.argv[1])
GIT = '/usr/bin/git'
if not os.path.exists(GIT):
    print('git-auto-merge: skipped, there is no git to compare with')
    sys.exit(0)
ENV = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_EDITOR': ':',
       'GIT_AUTHOR_DATE': '1700000000 +0000', 'GIT_COMMITTER_DATE': '1700000000 +0000',
       'GIT_AUTHOR_NAME': 'A', 'GIT_AUTHOR_EMAIL': 'a@example.org',
       'GIT_COMMITTER_NAME': 'C', 'GIT_COMMITTER_EMAIL': 'c@example.org'}
# main is "m"; "s" clashes in f and bin, "five" in f only, "clean" and "fourth" do not.
SETUP = r'''set -e; git init -q -b m .; seq 9 > f; seq 9 > g; echo k > k; mkdir d; echo x > d/x; printf 'a\0b' > bin
c () { git add -A; git commit -qm "$1"; }
b () { git checkout -q -b "$1" base; }
c base; git tag base
b s; sed -i 's/^5$/side/' f; sed -i 1s/1/one/ g; echo new > n; printf 'a\0c' > bin; c s1; echo s2 > d/x; c s2; echo s3 > s3; c s3
git checkout -q m; sed -i 's/^5$/main/' f; sed -i 9s/9/nine/ g; printf 'a\0d' > bin; c m1; git rm -q k; c m2
b clean; echo c > c; c c1; b dele; git rm -q f; c d1; b ren; git mv f f2; sed -i 's/^5$/ren/' f2; c r1; b link; rm k; ln -s f k; c l1
b fourth; sed -i 's/^2$/two/' f; c f1; b five; sed -i 's/^5$/five/' f; c v1; b df; git rm -q f; mkdir f; echo in > f/in; c df1
b md; chmod +x f; c x1; git checkout -q m'''
SETTLE = 'printf "%s\\n" done > f; printf ab > bin; git add f bin'
CASES = (
    # merge, and how one ends
    ('git merge s', 'git diff AUTO_MERGE', SETTLE, 'git diff --name-status AUTO_MERGE', 'git rev-parse AUTO_MERGE', 'git commit -qm x'),
    ('git merge s', 'git show AUTO_MERGE:f', 'git ls-tree -r AUTO_MERGE', 'git for-each-ref', 'git merge --abort'),
    ('git merge five', 'git merge --quit'), ('git merge s', SETTLE, 'git merge --continue'), ('git merge five', 'git reset --hard'),
    ('git merge five', 'git reset'), ('git merge five', 'git checkout -f clean'), ('git merge clean',),
    ('git merge --no-commit clean', 'git commit -qm x'), ('git merge --squash s', SETTLE, 'git commit -qm x'),
    ('git merge --squash clean', 'git checkout -q s'), ('git checkout -q base', 'git merge s'), ('git merge -s ours s',),
    ('git merge -s ort five',), ('git merge -s recursive five',), ('git merge -X ours s',),
    ('git merge dele',), ('git merge ren',), ('git merge link',), ('git merge md',), ('git merge df', 'git ls-tree -r AUTO_MERGE'),
    ('git -c merge.conflictStyle=diff3 merge five', 'git show AUTO_MERGE:f'),
    ('echo "f conflict-marker-size=12" > .gitattributes', 'git merge five', 'git show AUTO_MERGE:f'),
    # one that is refused takes the changes back out of a stash
    ('echo z >> f', 'git merge s'), ('echo z >> d/x', 'git merge s'), ('echo z > g; git add g', 'git merge s'), ('echo z > n', 'git merge s'),
    ('git worktree add -q ../w m~1 2>/dev/null', 'git -C ../w merge s', 'git -C ../w rev-parse AUTO_MERGE'),
    # cherry-pick and revert
    ('git cherry-pick s~2', SETTLE, 'git cherry-pick --continue'), ('git cherry-pick s~2', SETTLE, 'git commit -qm x'),
    ('git cherry-pick s~2', 'git cherry-pick --abort'), ('git cherry-pick s~2 s', 'git cherry-pick --skip'),
    ('git cherry-pick five', 'git cherry-pick --quit'), ('git cherry-pick s',), ('git cherry-pick -n s',), ('git cherry-pick -n five',),
    ('git cherry-pick base..s', SETTLE, 'git cherry-pick --continue'), ('git cherry-pick --strategy=recursive five',),
    ('git checkout -q s; echo q > f; git commit -qam q', 'git revert HEAD~3', SETTLE, 'git revert --continue'), ('git revert --no-edit HEAD',),
    # rebase
    ('git rebase s', SETTLE, 'git rebase --continue'), ('git rebase s', 'git rebase --abort'), ('git rebase s', 'git rebase --skip'),
    ('git rebase s', 'git rebase --quit'), ('git rebase s', 'git reset -q --hard', 'git rebase --quit', 'git rebase HEAD'),
    ('git rebase s', 'git reset -q --hard', 'git rebase --quit', 'git -c merge.renameLimit=x rebase five'),
    ('git cherry-pick five~1..five; git checkout -q five; git checkout -q m; git cherry-pick --empty=drop clean', 'git cherry-pick --empty=drop clean'),
    ('git cherry-pick fourth; git checkout -q fourth; git commit -q --amend -m again', 'git rebase --reapply-cherry-picks m'), ('git rebase clean',), ('git rebase --apply five', 'git rebase --abort'),
    ('git rebase -s recursive five',), ('git checkout -q fourth; git merge -qm mm clean', 'git rebase -r five'),
    # stash, and what is put aside
    ('echo st > f; git stash -q; echo o > f; git commit -qam o', 'git stash pop'), ('echo st > c2; git add c2; git stash -q', 'git stash pop'),
    ('echo st >> d/x', 'git merge --autostash clean'), ('echo st >> d/x', 'git merge --no-commit --autostash clean', 'git commit -qm x'),
    ('echo st >> d/x', 'git merge --autostash five', 'git merge --abort'), ('sed -i 2s/.*/zz/ f', 'git merge --autostash fourth'),
    ('echo st >> d/x', 'git rebase --autostash clean'),
    # none of these does
    ('echo dirt > d/x', 'git checkout -q -m clean'), ('git format-patch -1 -o ../p five', 'git am -3 ../p/0001-v1.patch', 'git am --abort'),
    # its log
    ('git config core.logAllRefUpdates always', 'git merge five', 'cut -d" " -f1,2 .git/logs/AUTO_MERGE', 'git merge --abort',
     'git cherry-pick five', 'cut -d" " -f1,2 .git/logs/CHERRY_PICK_HEAD'),
)
LOOK = r'''for x in .git/AUTO_MERGE .git/worktrees/*/AUTO_MERGE; do [ -e "$x" ] && echo "$x $(cat "$x")" && /usr/bin/git cat-file -t "$(cat "$x")"; done
ls .git | grep -E 'HEAD|MSG|MODE|AUTO'; ls .git/logs'''
READS = ('git diff', 'git show', 'git ls-tree', 'git rev-parse', 'git for-each-ref', 'cut', 'git -C ../w rev-parse')


def steps(ours, case):
    seen = []
    with tempfile.TemporaryDirectory() as top:
        where, env = top + '/r', {**ENV, 'HOME': top}
        os.mkdir(where)
        subprocess.run(['/bin/bash', '-c', SETUP], cwd=where, env=env, check=True, capture_output=True)
        for line in case:
            shell = [BASH, '--norc', '--noprofile'] if ours else ['/bin/bash']
            done = subprocess.run([*shell, '-c', line], cwd=where, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
            look = subprocess.run(['/bin/bash', '-c', LOOK], cwd=where, env=env, capture_output=True, text=True)
            seen.append((line, done.returncode, look.stdout, done.stdout if line.startswith(READS) else b''))
    return seen


bad = count = 0
with ThreadPoolExecutor(4) as pool:
    for case, want, have in zip(CASES, pool.map(lambda c: steps(0, c), CASES), pool.map(lambda c: steps(1, c), CASES)):
        for one, other in zip(want, have):
            count += 1
            if one != other:
                bad += 1
                print('git-auto-merge:', ' ; '.join(case), '\n  after', one[0], '\n  git    ', one[1:], '\n  bash-os', other[1:])
print(f'git-auto-merge: {len(CASES)} sequences, {count} commands, {bad} wrong')
sys.exit(bad != 0)
