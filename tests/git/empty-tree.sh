#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Every repository knows the empty tree, also when it does not have it: hooks
# compare the first commit with it. fsck still says that it is not there.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit diff diff-index diff-tree ls-tree cat-file rev-parse log commit-tree fsck gc read-tree
t () { printf '$ git %s\n' "$*"; git "$@" 2>/dev/null; echo "= $?"; }
export GIT_AUTHOR_DATE='1700000000 +0000' GIT_COMMITTER_DATE='1700000000 +0000'
git init -q -b main .
e=4b825dc642cb6eb9a060e54bf8d69288fbee4904; b=e69de29bb2d1d6434b8b29ae775ad8c2e48c5391
echo one >f; mkdir d; echo 'two  ' >d/x; git add .
# As the hook that comes with git does before the first commit.
t diff-index --check --cached $e --
t diff --cached --stat $e
git commit -q -m first
for o in $e $b; do
    t cat-file -t $o; t cat-file -s $o; t cat-file -e $o; t cat-file -p $o; t ls-tree $o; t rev-parse --verify "$o^{}"
done
t diff --stat $e HEAD; t diff --name-status HEAD $e; t diff-tree -r --name-only $e HEAD; t diff $e:f HEAD:f; t diff --stat $e -- d
t log --oneline $e; t rev-parse 4b825dc
i=$(git commit-tree -m empty $e); echo "$i"; git branch bare $i
t diff --stat bare main; t log --stat --format=%s bare
t fsck --connectivity-only
git gc -q; echo "gc $?"
t ls-tree bare; t fsck --connectivity-only
git read-tree $e; echo "read-tree $?"; git ls-files; git read-tree HEAD
