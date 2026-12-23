#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# How many digits of an id are shown, and a history that was cut off.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge log rev-list show diff blame describe rev-parse
t () { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }
n=1700000000
at () { n=$((n + 60)); GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git "$@"; }

git init -q -b main .
for i in 1 2 3 4; do echo $i >>f; git add .; at commit -q -m c$i; done
git checkout -q -b side HEAD~1; echo s >s; git add .; at commit -q -m s
git checkout -q main; at merge -q --no-ff -m merged side; echo x >>f

for a in auto 4 9 12 40 no; do
    for c in 'log --oneline -2' 'log -2 --format=%h,%p,%t' 'log --raw -p -1 HEAD~1' 'show --stat --oneline HEAD~2' diff 'diff --raw' \
        'rev-parse --short HEAD' 'describe --always' 'blame HEAD -- f' 'branch -v' 'ls-tree --abbrev HEAD' 'rev-list --abbrev-commit -1 HEAD' \
        'diff-tree --abbrev HEAD~1' 'show-ref --abbrev' 'log -1 --abbrev=6 --oneline'; do t -c core.abbrev=$a $c; done; done

echo "the history ends early"
git rev-parse HEAD~1 HEAD^2 >.git/shallow
t rev-parse --is-shallow-repository; t log --oneline; t log --graph; t log --decorate --color --oneline; t log -p --stat HEAD~1; t log --format='%h|%p|%d'
t log --format=raw -2; t log --oneline -- f; t log --parents --oneline; t rev-list --parents HEAD; t show --stat HEAD^2; t blame HEAD -- f; t merge-base main side
t log --oneline HEAD~2; t log --oneline --boundary HEAD~1..HEAD; t log --oneline main...side; t describe --always; t fsck; t status
