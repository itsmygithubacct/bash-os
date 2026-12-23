#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# The lines beside a history with merges, in every order and with ranges.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge log rev-list tag branch reset commit-tree
t () { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }
n=1700000000
c () { n=$((n + 60)); echo "$1" >"${2:-$1}"; git add .; GIT_AUTHOR_DATE="$((n - ${3:-0})) +0000" GIT_COMMITTER_DATE="$n +0000" git commit -q -m "$1"; }
m () { n=$((n + 60)); GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git merge -q --no-ff -m "$1" "${@:2}" 2>&1; }

git init -q -b main .
c one; c two shared
git checkout -q -b left; c l1; c l2 shared
git checkout -q main; c three '' 500 2>/dev/null || c three
git checkout -q -b right HEAD~1; c r1; c r2; c r3
git checkout -q main; m 'merge left' left
git checkout -q -b far one 2>/dev/null || git checkout -q -b far main~2; c f1; c f2 shared
git checkout -q main; c four; m 'merge right' right; c five
git checkout -q right; c r4; m 'main into right' main; c r5
git checkout -q main; c six; git tag v1
git checkout -q --orphan alone; c a1; c a2
git checkout -q main
for i in x y z; do git checkout -q -b $i main~1; c in-$i; done
git checkout -q main; n=$((n + 60))
git reset -q --hard "$(GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git commit-tree -p main -p x -p y -p z -m 'merge of four' 'main^{tree}')"
c seven
git branch -q side main~2

t log --graph --oneline --all
t log --graph --oneline --all --date-order
t log --graph --oneline --all --author-date-order
t log --graph
t log --graph --all --color --decorate -12
t -c log.graphColors=blue,red log --graph --all --color --oneline
t log --graph --stat main -4
t log --graph -p -m main -3
t log --graph --cc --oneline main -3
t log --graph --format=format:%h%n%s main
t log --graph --format=%B main
t log --graph --format= main -3
t log --graph --oneline --first-parent main
t log --graph --oneline --author=nobody --all
t log --graph --oneline --no-merges --all
t log --graph --oneline --merges --all
t log --graph --oneline -5 --skip=2 --all
t log --graph --oneline --all -- shared
t log --graph --oneline --all --full-history -- shared
t log --graph --oneline -Sr3 --all
t log --graph --oneline --boundary v1..main
t log --graph --oneline --boundary --left-right main...right
t log --graph --boundary --oneline -3
t log --graph --oneline --until=1700000600 --all
t log --graph --oneline --since=1700000900 --all
t log --graph --no-graph --oneline -3
t log --graph --reverse
t log --graph --no-walk
