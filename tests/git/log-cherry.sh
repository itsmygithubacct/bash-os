#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Commits that two sides have in common under different names, the children of
# a commit, and what lies on the way from one commit to another.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge cherry-pick log rev-list tag branch
t () { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }
n=1700000000
c () { n=$((n + 60)); echo "$1" > "$2"; git add .; GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git commit -q -m "$1"; }
p () { n=$((n + 60)); GIT_COMMITTER_DATE="$n +0000" git cherry-pick "$1" > /dev/null 2>&1; }
m () { n=$((n + 60)); GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git merge -q --no-ff -m "$1" "${@:2}" 2>&1; }

git init -q -b main .
c one a; c two b; git tag base; git checkout -q -b left
c l1 c; c l2 d; c l3 a; git tag l3; git checkout -q main; c r1 e; p left~1; c r2 b; p left~2; git tag r; c r3 e
git checkout -q -b mix base; c x1 x; m merged left; c x2 x; git checkout -q main

for r in main...left left...main main...mix r...left; do
  for o in --cherry-pick --cherry-mark --cherry '--cherry-pick --right-only' '--cherry-mark --left-right' '--cherry-pick --graph' '--cherry-mark --graph' '--cherry-pick --boundary' '--cherry-mark --no-merges --reverse'; do
    t log --oneline $o $r; case $o in *graph) continue ;; esac; t rev-list $o $r; t rev-list --count $o $r; done
  t rev-list --count --left-right --cherry-mark $r; t log --format='%m %s' --cherry-mark $r; t log --oneline --cherry-pick $r -- c b; done
t log --oneline --cherry-pick main; t log --cherry-pick --cherry-mark main...left; t log --cherry --left-only main...left
for o in '' --all --topo-order --graph --boundary '--no-merges' -3 --reverse; do t log --oneline --children $o base..mix; [ "$o" = --graph ] || t rev-list --children $o main left; done
t log --oneline --children mix -- a c; t log --children --parents -1; t log --children --format='%h %s' mix~1..mix
for o in --ancestry-path --ancestry-path=l3 --ancestry-path=x '--ancestry-path --graph' '--ancestry-path --boundary' '--ancestry-path --first-parent' "--ancestry-path=base --ancestry-path=l3"; do
  t log --oneline $o base..mix; case $o in *graph) continue ;; esac; t rev-list $o base..mix; t rev-list --count $o left~2..mix; done
t log --oneline --ancestry-path mix; t log --oneline --ancestry-path=none base..mix; t log --oneline --ancestry-path base..mix -- c x
