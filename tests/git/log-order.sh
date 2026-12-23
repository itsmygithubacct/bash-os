#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Which commits git log and git rev-list show, in what order and with what
# signs: orders, sets of refs, two sides, edges, parents and the full history.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge log rev-list tag branch update-ref
t () { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }
n=1700000000
c () { n=$((n + 60)); echo "$1" >"$2"; git add .; GIT_AUTHOR_DATE="$((n - ${3:-0})) +0000" GIT_COMMITTER_DATE="$n +0000" git commit -q -m "$1"; }
m () { n=$((n + 60)); GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git merge -q --no-ff -m "$1" "${@:2}" 2>&1; }

git init -q -b main .
t log --all --oneline
c one a; c two b; git tag v1
git checkout -q -b dev; c three a; c four c 300
git checkout -q main; c five b; c six d
git checkout -q -b topic/x; c same a; c seven d
git checkout -q main; m 'merge dev' dev; git tag -a -m t v2
c eight a; git update-ref refs/remotes/o/p dev; git update-ref refs/remotes/o/q main

for o in '' --topo-order --date-order --author-date-order --reverse '--reverse --topo-order -4' '--reverse --reverse -2'; do
    t log --oneline --all $o; t rev-list --all $o; done
t log --oneline --branches; t log --oneline --tags; t log --oneline --remotes; t log --oneline --branches='top*'
t log --oneline --branches=topic; t log --oneline --branches=none; t log --oneline --tags=v1 --not --remotes=o/p
t log --oneline --glob=heads/dev --glob='refs/tags/v*'; t log --oneline --exclude=main --branches
t log --oneline --exclude='refs/heads/*' --all; t log --oneline --all --not v1; t log --oneline --not main
t log --source --all --oneline; t log --source --branches --decorate; t log --format='%h %S %m' main topic/x
for r in main...topic/x ...topic/x topic/x... v1..main v1...main 'main ^dev'; do
    t log --oneline --left-right $r; t log --oneline --boundary $r; t log --left-right --boundary --format='%m%h' $r
    t rev-list --left-right --boundary $r; t rev-list --count $r; t rev-list --count --left-right $r; done
t log --left-right -2 main...topic/x; t log --oneline --left-only main...topic/x; t log --oneline --right-only main...topic/x
t log --left-only --right-only main; t log --oneline --boundary -2; t log --oneline --boundary --reverse -2
t log --oneline --parents; t log --parents -1 --decorate; t log --parents --format=raw -2; t rev-list --parents --all
for o in '' --full-history '--full-history --parents' --parents '--parents --topo-order' --sparse --first-parent '--full-history --topo-order' '--boundary v1..main'; do
    t log --oneline $o -- a; t rev-list $o ${o##*..*} main -- a; done
t log --full-history --parents --format='%h %p' -- a b
t log --oneline --no-walk --tags; t log --oneline --no-walk=unsorted v1 main dev; t log --no-walk=x; t log --oneline --no-walk v1..main
t log --oneline main^@; t log --oneline main~1^!; t log --oneline main~1^-; t log --oneline main~1^-2; t log --oneline main^-3
t log -n; t log -n x; t log --skip=x; t log -n2 --oneline; t log --oneline --skip 1 -2; t log --oneline -0; t log --max-count=-1 --oneline
t log nosuch; t log nosuch..main; t log main...nosuch; t log ^nosuch main; t rev-list nosuch; t rev-list main...nosuch
t rev-list --timestamp main; t rev-list --abbrev-commit --parents main; t rev-list --quiet main; t rev-list main -- c; t rev-list --objects main~1..main
