#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# A commit is gone: what can be told without it is told, the rest ends with an
# error, and nothing is made up in its place.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge tag diff log rev-list merge-base rev-parse branch
t () { printf '$ git %s\n' "$*"; git "$@" 2>/dev/null; echo "= $?"; }
n=1700000000
c () { n=$((n + 60)); [[ $1 != */* ]] || mkdir -p "${1%/*}"; printf '%s\n' "$2" >"$1"; git add .; GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git commit -q -m "$1 $2"; }
m () { n=$((n + 60)); GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git merge -q --no-ff -m "$1" "$2"; }
git init -q -b main .
c f one; git tag a; c d/x dee; git tag b; c f two; git tag c
git checkout -q -b side b; c h aitch; git tag s1; c h other
git checkout -q main; m merged side; git tag m; c f four; c g gee
for lost in a b c s1 m main; do
    i=$(git rev-parse $lost); o=.git/objects/${i:0:2}/${i:2}; mv "$o" kept
    echo "== without $lost"
    for w in main side c m~0; do
        for p in f d h g none; do t log --oneline $w -- $p; done
        t log --oneline --no-walk $w; t log --oneline $w; t rev-list --count $w -- h
        t log --oneline --no-walk --date-order $w c -- h
    done
    t log --oneline -g main
    t log --format='%h%d' -3 main
    t log --oneline --diff-filter=d main
    for r in main...side c...side a...c side...a; do
        t diff --stat $r; t log --oneline --boundary $r; t rev-list --left-right --count $r; done
    t merge-base c side; t merge-base --is-ancestor b side; t merge-base --is-ancestor side c
    t diff --stat a c; t diff --stat c side; t diff --stat a:f c:f; t diff --cached --stat; t diff --stat c
    t diff --stat main c
    mv kept "$o"
done
