#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# A commit between two others is gone or damaged: which reaches which is told
# where that is certain, and never made up.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge-base branch tag for-each-ref rev-parse
t () { printf '$ git %s\n' "$*"; git "$@" 2>/dev/null; echo "= $?"; }
# Whether it fails is all that is the same: git lists every branch where it
# cannot tell which contain a commit that is gone.
f () { printf '$ git %s\n' "$*"; if git "$@" >out 2>err; then grep -q 'Could not read' err && echo unsure || cat out; else echo unsure; fi; rm -f out err; }
n=1700000000
c () { n=$((n + 60)); echo "$2" >"$1"; git add "$1"; GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git commit -q -m "$1 $2"; }
git init -q -b main .
c f 1; git tag -a -m t v1; git branch old; c f 2; lost=$(git rev-parse HEAD); c f 3; git branch prev; c f 4
git checkout -q -b side old; c s s; git checkout -q main
o=.git/objects/${lost:0:2}/${lost:2}; cp "$o" kept
for how in gone cut; do
    echo "== $how"
    chmod u+w "$o" 2>/dev/null
    if [ $how = gone ]; then rm -f "$o"; else head -c 12 kept >"$o"; fi
    for w in old HEAD prev; do f branch --contains $w; f branch --no-contains $w; done
    f for-each-ref '--format=%(refname)' --contains old
    f for-each-ref '--format=%(refname)' --no-contains old
    for w in main side old; do t branch --merged $w; t branch --no-merged $w; t tag --merged $w; done
    t tag --contains old
    t for-each-ref '--format=%(refname)' --merged side
    t merge-base --independent main side; t merge-base --independent side old
    t merge-base --independent main side old
    t merge-base --is-ancestor old main; t merge-base --is-ancestor old side
done
cat kept >"$o"
rm -f kept
