#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# A commit or a tag that is there but cannot be read is never taken for "no
# commit"; and who does not come to one that is damaged or gone is not stopped.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit branch tag diff diff-index rev-list log rev-parse blame describe format-patch
t () { printf '$ git %s\n' "$*"; git "$@" 2>/dev/null; echo "= $?"; }
n=1700000000
c () { n=$((n + 60)); git add -A; GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git commit -q -m "$1"; }
hurt () {   # HOW ID
    o=.git/objects/${2:0:2}/${2:2}; cp "$o" kept; rm -f "$o"
    if [ "$1" = cut ]; then head -c 12 kept >"$o"; fi; }
heal () { rm -f "$o"; mv kept "$o"; }
git init -q -b main .
for i in 1 2 3 4; do echo $i >f; echo $i >>h; c "c$i"; done
git branch side HEAD~1; GIT_COMMITTER_DATE="$n +0000" git tag -am note ann; echo x >f; echo y >new; git add new
for how in cut gone; do
    echo "== $how: the commit of HEAD"; hurt $how "$(git rev-parse main)"
    for a in '' -S1 --quiet --stat; do t diff --cached $a; t diff-index --cached $a HEAD; done
    t diff --name-status; t diff --name-status side~1 side; t diff --cached --name-only side
    for a in HEAD main ann --all --branches --tags 'side main' 'side ^main' '^side main' '--no-walk main' '-1 HEAD' side; do
        t rev-list $a; t rev-list --count $a; t log --oneline $a; done
    heal; echo "== $how: a tag"; hurt $how "$(git rev-parse ann)"
    for a in ann --all --tags main; do t rev-list $a; t rev-list --count $a; done
    heal
done
t rev-list 'main^{tree}'; t rev-list side:f; t rev-list side 'main^{tree}'
git checkout -q -f main; echo more >>f; c c5; echo mm >>f; c c6; git tag light HEAD~1; echo z >>h; c c7
back=$(git rev-parse HEAD~5)
for tag in with without; do for how in cut gone; do
    echo "== $how: further down, $tag a tag"; hurt $how "$back"
    t blame -s f; t blame -s -L1,1 f; t blame -s -L5,5 h
    t describe --all; t describe --all HEAD~2; t describe --tags HEAD~2
    if [ $tag = with ]; then for a in '' --tags --always '--always --abbrev=0' --long; do t describe $a; done
    elif [ $how = gone ]; then t describe --always; t describe --all --always HEAD~1; fi
    for a in -1 -2 -4; do t format-patch -N --stdout $a | sed "/^-- $/,/^$/d"; done
    for a in -1 -3; do t log --oneline $a; done
    heal
done; git tag -d ann light >/dev/null 2>&1 || :; done
