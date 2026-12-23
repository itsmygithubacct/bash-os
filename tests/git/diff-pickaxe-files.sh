#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# -S and -G where one side is the working tree, both ways round, and a change
# whose content is gone; -L together with them and with --diff-filter.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit mv diff diff-files diff-index log rev-parse
t () { printf '$ git %s\n' "$*"; git "$@" 2>&1; echo "= $?"; }
n=1700000000
c () { n=$((n + 60)); git add -A; GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git commit -q -m "$1"; }
git init -q -b main .
printf '%s\n' 1 2 3 >f; echo gee >g; echo gone >h; c one
printf '%s\n' 1 2 needle >new; echo 9 >f; c two
printf '%s\n' 1 two needle >new; c three
printf '%s\n' 1 two needle end >new; echo zz >g; c four
git mv new newer; printf '%s\n' one TWO needle end >newer; c five
for w in '-L1,2:newer' '-L1,2:f' '-L3,3:newer' '-L1,2:newer -L1,1:g'; do
    for o in '' --diff-filter=A --diff-filter=M --diff-filter=a --diff-filter=R -Sneedle -Stwo -S1 -Gend \
             '-Snothing --diff-filter=M' '-Snothing --no-renames'; do t log --oneline $w $o; done; done
echo needle >>f; echo 'staged needle' >g; echo needle >added; git add added g; echo more >>g; rm h
for o in -Sneedle -Gneedle '-Sneedle --quiet' '-Snothing --quiet' '-Gnee.le --stat' '-Smore -R' '-Gmore --name-status' \
         '-Sgone' '-Sneedle --pickaxe-all --name-only' '-Snee.le --pickaxe-regex --numstat'; do
    for r in '' HEAD --cached HEAD~3; do t diff $o $r; done
    t diff-files -p $o; t diff-index -p $o HEAD
done
b=$(git rev-parse HEAD~1:g); rm -f ".git/objects/${b:0:2}/${b:2}"
for o in -Sneedle -Gneedle; do t diff $o HEAD~2 HEAD~1; t diff $o HEAD~2 HEAD~1 -- newer; t log --oneline $o; done
