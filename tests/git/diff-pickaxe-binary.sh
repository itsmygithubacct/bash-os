#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# -S and -G over binary files on one side or both, lines with NUL bytes, very
# long lines, and paths that are not merged.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge diff diff-files diff-index log show
t () { printf '$ git %s\n' "$*"; git "$@" 2>&1; echo "= $?"; }
n=1700000000
c () { n=$((n + 60)); git add -A; GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git commit -q -m "$1"; }
git init -q -b main .
long=$(printf '%070000d' 0)
printf 'needle\none\n' >text-binary; printf 'x\0\n' >binary-text; printf 'x\0\nneedle\n' >both
printf 'x\0needle\n' >behind; echo "$long" >long; echo k >text; echo needle >gone; echo 'aaa aa' >begin; c one
printf 'x\0\n' >text-binary; printf 'needle\none\n' >binary-text; printf 'x\0\n' >both
printf 'x\0none\n' >behind; echo "${long}needle" >long; echo needle >text; rm gone; echo 'aba aa' >begin
echo needle >fresh; git add fresh
all () {
    for o in -Gneedle '-Gneedle -a' '-Gneedle --text' -Sneedle '-Sneedle -a' '-G^needle -a' '-Gneedle$ -a' '-G^.needle -a' \
             '-G^x.needle$ -a' '-S^nee --pickaxe-regex' '-Sneedle$ --pickaxe-regex' '-S^a --pickaxe-regex' '-Gneedle -R' '-Gneedle -a -R'; do t "$@" $o; done; }
all diff --name-status; all diff --name-status HEAD; all diff --cached --name-status
c two
all log --oneline --name-status; all show --oneline --name-only; all diff --name-only HEAD~1 HEAD
git checkout -q -b other HEAD~1; printf 'needle\nother\n' >text; echo q >quiet; rm begin; c three
git checkout -q main; printf 'needle\nmain\n' >text; echo a >quiet; echo zz >begin; c four
git merge other >merge.log 2>&1; rm merge.log; echo needle >clean; git add clean
for o in -Sneedle -Gneedle -Snone -Smain -Gmain -Szz '-Sneedle -R' '-Gneedle --pickaxe-all'; do
    t diff --cached --name-status $o; t diff-index --cached --name-status $o HEAD; t diff --name-status $o; t diff --cached $o; done
rm text; for o in -Sneedle '-Sneedle -R' -Gneedle -Smain; do t diff --name-status $o; t diff-files --name-status $o; done
