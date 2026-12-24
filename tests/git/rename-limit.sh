#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# How many files git compares to find renames: diff.renameLimit, status.renameLimit,
# merge.renameLimit and -l, what is still found above the limit, and what is said.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit branch checkout mv reset status diff diff-tree log show merge cherry-pick rebase stash
t () { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }

git init -q -b main; mkdir old new
for i in 1 2 3 4; do for k in 1 2 3 4 5 6 7 8; do echo "$i line $k"; done >old/a$i; done
cp old/a1 old/same; echo tail >>old/same; seq 1 30 >old/exact; seq 40 70 >keep; echo z >z
git add .; git commit -qm one; git branch side
for i in 1 2 3 4; do git mv old/a$i new/b$i; echo more >>new/b$i; done
git mv old/same new/same; echo more >>new/same; git mv old/exact new/other
cp keep copy; echo more >>copy; echo more >>keep; git add .

for limit in '' '-c diff.renameLimit=2' '-c diff.renameLimit=0' '-c diff.renameLimit=-1' \
    '-c status.renameLimit=2' '-c status.renameLimit=9 -c diff.renameLimit=2' '-c diff.renameLimit=1k'; do
    t $limit status -s
    t $limit diff --cached --name-status
done
t -c status.renames=copies status -s
t -c status.renames=copies status --porcelain=v2
for option in -l2 '-l 2' -l4 -l5 -l0 -l-1 -lx -l3k '-C -l5' '-C -l6' '-C -C -l5' '-C -C -l6' '-C -C -l7' \
    '-M100% -l1' '--no-renames -l1' '--quiet -l1'; do
    t diff --cached --name-status $option
done
for setting in diff.renameLimit=x status.renameLimit= diff.renameLimit=99999999999; do
    t -c $setting status -s
    t -c $setting diff --cached --name-status
done
git commit -qm two; git branch two
t -c diff.renameLimit=2 show --name-status --format=%s
t -c diff.renameLimit=2 log -2 --name-status --format=%s
t -c diff.renameLimit=2 log --follow --name-status --format=%s new/b2
t -c diff.renameLimit=2 diff-tree -r -M --name-status HEAD

# The other side changes the files that were moved.
git checkout -q side; for i in 1 2; do echo "first $i" | cat - old/a$i >x; mv x old/a$i; done; git commit -qam side
for limit in merge.renameLimit=2 merge.renameLimit=3 merge.renameLimit=4 diff.renameLimit=2 merge.renameLimit=x diff.renameLimit=x; do
    for command in 'merge -m m two' 'cherry-pick two' 'rebase two'; do
        git checkout -q main; git checkout -q --detach side
        t -c $limit $command
        t status -s
        t log --format=%s
        git reset -q --hard; git rebase --quit 2>/dev/null; git cherry-pick --quit 2>/dev/null
    done
done
