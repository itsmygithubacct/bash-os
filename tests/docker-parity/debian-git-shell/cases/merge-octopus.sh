#!/bin/bash
# Octopus-merge two local branches that each add one file.
set -u
. /work/lib.sh
git_env
new_repo /tmp/oct
cd /tmp/oct
git commit -q --allow-empty -m base
printf 'A\n' > a
git add a
git commit -q -m A
git branch b1
git branch b2
git switch -q b1
printf 'B\n' > b
git add b
git commit -q -m B
git switch -q b2
printf 'C\n' > c
git add c
git commit -q -m C
git switch -q master
base=$(git merge-base b1 b2)
run_script octopus /work/git-exec/git-merge-octopus "$base" -- HEAD b1 b2 || true
report_index
exit 0
