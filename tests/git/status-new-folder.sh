#!/usr/bin/env bash
# What status and clean call a new folder when they are run inside of it or
# below, and the warnings about core.fsync.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit status clean ls-files
set -e

git init -q -b main .
echo a > a
git add a
git commit -qm base
mkdir -p d/e/f
echo x > d/e/f/x
cd d
for place in . e e/f; do
    (
        cd "$place"
        echo "== $place"
        git status
        git status --short
        git status --short .
        git status --short -uall
        git status --porcelain
        git status --porcelain=v2
        git status --short -z | tr '\0' '@'
        echo
        git ls-files -o
        git clean -nd
    )
done
cd ..
for value in none all committed,-reference -pack bogus,index index,none INDEX none,index ''; do
    echo "== core.fsync=$value"
    git -c core.fsync="$value" status --short 2>&1
done
git -c core.fsyncMethod=bogus status --short 2>&1
git -c core.fsyncMethod=writeout-only -c core.fsync=all add d 2>&1
git -c core.fsyncObjectFiles=true commit -qm more 2>&1 | sort -u
git -c core.fsync=all commit -q --allow-empty -m again 2>&1
git log --format='%s %T'
