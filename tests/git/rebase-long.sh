#!/usr/bin/env bash
# A rebase of more commits than fit in one screen, or in a small table: all
# of them come over, also when it stops on the way.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout rebase log
set -e

git init -q -b main .
echo x > base; git add .; git commit -q -m base
git checkout -q -b long
for i in $(seq 150); do
    echo $i > f$((i % 20)); git add .; git commit -q -m "commit $i with some words behind it"
done
git checkout -q main
echo y > y; git add y; git commit -q -m y
git checkout -q long
git rebase -q main
git log --format=%s | sort | uniq | wc -l
git log --format=%s -2

echo '=== stopping early ==='
git checkout -q main
echo stop > f3; git add f3; git commit -q -m 'in the way'
git checkout -q long
git rebase -q main > /dev/null 2>&1 || echo "stopped"
echo 3 > f3; git add f3
git -c core.editor=true rebase --continue > /dev/null 2>&1
git log --format=%s | sort | uniq | wc -l
git log --format=%s -2
