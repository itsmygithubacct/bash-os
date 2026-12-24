#!/usr/bin/env bash
# What `remote show` says a push would do goes by what the far end has now,
# not by what was fetched last, and names the branches both ends have. And
# FETCH_HEAD marks what is no commit as not for a merge.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit tag branch clone fetch remote rev-parse
set -e

cd "$HOME"
git init -q -b main far
cd far
git config uploadpack.allowAnySHA1InWant true
echo 1 > f; git add f; git commit -qm 1
git branch other; git tag -a -m t t
cd ..
git clone -q "file://$HOME/far" near
shown() { git -C near remote show origin | sed -n '/git push/,$p'; }
shown
git -C near commit -q --allow-empty -m near; shown
git -C far commit -q --allow-empty -m far; shown
git -C near fetch -q; shown
git -C near reset -q --hard origin/main; shown
git -C near branch new; git -C near branch other origin/other; shown
git -C near update-ref -d refs/remotes/origin/main; shown
git -C far checkout -q other; git -C far branch -q -D main; shown
for what in 'HEAD^{tree}' HEAD:f t HEAD; do
    git -C near fetch -q origin "$(git -C far rev-parse "$what")"
    cut -f 1,2 near/.git/FETCH_HEAD
done
