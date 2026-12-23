#!/usr/bin/env bash
# HEAD@{n} is read from HEAD's own log, "@{n}" and "branch@{n}" from the
# branch's. Run through tests/git-parity.py, never on its own.
# requires: init add commit log checkout reset
set -e

git init -q -b main .
for i in one two three; do
  echo "$i" > f
  git add f
  git commit -q -m "$i"
done
git checkout -q -b dev HEAD~2
echo four > f
git add f
git commit -q -m four

echo '=== entries by number ==='
for name in 'HEAD@{0}' 'HEAD@{1}' 'HEAD@{2}' 'HEAD@{3}' 'HEAD@{4}' \
            '@{0}' '@{1}' 'dev@{1}' 'main@{1}' 'main@{2}' 'refs/heads/main@{1}'; do
  printf '%s %s\n' "$name" "$(git log -1 --format=%s "$name")"
done

echo '=== back to where HEAD was, over a change of branch ==='
git reset -q --hard 'HEAD@{2}'
git log -1 --format=%s
cat f
git checkout -q main
git reset -q --hard 'HEAD@{1}'
git log -1 --format=%s
cat f
