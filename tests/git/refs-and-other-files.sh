#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# git: no command writes a ref over packed-refs, config, index or another file of .git.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit tag branch pack-refs rev-parse update-ref symbolic-ref reflog worktree for-each-ref status fsck
git init -q -b main r; cd r
echo 1 >f; git add f; git commit -qm 1; git tag t1; git branch side; git pack-refs --all; git branch loose
echo text >.git/COMMIT_EDITMSG
printf 'ref: config\n' >.git/refs/heads/toconf; printf 'ref: packed-refs\n' >.git/TO_PACKED
cp -R .git ../kept
# Say how it ended, and whether any file is another one afterwards.
t() {
  echo "\$ git $*"; git "$@" >/dev/null 2>&1; echo "= $?"
  for f in config index packed-refs info/exclude description COMMIT_EDITMSG HEAD refs/heads/toconf TO_PACKED; do
    cmp -s ".git/$f" "../kept/$f" || { echo "changed: $f"; cp "../kept/$f" ".git/$f"; }
  done
}
id=$(git rev-parse HEAD)
for name in packed-refs config index info/exclude description COMMIT_EDITMSG; do
  t update-ref "$name" HEAD
  t update-ref --no-deref "$name" HEAD
  t update-ref "$name" HEAD ''
  t update-ref -d "$name"
  t symbolic-ref "$name" refs/heads/main
  t symbolic-ref -d "$name"
  for order in "update $name HEAD" "create $name HEAD" "symref-update $name refs/heads/main" "delete $name"; do
    echo "$order"; t update-ref --no-deref --stdin <<<"$order"
  done
done
for name in refs/heads/toconf TO_PACKED; do
  t update-ref "$name" HEAD
  t update-ref -d "$name"
  echo "create $name"; t update-ref --no-deref --stdin <<<"create $name HEAD"
done
for name in FETCH_HEAD MERGE_HEAD; do t update-ref "$name" HEAD; t symbolic-ref "$name" refs/heads/main; done
t symbolic-ref HEAD config
t symbolic-ref HEAD refs/heads/a..b
echo 'ref: config' >.git/HEAD; git commit --allow-empty -qm x >/dev/null 2>&1; echo "= $?"
git update-ref HEAD "$id" >/dev/null 2>&1; echo "= $?"
cp ../kept/HEAD .git/HEAD; cmp .git/config ../kept/config
# A log beside a file that is no ref, as an unpacked archive can bring it.
for name in config packed-refs index COMMIT_EDITMSG; do
  cp .git/logs/HEAD ".git/logs/$name"
  t reflog expire --updateref --expire=never "$name"
  t reflog delete --updateref "$name@{0}"
  rm ".git/logs/$name"
done
# What is a ref still goes.
t update-ref ORIG_HEAD HEAD
t update-ref MY_HEAD HEAD
t symbolic-ref OTHER_HEAD refs/heads/side
t update-ref refs/heads/new HEAD
t update-ref -d refs/heads/new
t update-ref -d MY_HEAD
t update-ref --no-deref refs/heads/toconf HEAD
rm -f .git/refs/heads/toconf .git/TO_PACKED
git symbolic-ref OTHER_HEAD
git worktree add -q --detach ../w; cd ../w
git update-ref refs/bisect/x HEAD; git update-ref ORIG_HEAD HEAD; git symbolic-ref refs/worktree/y refs/heads/side; echo "= $?"
git update-ref config HEAD >/dev/null 2>&1; echo "= $?"
git for-each-ref --format='%(refname)'; cd ../r
git for-each-ref --format='%(refname)'; git status -s; git fsck; echo "= $?"
cd ..; rm -rf r w kept
