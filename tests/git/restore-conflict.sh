#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# git restore from a revision that lacks a file which is in conflict.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge restore ls-files
t () {
    echo "\$ git $*"; git "$@" 2>&1; echo "= $?"
    for f in f g old; do if [ -e $f ]; then echo "$f: $(cat $f)"; else echo "$f is gone"; fi; done
    git ls-files -s
}

git init -q -b main; echo 0 >old; git add .; git commit -qm base; git branch base
echo 1 >f; echo 1 >g; echo 1 >old; git add .; git commit -qm one
git checkout -q -b two; echo 2 >f; echo 2 >old; git commit -qam two
git checkout -q main; echo 3 >f; echo 3 >old; git commit -qam three
git merge two >/dev/null 2>&1
echo 'my solution' >f; echo 'my other one' >old

# None of these may touch f, nor anything else that is named with it.
t restore -s base f
t restore -s base .
t restore -s base g f old
t restore -s base --staged f
t restore -s base --staged .
t restore -s base -S -W f
t restore -s base -S -W .
# Where f is not named, or the revision has the file, there is nothing against it.
t restore -s base g
t restore -s two f
t restore -s base old
t checkout base -- .
