#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# What symbolic-ref writes into the log: with a reason and without one, to a
# branch that is not there and back.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit branch symbolic-ref
t () { printf '$ git %s\n' "$*"; git "$@" 2>&1; echo "= $?"; cut -d' ' -f1,2,5- .git/logs/HEAD; }
export GIT_AUTHOR_DATE='1700000000 +0000' GIT_COMMITTER_DATE='1700000000 +0000'
git init -q -b main .; echo a >f; git add f; git commit -q -m one; git branch old; git commit -q --allow-empty -m two
t symbolic-ref HEAD refs/heads/none; t symbolic-ref HEAD refs/heads/old; t symbolic-ref HEAD refs/heads/main
t symbolic-ref HEAD refs/heads/main; t symbolic-ref -m why HEAD refs/heads/old; t symbolic-ref -m why HEAD refs/heads/none
t symbolic-ref -m 'why not' HEAD refs/heads/main; t symbolic-ref refs/heads/sym refs/heads/main; t symbolic-ref -m x refs/heads/sym refs/heads/old
ls .git/logs/refs/heads
