#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# git log -g walks the log of a ref in place of a history.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout log reset tag branch
t () { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }
n=1700000000
at () { n=$((n + 60)); GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git "$@"; }

git init -q -b main .
for i in one two three; do echo $i >f; git add .; at commit -q -m $i; done
at checkout -q -b dev HEAD~1; echo d >g; git add .; at commit -q -m four
at checkout -q main; at reset -q --hard HEAD~1; git tag v1
t log -g; t log -g --oneline; t log --walk-reflogs --oneline main; t log -g --oneline main dev; t log -g --oneline refs/heads/dev
t log -g --format='%h %gd %gD %gs %gn %ge' main refs/heads/dev; t log -g --date=iso -2; t log -g --date=iso --oneline -2
t log -g --date=short --format='%gd %ad'; t log -g --oneline 'main@{1}'; t log -g --oneline 'HEAD@{3}'; t log -g --oneline 'main@{9}'
t log -g --oneline -- g; t log -g --stat --oneline -3; t log -g --oneline --skip=1 -2; t log -g --author=nobody --oneline
t log -g --oneline --all; t log -g --oneline --branches; t log -g --oneline v1; t log -g nosuch; t log -g v1..main
t log -g --reverse; t log -g --graph; t log -g --topo-order; t log -g --parents --oneline -2
t log -1 --oneline 'HEAD@{1}'; t log -1 --oneline 'HEAD@{4}'
