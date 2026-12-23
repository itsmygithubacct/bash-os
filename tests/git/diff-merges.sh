#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# The changes of merges in git show and git log.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge diff show log
t () { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }

n=0; ci() { n=$((n+60)); GIT_AUTHOR_DATE="$((1700000000+n)) +0000" GIT_COMMITTER_DATE="$((1700000000+n)) +0000" git "$@"; }
git init -q; seq 1 12 >f; echo k >k; echo gone >gone; git add .; ci commit -qm base; git checkout -qb t; sed -i '3s/$/ t/' f; echo t >t; echo x >>k; rm gone; git add -A; ci commit -qm onT; git checkout -q master; sed -i '3s/$/ m/;9s/$/ mm/' f; chmod +x k; git add -A; ci commit -qm onM; git merge t >/dev/null 2>&1; sed -i '/^[<=>]/d' f; echo nl | tr -d '\n' >>f; echo new >new; git add -A; ci commit -qm "merge t"; ci commit -q --allow-empty -m last; M=HEAD~
for o in "" -c --cc -m "--first-parent" "-m --first-parent" --stat "-c --stat" "--cc --stat" "--cc -p --stat" "--cc --raw" "--cc --raw -p" "-c --name-status" "--cc --name-only" "--cc --numstat" "--cc --summary" "--cc --shortstat" "-m --stat" "-m --raw" "-m --name-status" "--cc -s" "--cc --oneline" "-m --oneline" "--cc --color" "-c --format=%s" "--cc --format=%s%n" "--cc --format=raw" "--cc --dirstat" "--cc -U0" "-R" "--no-diff-merges" "--diff-merges=off" "--diff-merges=c" "--diff-merges=cc" "--diff-merges=dense-combined" "--diff-merges=combined" "--diff-merges=m" "--diff-merges=separate" "--diff-merges=1" "--diff-merges=first-parent" "--diff-merges=on" "--diff-merges=bad" "--dd" "--compact-summary" "--color" "--color --oneline --decorate" "--color --decorate --stat" "--name-only" "--raw" "-q" "--cc --exit-code" "--check" "--cc --patch-with-stat" "--cc --full-index" "--cc --no-prefix"; do
t show $o $M; t log -2 $o; done
t diff-tree $M; t diff-tree -c $M; t diff-tree --cc $M; t diff-tree -m $M; t diff-tree -c -p $M; t diff-tree --cc -r --stat $M; t diff-tree --cc --name-only $M; t diff-tree --root --cc $M~2; t diff $M^1 $M^2 $M; t diff $M $M^1 $M^2; t diff $M $M^@; t diff $M^!; t diff --cc $M $M^@; t diff master...t; t diff t...master --stat; t diff t.. --stat; t diff ..t --stat; t diff --merge-base t master --stat; t diff t..master --name-only
