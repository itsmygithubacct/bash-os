#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# branch -d where HEAD has no commit yet: nothing counts as merged into it, and
# a branch goes only when the one it follows has all of it.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit branch config symbolic-ref update-ref for-each-ref rev-parse
t () { printf '$ git %s\n' "$*"; git "$@" 2>&1 | grep -v '^hint:'; echo "= ${PIPESTATUS[0]}"; }
n=1700000000
c () { n=$((n + 60)); echo "$1" >f; git add f; GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git commit -q -m "$1"; }
follow () { git config "branch.$1.remote" .; git config "branch.$1.merge" "refs/heads/$2"; }
git init -q -b main .
c one; git branch old; c two; git branch keep; git branch start HEAD
for how in none elsewhere; do
    echo "== HEAD: $how"
    for b in alone same behind ahead lost; do git update-ref "refs/heads/$b" start; done
    git update-ref refs/heads/behind old
    follow same keep; follow behind keep; follow ahead old; follow lost nowhere
    git update-ref refs/remotes/o/r start
    case $how in
        none) git symbolic-ref HEAD refs/heads/fresh ;;
        elsewhere) git symbolic-ref HEAD refs/heads/old ;;
    esac
    for b in alone same behind ahead lost; do t branch -d "$b"; done
    t branch -d -r o/r; t branch -d alone keep; t branch -D alone
    t for-each-ref --format='%(refname)'
done
