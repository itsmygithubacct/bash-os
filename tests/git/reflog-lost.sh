#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# The log of a ref: an entry whose commit is gone is passed over, a damaged one
# is an error. `reflog` is `log -g` with a line for each.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit reset log reflog rev-parse
t () { printf '$ git %s\n' "$*"; git "$@" 2>/dev/null; echo "= $?"; }
n=1700000000
c () { n=$((n + 60)); echo "$2" >"$1"; git add "$1"; GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git commit -q -m "$1 $2"; }
export GIT_COMMITTER_DATE='1700009999 +0000'
git init -q -b main .
c f 1; c f 2; c n 1; c f 3; git reset -q --hard HEAD~2; c g 1; c g 2; git branch side
t reflog; t reflog show --stat; t reflog -n 2 main; t reflog --format='%gd %gs' -- n; t reflog --date=iso -1; t reflog side; t reflog nosuch
for i in 0 1 3 4; do
    lost=$(git rev-parse "HEAD@{$i}"); o=.git/objects/${lost:0:2}/${lost:2}; cp "$o" kept; chmod u+w "$o"
    for how in gone cut; do
        echo "== $how $i"
        if [ $how = gone ]; then rm -f "$o"; else head -c 12 kept >"$o"; fi
        t log -g --format='%gd %s'; t log -g --oneline -1; t log -g --oneline -3; t reflog; t reflog -2
        t log -g --oneline "HEAD@{1}"; t log -g --oneline --all; t log -g --format=%gs -- n; t log -g --format=%gs --grep=g --skip=1
    done
    cat kept >"$o"; rm -f kept
done
