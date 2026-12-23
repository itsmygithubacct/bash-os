#!/usr/bin/env bash
# git diff --cc and -c with one revision: the commit, the index and the working
# tree, all three at once.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit rm diff
set +e
t=1700000000
at() { t=$((t + 100)); GIT_AUTHOR_DATE="$t +0000" GIT_COMMITTER_DATE="$t +0000" git "$@"; }
ask() {
    echo "== $*"
    git "$@" 2>&1 | tr '\0' '@'
    echo "status ${PIPESTATUS[0]}"
}
git init -q -b main .
for f in same idx wt both rm gone mode back typ; do printf '1\n2\n3\n' > $f; done
git add .; at commit -qm one
echo idx >> idx; echo x >> both; echo b >> back; git add idx both back; git rm -q --cached gone
printf '1\n2\n3\n' > back; echo y >> both; echo w >> wt; rm rm; chmod +x mode; rm typ; ln -s q typ
echo new > new; git add new
for o in '' -c --stat --name-status --raw --name-only --quiet '--exit-code -s' --cached --shortstat '--stat -p'; do
    case $o in -c) ask diff -c HEAD;; *) ask diff --cc $o HEAD;; esac
done
ask diff --cc HEAD -- both mode rm
