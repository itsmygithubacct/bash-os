#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Which revisions `git diff` takes together and which it refuses: ranges beside
# others, --cached, --merge-base, parents by themselves, trees; and the objects
# of a commit's parents in rev-list.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge tag diff rev-list
t () { printf '$ git %s\n' "$*"; git "$@" 2>/dev/null; echo "= $?"; }
n=1700000000
c () { n=$((n + 60)); printf '%s\n' "$2" >"$1"; git add .; GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git commit -q -m "$1 $2"; }
git init -q -b main .
c f one; git tag first; c f two; c g gee; git tag base
git checkout -q -b side; c h aitch; c h other
git checkout -q main; c f three
n=$((n + 60)); GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git merge -q --no-ff -m merged side
c f four
R=(main side first..base first...side ^base main^@ side^! 'main^{tree}' first^@)
for a in "${R[@]}"; do
    t diff --name-only "$a"
    for o in --cached --merge-base '--merge-base --cached'; do t diff --name-only $o "$a"; done
    for b in "${R[@]}"; do
        t diff --name-only "$a" "$b"
        t diff --name-only --cached "$a" "$b"
        # Git 2.47 crashes on this pair.
        [ "$a$b" = 'main^{tree}main^{tree}' ] || t diff --name-only --merge-base "$a" "$b"
    done
done
t diff --merge-base
t diff --stat main side^!
t diff --stat main^@ side^!
for w in 'main^@ main^@ main^@' '^base side ^base' 'main^@ first ^base' 'first side main^{tree}' \
         'side^! main^{tree} ^base' 'main first..base side' 'main~1 side main'; do t diff --name-only $w; done
git diff --merge-base first..base 2>&1; git diff --merge-base ^base 2>&1; git diff main^@ main^@ main^@ 2>&1
for w in main^! main~1^! main~1^@ main~1^- main~1^-2 side~^! first^! 'main~1^! first' main~1^-3; do
    t rev-list --objects $w; done
