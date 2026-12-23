#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# The history of a few lines: git log -L with numbers, patterns and functions,
# through renames and merges, and what blame and show take of it.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge log show blame mv tag branch
t () { echo "\$ git $*"; git "$@" 2>&1 </dev/null; echo "= $?"; }
n=1700000000
c () { n=$((n + 60)); git add -A; GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git commit -q -m "$1"; }
m () { n=$((n + 60)); GIT_AUTHOR_DATE="$n +0000" GIT_COMMITTER_DATE="$n +0000" git merge -q --no-ff -m "$1" "${@:2}" 2>&1; }

git init -q -b main .
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do echo $i; done > f
printf 'int one ()\n{\n  a;\n}\n\nint two ()\n{\n  b;\n}\n' > g.c; c base
sed -i 's/^5$/five/' f; c 'five'
sed -i '1i top\nmore' f; sed -i 's/  b;/  b2;\n  b3;/' g.c; c 'two on top'
sed -i 's/^6$/A\nB\nC/' f; c 'six to three'
git mv f h; c 'only a new name'
sed -i '/^8$/d; s/^9$/nine/' h; c 'eight away'
git checkout -q -b side; sed -i 's/^top$/TOP/' h; c 'side: top'
git checkout -q main; sed -i 's/^12$/twelve/' h; c 'main: last'; m 'both' side
mkdir d; printf 'x\ny' > d/z; c 'no newline'; printf 'x\ny2' > d/z; c 'still none'

O=--format='%h %s'
for r in 1,1 2,3 5,7 7,7 8,+2 10,-3 ,3 12 9,5 /five/ /B/,+1 /five/,/nine/ '^/TOP/,+1' 14,99; do t log "$O" -L$r:h; done
t log "$O" -L :two:g.c; t log "$O" -L:^one:g.c; t log "$O" -L^:one:g.c; t log "$O" -L:one:g.c -L:two:g.c -L2,2:h; t log "$O" -L1,2:h -L2,4:h
t log "$O" -L1,2:d/z; t log --oneline --graph -L1,2:h; t log --graph --color "$O" -L7,8:h; t log --parents --format='%h %p %s' -s -L1,14:h
for o in --first-parent --reverse --no-renames -1 '--skip=1 -1' --no-merges --merges --no-patch '-s --graph' --full-history main~3 '--grep=five'; do t log "$O" $o -L1,9:h; done
t show "$O" -L1,2:h; t show -s "$O" -L1,2:d/z; t show "$O" -L1,2:h main~2
(cd d && t log "$O" -L1,1:z; t log "$O" -L1,1:d/z)
t log -L; t log -L5; t log -L1,2:none; t log -L0,2:h; t log -L99,100:h; t log -L/nope/:h; t log -L:nope:g.c; t log -L1,2:d
t log -L1,2:h -- h; t log -L1,2:h --stat; t log -L1,2:h main side; t log -L1,2:h --follow
t blame -s -L:two g.c; t blame -s -L^/int/,+1 g.c; t blame -s -L:nope g.c; t blame -s -L:two -L^:one g.c; t blame -s -L/one/,+1 -L/int/,+1 g.c
