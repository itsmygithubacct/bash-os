#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# git range-diff: which commit became which, and what changed in it.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit branch checkout notes range-diff
t () { echo "\$ git range-diff $*"; git range-diff "$@" 2>&1; echo "= $?"; }

git init -q -b main; mkdir s
for n in 1 2 3 4 5 6 7 8 9 10 11 12; do echo "line $n"; done >f
printf 'int one()\n{\n  return 1;\n}\n\nint two()\n{\n  return 2;\n}\n' >s/x.c; printf 'no end' >g
git add .; git commit -qm base; git tag base

git checkout -q -b old
echo "line 13" >>f; git commit -qam 'Add a line'
printf 'int one()\n{\n  return 10;\n}\n\nint two()\n{\n  return 2;\n}\n' >s/x.c; git commit -qam $'Return ten\n\nBecause it is more.\n\nSigned-off-by: a'
echo new >new; git add new; git commit -qm 'A new file'
printf 'an end\n' >g; git commit -qam 'Give g an end'
git rm -q f; git commit -qm 'Take f away'
git commit -q --allow-empty -m 'Nothing in it'

git checkout -q -b new base
printf 'an end\n' >g; git commit -qam 'Give g an end'
echo "line 13" >>f; git commit -qam 'Add one line'
printf 'int one()\n{\n  return 11;\n}\n\nint two()\n{\n  return 2;\n}\n' >s/x.c; git commit -qam $'Return eleven\n\nBecause it is more.\n\nSigned-off-by: a'
echo other >other; echo more >>other; git add other; git commit -qm 'Another file'
git mv f h; git commit -qm 'Take f elsewhere'
git commit -q --allow-empty -m 'Nothing in it'
git notes add -m 'a note' new~3

t old...new
t base..old base..new
t base old new
t -s old...new
t -s new...old
t -s --creation-factor=0 old...new
t -s --creation-factor=70 old...new
t --stat old...new
t --shortstat old...new
t --name-only old...new
t --no-notes old...new
t --left-only old...new
t --right-only old...new
t --color=always old...new
t --color=always --no-dual-color old...new
t --dual-color old...new
t -U1 --no-patch old...new
t old...new -- s
t base old new -- f h
t old...old
t -s old~2..old new~2..new
git checkout -q old
t -s ...new
t -s new...
