#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# git add -u of what the index does not know, ignored files beside others, and the
# other name of git add.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit reset diff
t () { git reset -q; echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; git diff --cached --name-status; }

git init -q -b main; mkdir d new ig; printf '*.o\nig/\n' >.gitignore; echo 1 >a; echo 1 >d/b
git add .; git commit -qm one; echo 2 >a; echo 2 >d/b; echo x >x.o; echo x >ig/f; echo n >new/n; echo n >d/n

t add -u a x.o
t add -u x.o a d/n
t add -u nope a
t add -u new
t add -u d new/
t add -u './x.o'
t add -u a ':!d/b'
t add -u ':!a' x.o
t add -u . ':!a'
t add -u --ignore-errors a x.o
t -C d add -u ../a n
t -C new add -u .
t add x.o a
t add -n --ignore-missing ig/none
t stage -u a
t stage a x.o

# Files that are gone: alone, by pattern, and all that a folder had.
mkdir g; echo 1 >g/h; echo 1 >c.txt; git add g c.txt; git commit -qm two
rm c.txt g/h d/b
t add -u c.txt
t add -u g
t add -u 'g/*' '*.txt'
t add -u -v d nope
t -C d add -u .
t add -u --no-all c.txt
t add -u --ignore-removal
t add -u --renormalize c.txt nope
t add -u --renormalize nope
t add -u -n c.txt g
