#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# The names beside a commit, plain and in colours.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge diff show log
t () { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }

git init -q; mkdir -p a/b c; seq 1 30 >f; seq 1 40 >a/x; seq 100 140 >a/b/y; printf 'a\0b\n' >bin; seq 1 9 >c/z; ln -s f lnk; echo 'int main(void)' >m.c; printf '{\n\tint a;\n\treturn 0;\n}\n' >>m.c; printf 'no newline' > nn
git add .; git commit -qm one
sed -i '5d;20s/$/ x/' f; cp a/x a/copy; sed -i 3s/3/three/ a/copy; sed -i 7d a/x; git mv a/b/y c/moved; echo more >>c/moved; printf 'a\0c\n' >bin; chmod +x c/z; rm lnk; printf '{\n\tint b; \n   \treturn 0;\n}\n' >m.c; printf 'no newline at all' >nn; seq 5 >"sp ace"; ln -s nn lnk2; echo '#!/bin/sh' >run.sh; chmod +x run.sh
git add -A; git commit -qm two
git tag v1; git tag -a -m x v2; git branch other; git update-ref refs/remotes/origin/master HEAD; git update-ref refs/remotes/origin/HEAD HEAD~; git rev-parse HEAD~ >.git/refs/stash; git update-ref refs/notes/x HEAD~; git update-ref refs/foo/x HEAD~
t log -3 --color --oneline --decorate; t log -2 --color --decorate=full -s; t log -2 --color --format='%h%d|%D|%C(auto)%h%d%Creset|%C(auto)%D'; t show --color --decorate -s --abbrev-commit; t show --color -s v2; t checkout -q --detach; t log -1 --color --oneline --decorate; t log -1 --color --format=raw --decorate; t -c color.ui=always log -1 --oneline --decorate; t -c color.diff.commit=blue -c color.decorate.head=red log -1 --color --oneline --decorate; t log --color --graph --oneline -3 --decorate; t log -1 --color --format='%C(auto)%(decorate:prefix=<,suffix=>)'; t log -1 --color=never --decorate --oneline; t -c color.ui=always log -1 --color=auto --oneline; t log -1 --no-color --format='%Cred%h'; t log -1 --color --format='%Cred%h%C(auto,blue)x'; t log -1 --format='%Cred%h%C(always,blue)x'
