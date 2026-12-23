#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# git diff during a merge with conflicts.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge diff show log
t () { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }

git init -q; mkdir -p a/b c; seq 1 30 >f; seq 1 40 >a/x; seq 100 140 >a/b/y; printf 'a\0b\n' >bin; seq 1 9 >c/z; ln -s f lnk; echo 'int main(void)' >m.c; printf '{\n\tint a;\n\treturn 0;\n}\n' >>m.c; printf 'no newline' > nn
git add .; git commit -qm one
sed -i '5d;20s/$/ x/' f; cp a/x a/copy; sed -i 3s/3/three/ a/copy; sed -i 7d a/x; git mv a/b/y c/moved; echo more >>c/moved; printf 'a\0c\n' >bin; chmod +x c/z; rm lnk; printf '{\n\tint b; \n   \treturn 0;\n}\n' >m.c; printf 'no newline at all' >nn; seq 5 >"sp ace"; ln -s nn lnk2; echo '#!/bin/sh' >run.sh; chmod +x run.sh
git add -A; git commit -qm two
git checkout -qb side HEAD~; printf 'a\nb\nc\nd\ne\nf\ng\nh\ni\nj\nk\n' >u; echo 'x' >k; git add u k; git commit -qm base; git checkout -qb t1; sed -i 's/^c$/C1/;s/^i$/i1/' u; echo gone >>k; rm c/z; printf 'a\0x' >bin; chmod +x a/x; git commit -qam t1; git checkout -q side; git checkout -qb t2; sed -i 's/^c$/C2/;s/^e$//;s/^i$/i2/' u; git rm -q k; echo z >>c/z; printf 'a\0y' >bin; echo n >a/x; echo both > new; git add new; git commit -qam t2; git merge t1 >/dev/null
t diff; t diff --color; t diff --cc; t diff -c; t diff --stat; t diff --compact-summary; t diff --raw; t diff --name-status; t diff --name-only; t diff --numstat; t diff --shortstat; t diff --summary; t diff --ours; t diff --theirs u; t diff --base u; t diff -1 k; t diff -2 k; t diff -3 --stat; t diff -0 ; t diff -R; t diff HEAD; t diff -w; t diff -U1; t diff -U0; t diff --word-diff u; t diff --check; t diff --exit-code u; t diff --quiet; t diff --cached; t diff --binary; t diff -a; t diff --full-index; t diff --no-prefix;t diff --dirstat; t diff -p --stat; t diff --raw -p; t diff-files; t diff-files -p; t diff-files --cc; t diff-files -c; t diff --ignore-submodules
