#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# What git diff compares: ranges, parents, blobs.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge diff show log
t () { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }

git init -q; mkdir -p a/b c; seq 1 30 >f; seq 1 40 >a/x; seq 100 140 >a/b/y; printf 'a\0b\n' >bin; seq 1 9 >c/z; ln -s f lnk; echo 'int main(void)' >m.c; printf '{\n\tint a;\n\treturn 0;\n}\n' >>m.c; printf 'no newline' > nn
git add .; git commit -qm one
sed -i '5d;20s/$/ x/' f; cp a/x a/copy; sed -i 3s/3/three/ a/copy; sed -i 7d a/x; git mv a/b/y c/moved; echo more >>c/moved; printf 'a\0c\n' >bin; chmod +x c/z; rm lnk; printf '{\n\tint b; \n   \treturn 0;\n}\n' >m.c; printf 'no newline at all' >nn; seq 5 >"sp ace"; ln -s nn lnk2; echo '#!/bin/sh' >run.sh; chmod +x run.sh
git add -A; git commit -qm two
git branch side HEAD~; git checkout -q side; echo q>q; git add q; git commit -qm q; git tag -a v1 -m v1; git tag light; git checkout -q master; echo zz >>f; echo d>dir1; 
for a in side..master side...master ..side side.. "side master" "side...master --stat" "nosuch" "nosuch..side" "side f" "f" "side -- f" "HEAD f nn" "HEAD^!" "HEAD^-" "HEAD^@" "--merge-base side" "--merge-base side HEAD" "--merge-base side --cached" "^side master" "master ^side" "v1" "v1 light" "--cached side" "--cached side f" "HEAD -- nosuch" "HEAD nosuch" "side~..side" "-R side..master --stat" "HEAD dir1" "-- f nn" "f nn" "side master f" "side master nosuch" "side master -- c" "side..master -C --stat -- c a" "--stat --cached --no-renames HEAD~" "-M --summary HEAD~"; do t diff $a; done
t diff HEAD~:f HEAD:f; t diff-index --cached HEAD~; t diff-index -C -C HEAD~; t diff-index -p --color HEAD~; t diff-tree -r -C HEAD~ HEAD;t diff-tree -r -M --find-copies-harder -p HEAD~ HEAD; t diff-tree -r -R HEAD~ HEAD; t diff-tree HEAD^! ; t diff-tree side...master --stat
mv dir1 "dir ect"; t add -A; t mv f a/ff; t commit -m three; t show --stat --compact-summary; t show --numstat -z; t show --raw -z; t log --oneline --stat -3; t log -C --stat -2 --format=%h; t merge side; t merge --no-ff -m x side~; t show --format=%h --summary HEAD
