#!/usr/bin/env bash
# The rules of a .gitignore hold for its folder only, wherever a walk goes on
# to, and are there again when the folder is looked at later: files before and
# after a folder below, folders beside it without rules, names that begin alike.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit status ls-files clean stash checkout
set -e
shopt -s globstar dotglob; LC_ALL=C

n=0
new () { cd $HOME; n=$((n + 1)); git init -q -b main r$n; cd r$n
  mkdir -p a/b/c a/d e/b ab z
  echo '*.o' > .gitignore; printf 'key\n!k.o\n' > a/.gitignore; printf '!key\nx\n' > a/b/.gitignore; echo '/x' > a/d/.gitignore; echo 'b/' > e/.gitignore
  for d in . a a/b a/b/c a/d e e/b ab z; do for f in key x k.o f; do echo $f > $d/$f; done; done; }
files () { local f; for f in **/*; do case $f in .git/*) ;; *) [ ! -f "$f" ] || echo "$f";; esac; done; }
s () { echo "== $*"; rc=0; "$@" 2>&1 || rc=$?; echo "= $rc"; }
new; s git add -A; git ls-files; s git status -s --ignored
new; s git status -s -uall; s git ls-files -o --exclude-standard; s git ls-files -o -i --exclude-standard; s git clean -nd
new; git add -f .; git commit -qm 1
for o in '-ci' '-ci a/b' '-ci e ab' '-coi' '-ciz' '-di' '-mi'; do rm -f a/key a/b/x; s git ls-files $o --exclude-standard | tr '\0' ' '; done
s git ls-files -ci --exclude-per-directory=.gitignore; s git ls-files -ci -x f; s git ls-files -ci --exclude-standard -x '!key'
(cd a; s git ls-files -ci --exclude-standard; s git ls-files -coi --exclude-standard)
new; git add a/f; git commit -qm 1; s git stash -q -u; files; s git stash pop -q; s git status -s -uall
new; git add .gitignore a/.gitignore; git commit -qm 1; git checkout -q -b two; git add -f a/key a/b/x a/d/x z/k.o ab/f; git commit -qm 2; git checkout -q main; mkdir -p a/b a/d z ab
for f in a/key a/b/x a/d/x z/k.o; do echo mine > $f; done; s git checkout -q two; echo mine > ab/f; git checkout -q main 2>/dev/null || true; mkdir -p ab; echo mine > ab/f; s git checkout -q two
new; s git clean -fdq; files
