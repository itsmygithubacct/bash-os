#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# git checkout -m and switch -m: to another branch, own changes merged.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit switch checkout status ls-files stash update-index
export TERM=dumb
git init -q -b main base; cd base
for n in 1 2 3 4 5 6 7 8 9; do echo "line $n"; done >f
cp f g; cp f h; cp f gone; git add .; git commit -qm base
git switch -qc other; { echo other; sed 1d g; } >f; { sed 5,9d g; echo "other 5"; sed 1,5d gone; } >h
cp h g; git rm -q gone; echo new >added; git add .; git commit -qm other; git switch -q main; cd ..
state () { git symbolic-ref HEAD; git status -s; git ls-files -s | tr '\t' ' '; cat f g; git stash list; }
own5 () { { sed 5,9d "$1"; echo "own 5"; sed 1,5d "$1"; } >x; mv x "$1"; }
try () {
  echo "== $1"; mkdir "$1"; cp -a base/. "$1"; cd "$1"; git update-index -q --refresh
  case $1 in
    clean) ;;
    merged) echo own >>f ;;
    conflict*) own5 g; echo own >>f ;;
    staged) echo own >>f; git add f ;;
    gone) echo own >>gone ;;
    untracked) echo own >added; echo own >>f ;;
  esac
  shift; git "$@" >out 2>err; echo "= $?"; rm out
  case $1$2 in switch-f|checkout-f) cat err ;; esac
  rm err; state; cd ..
}
try clean checkout -m other
try merged checkout -m other
try conflict1 checkout -m other
try conflict2 switch -m other
try conflict3 checkout --conflict=diff3 other
try conflict4 switch --conflict=zdiff3 other
try conflict5 checkout -m -b new other
try conflict6 checkout -m --detach main
try conflict7 switch -f -m other
try conflict8 checkout other
try staged checkout -m other
try gone switch -m other
try untracked checkout -m other
rm -rf base clean merged staged gone untracked conflict?
