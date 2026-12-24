#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# git am with the options that it hands to git apply, also after a stop.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit am format-patch status reset checkout log config branch
set -e

git init -q -b main .
mkdir s
seq 1 20 > f
seq 1 20 > s/f
printf 'a \nb\nc \nd\n' > w
git add .
git commit -q -m base
git branch base
git checkout -q -b two
sed 's/^5$/five /' f > g
mv g f
echo x > s/new
git add .
git commit -q -m 'one: a space'
sed 's/^15$/ 	fifteen/; s/five /& more/' f > g
mv g f
printf 'end\n\n\n' >> f
git commit -q -a -m 'two: more'
git format-patch -q -o "$HOME/m" base
git checkout -q -b drift base
sed 's/^3$/other/; s/^13$/x/' f > g
mv g f
git commit -q -a -m drift

run() {
    local from=$1
    shift
    git checkout -q -B main "$from"
    echo "== $from: git am ${*##*/}"
    git am "$@" 2> "$HOME/said" || echo "status $?"
    cat "$HOME/said"
    git log --format=%s
    git status -s
    cat -A f
}
again() {
    echo "== git am $*"
    git am "$@" 2> "$HOME/said" || echo "status $?"
    cat "$HOME/said"
    git log --format=%s
    git status -s
}

run base "$HOME"/m/*
run base --whitespace=fix "$HOME"/m/*
run base --whitespace=nowarn "$HOME"/m/*
run base --whitespace=error "$HOME"/m/*
again --abort
run base -3 --whitespace=error "$HOME"/m/*
again --abort
run drift "$HOME"/m/*
again --skip
again --abort
run drift -C1 "$HOME"/m/*
run drift -3 "$HOME"/m/*
run drift -3 --whitespace=fix "$HOME"/m/*
cat .git/rebase-apply/apply-opt
printf 'solved\n' > f
git add f
again --continue
run drift --ignore-whitespace -C1 "$HOME"/m/*
run base --directory=s "$HOME"/m/0001*
cat -A s/f
run base --exclude='s/*' "$HOME"/m/*
run base --include=f "$HOME"/m/0001*
run drift --reject "$HOME"/m/0001*
cat f.rej
rm f.rej
git checkout -q HEAD -- f
again --abort
