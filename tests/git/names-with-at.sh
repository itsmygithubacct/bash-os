#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# git: names with @, and what a ref can be set to.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit branch switch checkout push remote update-ref reflog log symbolic-ref for-each-ref bundle
t() { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }
state() { git symbolic-ref -q HEAD; git for-each-ref --format='%(refname) %(objecttype) %(subject)'; }
git init -q --bare o.git; git init -q -b main r; cd r
for i in 1 2 3; do echo "$i" >f; git add f; git commit -qm "$i"; done
git remote add origin ../o.git; git push -q -u origin main; git branch side HEAD~1
git switch -q side; git switch -q main
t update-ref refs/heads/new HEAD:f
t update-ref refs/heads/new "HEAD^{tree}"
t update-ref HEAD HEAD:f
t update-ref refs/heads/new 1111111111111111111111111111111111111111
t update-ref refs/x/new 1111111111111111111111111111111111111111
t update-ref refs/tags/new HEAD:f
t update-ref @ HEAD
t update-ref refs/heads/a..b HEAD
t update-ref refs/tags/new 0000000000000000000000000000000000000000
for name in '@{1}' 'main@{u}' '@~1' a..b x side refs/heads/none; do t update-ref -d "$name"; done
state
t reflog delete '@{1}'
t reflog delete 'main@{1}'
git reflog main | sed 's/^[^ ]* //'
t log -g --format='%gd %s' @
t log -g --format='%gd %s' '@{u}'
t switch @
t switch HEAD
t checkout -q @
git symbolic-ref HEAD
git switch -q side; git switch -q main
t branch -m '@{-1}' zz
git branch -m zz side
t branch -c '@{-1}' cc
t branch -f '@{-1}' HEAD
t branch '@{-1}x'
t branch '@{-9}'
t branch -D '@{-9}'
t branch --set-upstream-to=origin/main '@{-1}'
t branch --unset-upstream '@{-1}'
state
t checkout -q '@{-2}'; git symbolic-ref HEAD
t checkout -q -B '@{-1}' HEAD~1; git symbolic-ref HEAD
t switch -q '@{-1}'; git symbolic-ref HEAD
t branch -D '@{-1}' | sed "s# at '.*##"
t push -q origin HEAD:f:refs/tags/blob
git symbolic-ref refs/heads/s HEAD; state
git bundle create -q ../b '@{u}'; git bundle list-heads ../b | sed 's/^[^ ]* //'
cd ..; rm -rf r o.git b
