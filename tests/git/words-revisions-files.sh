#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# git: words that can be a revision, a file, or both.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit tag branch rm grep log rev-list show shortlog diff-tree diff-index format-patch bundle reset status restore
t() { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }
git init -q -b main r; cd r; mkdir d
echo one >f; echo one >d/g; echo x >main; echo x >@; git add .; git commit -qm 1
echo two >f; echo one more >>f; git commit -qam 2; git tag v2; git branch side HEAD~1
git rm -q d/g; git commit -qm 3
t grep one side
t grep one side v2
t grep -n one side v2
t grep -c one side v2
t grep -l one side v2
t grep -L two side v2
t grep one side v2 -- d
t grep one side f
t grep one f side
t grep one side nosuch
t grep one nosuch side
t grep one v2:f side:d
t grep one side --
t grep one nosuch --
t grep --cached one side
t grep one main
t grep one main --
t log --format=%s side f
t log --format=%s f side
t log --format=%s f nosuch
t log --format=%s f -- f
t log --format=%s main
t log --format=%s main --
t log --format=%s -- main
t rev-list --count main
t rev-list --count main --
t rev-list --count f side
t show -s --format=%s main
t show -s --format=%s side main
t shortlog -s main
t shortlog -s side..main
t shortlog -s side f
t diff-tree --name-only main
t diff-index --name-only main
t format-patch --stdout -1 main | tail -n 1
t bundle create ../b main
echo own >f; echo own >@
for how in --hard --mixed --soft; do t reset "$how" @; t reset "$how" main; done
t status -s
t reset -q @ --
t reset @ -- f
t status -s
t reset --hard @ --
t status -s
t restore
t restore -s side
t restore -s nosuch
cd ..; rm -rf r b
