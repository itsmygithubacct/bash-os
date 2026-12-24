#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# A name with a slash behind it is a folder, also where the revision has a file of
# that name: git restore, checkout and reset leave the folder that is there now, and
# what is in it without being tracked.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit branch checkout clean reset restore status ls-files
t () {
    git reset -q --hard main; git clean -fdq
    echo mine >a; echo mine >x/f; echo new >x/new
    echo "\$ $*"; eval "$*" 2>&1; echo "= $?"
    for f in a x x/f x/new y y/f; do [ -f $f ] && echo "$f: $(cat $f)"; done
    git ls-files -s; git status --porcelain
}

# x was a file and is a folder, y the other way round.
git init -q -b main; mkdir y; echo 1 >a; echo 1 >x; echo 1 >y/f; git add .; git commit -qm one; git branch rev
git rm -qr x y; mkdir x; echo 2 >x/f; echo 2 >y; echo 2 >a; git add .; git commit -qm two

for name in x/ x/. ./x/ '":(icase)X/"' '"x*/"' a/ y/ 'a x/' '. ":!x/"'; do
    t git restore -s rev $name
    t git restore -s rev -S -W $name
    t git checkout rev -- $name
    t git reset -q rev -- $name
done
t 'cd x; git restore -s rev .; cd "$OLDPWD"'
t 'cd x; git checkout rev -- .; cd "$OLDPWD"'
t 'cd x; git restore -s rev ":(icase)."; cd "$OLDPWD"'
t git restore -s rev x
t git checkout rev -- x
t git restore a/
t git checkout -- x/
git reset -q --hard main; git clean -fdq
