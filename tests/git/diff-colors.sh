#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# git diff in colours, by words, and as the settings say.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge diff show log
t () { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }

git init -q; { echo 'int f(void)'; echo '{'; seq 1 20; echo '}'; } >a.c; printf 'x \n\n  a\nb' >w; printf 'p\n' >e; seq 1 20 >g; printf 'one two\n\nthree\n' >h; git add .; git commit -qm one
sed -i 's/^12$/12 \n\n\ttab\n \ttab2\ncr\r\n   \n/' a.c; printf 'x\n\n  a \nb\n' >w; printf 'p\n\n\n' >e; sed -i 5d g; printf 'one  2wo\n\nthree and\n\nfour\n' >h; sed -i '15s/$/a b/' g
for o in "" --color "--color --ws-error-highlight=all" "--color --ws-error-highlight=none" "--color --ws-error-highlight=old,context" "--color -R" "--color -U0" "--color-words" "--word-diff --color" "--word-diff=porcelain --color" --word-diff=porcelain "--word-diff-regex=[a-z]" "--word-diff-regex=." "--word-diff --word-diff-regex=[0-9]|[a-z]+" "--color-words=." --check "--color --check" "--color --stat" "--color --cached" "--color -w" "--color -b -W" "--line-prefix=>> --color" "--line-prefix=>> --color --stat" "--dirstat --line-prefix=>>" "--line-prefix=>> --color-words"; do t diff $o; done
for c in diff.wordRegex=. color.diff=always color.ui=always diff.wsErrorHighlight=all diff.noprefix=true diff.context=1 color.diff.new=blue "color.diff.func=red bold" color.diff.context=dim diff.srcPrefix=q/ diff.mnemonicPrefix=true diff.statNameWidth=5 diff.dirstat=files,0 diff.renames=copies; do t -c color.ui=always -c "$c" diff --word-diff=plain; t -c color.diff=always -c "$c" diff; t -c "$c" diff --stat --dirstat; done
