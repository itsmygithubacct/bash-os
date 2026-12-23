#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# What git diff shows, one option after another.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge diff show log
t () { echo "\$ git $*"; git "$@" 2>&1; echo "= $?"; }

git init -q; mkdir -p a/b c; seq 1 30 >f; seq 1 40 >a/x; seq 100 140 >a/b/y; printf 'a\0b\n' >bin; seq 1 9 >c/z; ln -s f lnk; echo 'int main(void)' >m.c; printf '{\n\tint a;\n\treturn 0;\n}\n' >>m.c; printf 'no newline' > nn
git add .; git commit -qm one
sed -i '5d;20s/$/ x/' f; cp a/x a/copy; sed -i 3s/3/three/ a/copy; sed -i 7d a/x; git mv a/b/y c/moved; echo more >>c/moved; printf 'a\0c\n' >bin; chmod +x c/z; rm lnk; printf '{\n\tint b; \n   \treturn 0;\n}\n' >m.c; printf 'no newline at all' >nn; seq 5 >"sp ace"; ln -s nn lnk2; echo '#!/bin/sh' >run.sh; chmod +x run.sh
git add -A; git commit -qm two
for o in -R --color --color=always --color=never --color=auto --color=bad --no-color -a --text "-a --stat" --binary --full-index -C "-C -C" --find-copies-harder -M90% -M5 -C50% --find-copies=80% --find-renames=100% --compact-summary --dirstat "--dirstat=lines" "--dirstat=files" "--dirstat=files,cumulative" "--dirstat=0" "--dirstat=5,cumulative" -X -Xlines,0 --cumulative --dirstat-by-file --dirstat-by-file=1 --patch-with-stat --patch-with-raw --color-words "--color-words=[a-z]+" --word-diff=color "--word-diff --color" "--word-diff-regex=[0-9]" "--word-diff-regex=. --word-diff" "--word-diff=porcelain --color" "--stat --color" "--compact-summary -C --summary" "--raw -C" "--name-status -C -C" "--name-status --color" "--numstat --color -C" "--shortstat --color" "--check --color" "--summary -C" "--color -w" "--ws-error-highlight=all --color" "--ws-error-highlight=none --color" "--color -R" "--binary -R" "--binary --color" "--src-prefix=x/ --dst-prefix=y/" "--default-prefix" "--line-prefix=ZZ" "--line-prefix=ZZ --stat" "--no-color-moved" "--indent-heuristic" "--no-indent-heuristic" "-l5" "--irreversible-delete" "-D"; do
t diff $o HEAD~ HEAD; done
