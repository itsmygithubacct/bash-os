#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# git apply with its less common options: a merge with -3, hunks left over with
# --reject, other names, fewer context lines, mistakes of whitespace, damaged
# line counts and patches that fit in part.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit diff apply status reset checkout config ls-files
set -e

git init -q -b main .
mkdir sub
seq 1 20 > f
seq 1 20 > sub/f
printf 'a \nb\n\tc\n' > w
git add .
git commit -q -m base
seq 1 20 | sed 's/^5$/five/; s/^15$/fifteen/' > f
git diff > two.diff
git diff -U0 > zero.diff
git checkout -q f
printf 'a \nnew \n  \tmixed\nb\n\tc\n\n\n' > w
git diff > space.diff
git checkout -q w

run() {
    echo "== git apply $*"
    git apply "$@" 2>&1 || echo "status $?"
    git status -s
    git ls-files -s f w sub/f
    cat -A f w sub/f
    git reset -q --hard
    rm -f f.rej sub/f.rej new
}

echo '=== a file that has changed ==='
seq 1 20 | sed 's/^6$/six/; s/^14$/14 /' > f
git commit -q -a -m drift
run two.diff
run -C1 two.diff
run -C0 two.diff
run -v -C1 two.diff
run --ignore-whitespace two.diff
run -3 two.diff
run -3 --ours two.diff
run -3 --union --cached two.diff
run -3 -q two.diff
run --index -C1 two.diff
seq 1 20 | sed 's/^4$/FOUR/; s/^16$/16 /' > f
git add f
git commit -q -m clash
run -3 two.diff
git apply --reject two.diff 2>&1 || echo "status $?"
cat -A f f.rej
git status -s
git reset -q --hard
rm f.rej
seq 1 20 | sed 's/^4$/FOUR/' > f
git commit -q -a -m half
git apply --reject --index two.diff 2>&1 || echo "status $?"
cat -A f f.rej
git status -s
git reset -q --hard HEAD~3
rm f.rej

echo '=== names ==='
run --directory=sub two.diff
run --directory=sub/ -v two.diff
run --directory=sub --index two.diff
cat two.diff space.diff > both.diff
run --include=f both.diff
run --include='w*' --stat both.diff
run --exclude=f both.diff
run --exclude=f --include=f both.diff
run --exclude='*' both.diff

echo '=== whitespace ==='
run space.diff
run --whitespace=nowarn space.diff
run --whitespace=fix space.diff
run --whitespace=strip --index space.diff
run --whitespace=error space.diff
run --whitespace=error-all space.diff
run --whitespace=wrong space.diff
run --check space.diff
run --check --whitespace=warn space.diff
git config apply.whitespace fix
run space.diff
run --whitespace=warn space.diff
git config core.whitespace tab-in-indent,-blank-at-eof
run space.diff
git config --unset core.whitespace
printf 'w -whitespace\n' > .gitattributes
run space.diff
rm .gitattributes
git config --unset apply.whitespace
git config apply.ignoreWhitespace change
sed 's/^ 4$/ 4  /' two.diff > loose.diff
run loose.diff
run --no-ignore-whitespace loose.diff
git config --unset apply.ignoreWhitespace

echo '=== counts, ends and places ==='
run zero.diff
run --unidiff-zero zero.diff
run --unidiff-zero -R --check zero.diff
sed 's/^@@ -2,7 +2,7 @@/@@ -2,70 +2,9 @@/' two.diff > counts.diff
run counts.diff
run --recount counts.diff
printf -- '--- a/f\n+++ b/f\n@@ -2,3 +2,3 @@\n 2\n-3\n+x\n 4\n@@ -4,3 +4,3 @@\n 4\n-5\n+y\n 6\n' > close.diff
run close.diff
run --allow-overlap close.diff
printf -- '--- /dev/null\n+++ b/new\n@@ -0,0 +1 @@\n+made\n' > new.diff
run --no-add new.diff
run --reject -3 two.diff
run --ours two.diff

echo '=== all or nothing ==='
printf -- '--- a/w\n+++ b/w\n@@ -1 +1 @@\n-nothing like it\n+x\n' > no.diff
cat two.diff no.diff > part.diff
run part.diff
run --index part.diff
git apply --reject part.diff 2>&1 || echo "status $?"
git status -s
cat w.rej
rm w.rej
