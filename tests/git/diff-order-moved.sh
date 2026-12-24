#!/usr/bin/env bash
# Files that were rewritten, the order files are shown in, lines that only
# moved, and lines that stay in their place.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit diff log show diff-tree
set -e

git init -q -b main .
mkdir src doc
lines() { local i; for ((i = $1; i <= $2; i++)); do echo "$3 number $i of the old story"; done; }
{ lines 1 30 first; } > src/a.c
{ lines 1 20 second; echo; lines 21 24 second; } > src/b.c
{ echo '{'; lines 1 6 third; echo '}'; } > doc/readme
printf 'one\ntwo\nthree\nfour\n' > small
git add .
git commit -q -m first

cp src/a.c src/c.c
{ lines 1 25 fourth; echo last; } > src/a.c
{ lines 21 24 second; echo between; lines 1 20 second; } > src/b.c
{ echo '{'; echo '}'; lines 1 6 third | sed 's/^/    /'; } > doc/readme
printf 'three\nfour\none\ntwo\n' > small
git add .

echo '=== rewritten files ==='
for how in -B -B20% -B80%/90% -B/1% --break-rewrites=1%/99%; do
    git diff --cached $how --raw --summary --stat
    git diff --cached $how -M --name-status
    git diff --cached $how --no-renames --numstat
done
git diff --cached -B
git diff --cached -B -D -R
git diff --cached -B --diff-filter=B --name-only
git diff --cached -B --diff-filter=M --name-only
git diff --cached -Bx || echo "status $?"

echo '=== order ==='
printf '# comment\n*.c\n\nsmall\n' > .git/order
git diff --cached -O.git/order --name-only
git diff --cached -O .git/order --stat
git -c diff.orderFile=.git/order diff --cached --name-status
git -c diff.orderFile=.git/order diff --cached -O/dev/null --name-status
git diff --cached -O.git/missing --name-only || echo "status $?"
git diff --cached --rotate-to=small --name-only
git diff --cached --skip-to=small --name-only
git diff --cached --skip-to=nothing --name-only || echo "status $?"

echo '=== lines that stay ==='
git diff --cached -- small
git diff --cached --anchored=one -- small
git diff --cached --anchored three --stat -- small
git diff --cached --anchored=one --patience -- small

echo '=== lines that moved ==='
for how in '' =no =plain =blocks =zebra =dimmed-zebra; do
    echo "--- $how"
    git diff --cached --color --color-moved$how
done
for how in ignore-all-space ignore-space-change ignore-space-at-eol \
           allow-indentation-change no; do
    echo "--- $how"
    git diff --cached --color --color-moved --color-moved-ws=$how -- doc
done
git diff --cached --color-moved
git -c diff.colorMoved=blocks -c color.diff.newMoved=yellow diff --cached --color -- src
git diff --cached --color-moved=stripes || echo "status $?"
git diff --cached --color-moved-ws=ignore-all-space,allow-indentation-change || echo "status $?"

echo '=== in a history ==='
git commit -q -m second
git log -p --color --color-moved -B --format=%s
git log --format=%s --skip-to=small --name-only
git show -B -M --format=%s --summary
git diff-tree -r -z HEAD -B -M
printf 'space \n' >> small
git commit -q -am third
git diff-tree -r --check HEAD || echo "status $?"
