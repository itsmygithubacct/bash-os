#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# A text that got other line ends with another name is still that text; for a
# file with a NUL byte every CR counts. How alike two are is the same number.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit diff log mv
t () { printf '$ git %s\n' "$*"; git "$@" 2>/dev/null; echo "= $?"; }
export GIT_AUTHOR_DATE='1700000000 +0000' GIT_COMMITTER_DATE='1700000000 +0000'
git init -q -b main .
l () { for ((i = $1; i <= $2; i++)); do printf "$3$4" $i; done; }
long=$(printf 'x%.0s' {1..61})
l 1 20 'line %d of a text' '\n' >text
l 1 20 'line %d of a text' '\r\n' >dos
l 1 20 "$long%d" '\n' >long
{ l 1 20 'line %d' '\n'; printf '\0'; } >binary
l 1 20 'a\rb %d' '\n' >inside
l 1 30 'word %d' '\n' >half
git add .; git commit -q -m one
git mv text text2; l 1 20 'line %d of a text' '\r\n' >text2
git mv dos dos2; { l 1 20 'line %d of a text' '\n'; echo more; } >dos2
git mv long long2; l 1 20 "$long%d" '\r\n' >long2
git mv binary binary2; { l 1 20 'line %d' '\r\n'; printf '\0'; } >binary2
git mv inside inside2; { l 1 20 'a\rb %d' '\r\n'; printf 'end\r'; } >inside2
git mv half half2; { l 1 14 'word %d' '\r\n'; l 40 60 'other %d' '\n'; } >half2
t diff -M --name-status HEAD
git add .; git commit -q -m two
t diff --name-status HEAD~ HEAD
t diff -M10% --name-status HEAD~ HEAD
t diff -M10% -C --name-status HEAD~ HEAD
t diff --dirstat=changes,0 HEAD~ HEAD
for f in text2 dos2 long2 binary2; do t log --follow --format=%s --name-status -- $f; done
