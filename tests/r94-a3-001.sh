#!/bin/bash
# r94-a3-001: patch -o OUT with a patch for several files writes every
# patched file to OUT in turn, as GNU patch 2.8 does. OUT used to keep only
# the last file's result. Expected values are GNU patch 2.8 results.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d /tmp/r94-a3-001.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
P() { "$bash" --noprofile --norc -c 'builtin patch "$@"' patch "$@"; }

if ! "$bash" --noprofile --norc -c 'enable patch 2>/dev/null; [[ $(type -t patch) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no patch builtin'; exit 0
fi
cd "$d" || exit 1
umask 022
mkdir -p old new/deep
printf 'a1\na2\n' > old/a.txt; printf 'a1\nA2\n' > new/a.txt
printf 'b1\nb2\n' > old/b.txt; printf 'b1\nB2\n' > new/b.txt
diff -ru old new > two.patch
flat() { tr '\n' ' ' < "$1"; }

# The case from the finding: both results, in patch order.
out=$(P -p0 -o out.txt < two.patch 2>&1); rc=$?
[[ $rc == 0 && $(flat out.txt) == 'a1 A2 b1 B2 ' ]] && ok '-o OUT holds both patched files' \
  || no "two: rc=$rc out.txt=[$(flat out.txt)] msg=[$out]"
[[ $out == $'patching file out.txt (read from old/a.txt)\npatching file out.txt (read from old/b.txt)' ]] \
  && ok 'one message per file' || no "msg=[$out]"
[[ $(cat old/a.txt old/b.txt | tr '\n' ' ') == 'a1 a2 b1 b2 ' ]] && ok 'originals untouched' \
  || no 'originals changed'

# A second run replaces OUT rather than appending to the first run's output.
P -s -p0 -o out.txt < two.patch; rc=$?
[[ $rc == 0 && $(flat out.txt) == 'a1 A2 b1 B2 ' ]] && ok 'a new run starts OUT afresh' \
  || no "rerun: rc=$rc out.txt=[$(flat out.txt)]"

# -o - is unchanged.
got=$(P -s -p0 -o - < two.patch | tr '\n' ' ')
[[ $got == 'a1 A2 b1 B2 ' ]] && ok '-o - prints both files' || no "stdout=[$got]"

# Creation, deletion and a file without a final newline (GNU: x1 X2deep h H m1 M2).
rm -rf old new; mkdir -p old new/deep
printf 'm1\nm2\n' > old/m; printf 'm1\nM2\n' > new/m
echo h > old/h; printf 'h\nH\n' > new/h
echo g > old/gone; echo deep > new/deep/d
printf 'x1\nx2' > old/c; printf 'x1\nX2' > new/c
diff -ruN old new > five.patch
rm -rf new; echo PRE > out5
out=$(P -p0 -o out5 < five.patch 2>&1); rc=$?
[[ $rc == 0 && $(od -An -c out5 | tr -s ' \n' ' ') == ' x 1 \n X 2 d e e p \n h \n H \n m 1 \n M 2 \n ' ]] \
  && ok 'created, deleted and unterminated files go to OUT in turn' \
  || no "five: rc=$rc out5=[$(od -An -c out5)] msg=[$out]"
[[ -f old/gone && ! -e old/deep && ! -e new ]] && ok 'no file outside OUT changes' \
  || no "tree: $(find . -type f | sort | tr '\n' ' ')"

# Control: a single-file patch with -o is unchanged.
diff -u old/m <(printf 'm1\nM2\n') | sed '1,2s|/dev/fd/[0-9]*|old/m|' > one.patch
P -s -p0 -o one.out < one.patch; rc=$?
[[ $rc == 0 && $(flat one.out) == 'm1 M2 ' ]] && ok 'single file -o unchanged' \
  || no "one: rc=$rc one.out=[$(flat one.out)]"

echo "r94-a3-001: $pass passed, $fail failed"
(( fail == 0 ))
