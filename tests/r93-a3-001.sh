#!/bin/bash
# r93-a3-001: patch names a file the patch creates as GNU patch 2.8 does.
# With "diff -ruN OLD NEW" both header names exist as candidates (the old one
# Epoch-dated); when neither file exists GNU picks the best of the names that
# need the fewest new directories, so "patch -p0" run next to a copy of OLD
# adds the new files to OLD instead of starting a NEW tree. Expected values
# are GNU patch 2.8 results.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d /tmp/r93-a3-001.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
P() { "$bash" --noprofile --norc -c 'patch "$@"' patch "$@"; }

if ! "$bash" --noprofile --norc -c 'enable patch 2>/dev/null; [[ $(type -t patch) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no patch builtin'; exit 0
fi
cd "$d" || exit 1
umask 022
mkdir -p a b/src b/deep/er
echo m > a/m; { echo m; echo m2; } > b/m
echo n > b/n; echo h > b/src/h; echo x > b/deep/er/x
diff -ruN a b > fix.patch
files() { find . -path ./fix.patch -prune -o -type f -print | sort | tr '\n' ' '; }
fresh() { rm -rf w; mkdir w; cp fix.patch w/; cd w || exit 1; }

# The case from the finding: everything lands in the existing a/ tree.
fresh; cp -r ../a .
out=$(P -p0 < fix.patch 2>&1); rc=$?
got=$(files)
want='./a/deep/er/x ./a/m ./a/n ./a/src/h '
[[ $rc == 0 && $got == "$want" ]] && ok 'diff -ruN a b | patch -p0 creates new files under a/' \
  || no "p0: rc=$rc files=[$got] out=[$out]"
[[ $out == *'patching file a/n'* && $out == *'patching file a/src/h'* && $out != *'file b/'* ]] \
  && ok 'patch -p0 reports the a/ names' || no "p0 names: out=[$out]"
cmp -s a/n ../b/n && cmp -s a/src/h ../b/src/h && cmp -s a/m ../b/m \
  && ok 'patched a/ equals b/' || no 'patched a/ differs from b/'

# Applied again with -N: the created files are found under a/.
out=$(P -p0 -N < fix.patch 2>&1); rc=$?
[[ $rc == 1 && $out == *'would create the file a/n,'* && $out == *'would create the file a/src/h,'* ]] \
  && ok 'second -N run finds the files it created under a/' || no "again: rc=$rc out=[$out]"
cd "$d" || exit 1

# A name whose directories already exist needs fewer new ones and wins.
fresh; cp -r ../a .; mkdir -p b/deep
out=$(P -p0 < fix.patch 2>&1); rc=$?
got=$(files)
want='./a/m ./a/n ./a/src/h ./b/deep/er/x '
[[ $rc == 0 && $got == "$want" ]] && ok 'b/deep present: b/deep/er/x needs fewer new directories' \
  || no "b-deeper: rc=$rc files=[$got] out=[$out]"
cd "$d" || exit 1

# -d DIR: the directories are counted from DIR.
fresh; mkdir sub; cp -r ../a sub/
out=$(P -d sub -p0 < fix.patch 2>&1); rc=$?
got=$(files)
want='./sub/a/deep/er/x ./sub/a/m ./sub/a/n ./sub/a/src/h '
[[ $rc == 0 && $got == "$want" ]] && ok '-d DIR counts directories inside DIR' \
  || no "dflag: rc=$rc files=[$got] out=[$out]"
cd "$d" || exit 1

# -R on a copy of b/: the reversed patch removes the files from b/.
fresh; cp -r ../b .
out=$(P -R -p0 < fix.patch 2>&1); rc=$?
got=$(files)
[[ $rc == 0 && $got == './b/m ' ]] && ok '-R on b/ removes the added files' \
  || no "reverse: rc=$rc files=[$got] out=[$out]"
cd "$d" || exit 1

# Same directory: equal new-directory counts, the shorter base name wins.
fresh
printf -- '--- f.orig\t1970-01-01 00:00:00.000000000 +0000\n+++ f\t2026-01-01 00:00:00.000000000 +0000\n@@ -0,0 +1 @@\n+new\n' > p
out=$(P < p 2>&1); rc=$?
[[ $rc == 0 && -f f && ! -e f.orig && $out == 'patching file f' ]] && ok 'tie on directories: the better name f' \
  || no "tie: rc=$rc out=[$out] files=[$(files)]"
cd "$d" || exit 1

# Control: -p1 from inside a copy of a/ is unchanged.
fresh; cp -r ../a/. .
out=$(P -p1 < fix.patch 2>&1); rc=$?
got=$(files)
[[ $rc == 0 && $got == './deep/er/x ./m ./n ./src/h ' ]] && ok '-p1 inside a/ copy unchanged' \
  || no "p1: rc=$rc files=[$got] out=[$out]"
cd "$d" || exit 1

echo "r93-a3-001: $pass passed, $fail failed"
(( fail == 0 ))
