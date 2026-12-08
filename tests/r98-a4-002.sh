#!/bin/bash
# r98-a4-002: patch -f (--force, "assume unreversed") does no reversed-patch
# detection, as in GNU patch 2.8: an already-applied patch just fails its hunk
# with no "Reversed (or previously applied) patch detected!" line, under -f
# and -f -N alike, and -f -R prints no "Unreversed patch detected!". -t and
# -N keep their detection messages. Expected values are GNU patch 2.8 results.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-a4-002.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
P() { "$bash" --noprofile --norc -c 'patch "$@"' patch "$@"; }

if ! "$bash" --noprofile --norc -c 'enable patch 2>/dev/null; [[ $(type -t patch) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no patch builtin'; exit 0
fi
cd "$d" || exit 1
printf 'a\nb\nc\n' > o; printf 'a\nB\nc\n' > n
printf -- '--- o\n+++ n\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n' > p.diff
failed=$'patching file x\nHunk #1 FAILED at 1.\n1 out of 1 hunk FAILED -- saving rejects to file x.rej'

for opt in -f '-f -N' --force; do
  rm -f x x.orig x.rej; cp n x
  out=$(P $opt -i p.diff x 2>&1 </dev/null); rc=$?
  [[ $rc == 1 && $out == "$failed" ]] && cmp -s x n && [[ -s x.rej ]] \
    && ok "patch $opt on an applied patch: hunk fails, no reversed message" \
    || no "patch $opt: rc=$rc out=[$out]"
done

rm -f x x.orig x.rej; cp o x
out=$(P -f -R -i p.diff x 2>&1 </dev/null); rc=$?
[[ $rc == 1 && $out == "$failed" ]] && cmp -s x o \
  && ok 'patch -f -R on an unapplied patch: no unreversed message' || no "-f -R: rc=$rc out=[$out]"

rm -f x x.orig x.rej; cp o x
out=$(P -f -i p.diff x 2>&1 </dev/null); rc=$?
[[ $rc == 0 && $out == 'patching file x' ]] && cmp -s x n \
  && ok 'patch -f applies an unapplied patch' || no "-f forward: rc=$rc out=[$out]"

rm -f x x.orig x.rej; cp n x
out=$(P -t -i p.diff x 2>&1 </dev/null); rc=$?
[[ $rc == 0 && $out == $'patching file x\nReversed (or previously applied) patch detected!  Assuming -R.' ]] && cmp -s x o \
  && ok 'patch -t still detects and assumes -R' || no "-t: rc=$rc out=[$out]"

rm -f x x.orig x.rej; cp n x
out=$(P -N -i p.diff x 2>&1 </dev/null); rc=$?
[[ $rc == 1 && $out == *'Reversed (or previously applied) patch detected!  Skipping patch.'* ]] && cmp -s x n \
  && ok 'patch -N still detects and skips' || no "-N: rc=$rc out=[$out]"

echo "r98-a4-002: $pass passed, $fail failed"
[[ $fail == 0 ]]
