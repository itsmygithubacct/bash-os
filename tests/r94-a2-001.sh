#!/usr/bin/env bash
# r94-a2-001: diff takes the obsolete -NUM context length as diffutils 3.10
# does: alone (a normal diff), joined with -u/-c (-u0, -c1, -2u), digits of
# consecutive options run together, and an explicit -C/-U larger than NUM wins.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
unset POSIXLY_CORRECT
d=$(mktemp -d /tmp/r94-a2-001.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t diff) == builtin ]]'; then
  echo 'SKIP: no diff builtin'; exit 0
fi
cd "$d" || exit 1
for i in 1 2 3 4 5 6 7 8 9; do echo "l$i"; done > a
for i in 1 2 3 4 5 6 7 8 9; do if [ $i = 5 ]; then echo X; else echo "l$i"; fi; done > b

# expect LABEL RC OUT -- diff args (labels A/B are appended)
expect() {
  local label=$1 rc_want=$2 out_want=$3 out rc
  shift 3
  out=$("$bash" --noprofile --norc -c 'PATH=; diff "$@" 2>&1' _ "$@" --label A --label B a b); rc=$?
  if [[ $rc == "$rc_want" && $out == "$out_want" ]]; then ok "$label"
  else no "$label: rc=$rc"; printf '%s\n' "$out" | sed -n 1,12p; fi
}
u0=$'--- A\n+++ B\n@@ -5 +5 @@\n-l5\n+X'
u1=$'--- A\n+++ B\n@@ -4,3 +4,3 @@\n l4\n-l5\n+X\n l6'
u2=$'--- A\n+++ B\n@@ -3,5 +3,5 @@\n l3\n l4\n-l5\n+X\n l6\n l7'
u12=$'--- A\n+++ B\n@@ -1,9 +1,9 @@\n l1\n l2\n l3\n l4\n-l5\n+X\n l6\n l7\n l8\n l9'
c1=$'*** A\n--- B\n***************\n*** 4,6 ****\n  l4\n! l5\n  l6\n--- 4,6 ----\n  l4\n! X\n  l6'
c0=$'*** A\n--- B\n***************\n*** 5 ****\n! l5\n--- 5 ----\n! X'
expect '-u0 is -U0' 1 "$u0" -u0
expect '-u1 is -U1' 1 "$u1" -u1
expect '-c1 is -C1' 1 "$c1" -c1
expect '-c0 is -C0' 1 "$c0" -c0
expect '-2u (digits before the style)' 1 "$u2" -2u
expect '-1 alone is a normal diff' 1 $'5c5\n< l5\n---\n> X' -1
expect '-1 -2 -u runs the digits together (12)' 1 "$u12" -1 -2 -u
expect 'a long option ends the digit run' 1 "$u2" -1 --ignore-case -2 -u
expect '-u0 -U4: explicit larger length wins' 1 "$u12" -u0 -U4
expect '-U1 -4 -u: larger -NUM wins' 1 "$u12" -U1 -4 -u
expect '-0 -U4 -u: smaller -NUM loses to explicit -U' 1 "$u12" -0 -U4 -u
expect '--unified -0 keeps the explicit 3' 1 "$(printf '%s\n' '--- A' '+++ B' '@@ -2,7 +2,7 @@' ' l2' ' l3' ' l4' '-l5' '+X' ' l6' ' l7' ' l8')" --unified -0
expect '-u0C1 still conflicts' 2 $'diff: conflicting output style options\ndiff: Try \'diff --help\' for more information.' -u0C1
expect '-q1 ignores the length' 1 'Files A and B differ' -q1
echo "r94-a2-001: $pass passed, $fail failed"
[[ $fail == 0 ]]
