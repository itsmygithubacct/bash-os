#!/bin/bash
# r100-a1-005: ps accepts the format code wname. It is the WCHAN symbol
# name, the same field as wchan. An unknown specifier must not be reported.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if [[ $("$bash" --noprofile --norc -c 'type -t ps' 2>/dev/null) != builtin ]]; then
  echo 'SKIP: no ps builtin'; exit 0
fi
d=$(mktemp -d "${TMPDIR:-/tmp}/r100-a1-005.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
run() {
  "$bash" --noprofile --norc -c 'ps "$@"; echo rc:$?' ps "$@" >"$d/out" 2>"$d/err"
}
run -o wname= -p $$
rc=$(sed -n 's/^rc://p' "$d/out")
field=$(sed '/^rc:/d' "$d/out")
err=$(cat "$d/err")
[[ $rc == 0 && -n $field && $err != *unknown* ]] && ok 'wname= accepted' \
  || no "wname=: rc=$rc field=$(printf %q "$field") err=$(printf %q "$err")"
run -o wchan= -p $$
wchan=$(sed '/^rc:/d' "$d/out")
[[ $field == "$wchan" && -n $field ]] && ok 'wname matches wchan' \
  || no "wname=$(printf %q "$field") wchan=$(printf %q "$wchan")"
run -o wname -p $$
head=$(sed -n '1p' "$d/out")
rc=$(sed -n 's/^rc://p' "$d/out")
[[ $rc == 0 && $head == *WCHAN* ]] && ok 'wname header is WCHAN' \
  || no "header rc=$rc head=$(printf %q "$head")"
echo "r100-a1-005: $pass passed, $fail failed"
(( fail == 0 ))
