#!/usr/bin/env bash
# r91-a3-005: getline stores into any lvalue (POSIX: NAME, NAME[expr_list],
# $expr): `getline arr[i] < file`, `cmd | getline a["k"]` and plain
# `getline a[i]` fill the element; `getline $n` sets that field (NF grows,
# $0 is rebuilt) and `getline $0` replaces the record.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r91-a3-005.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t awk) == builtin ]]'; then
  echo 'SKIP: no awk builtin'; exit 0
fi
printf 'x\ny\n' > "$d/g2"

# expect LABEL WANT INPUT PROG: stdout lines joined with "|".
expect() {
  local label=$1 want=$2 input=$3 prog=$4 out rc
  out=$(printf '%s\n' "$input" | "$bash" --noprofile --norc -c \
        'cd "$1" || exit 1; PATH=; awk "$2"' _ "$d" "$prog" 2>"$d/err")
  rc=$?
  out=${out//$'\n'/|}
  if [[ $rc == 0 && "$out" == "$want" && ! -s $d/err ]]; then
    ok "$label"
  else
    no "$label rc=$rc"
    printf '    out [%s]\n    want [%s]\n    err [%s]\n' "$out" "$want" "$(cat "$d/err")"
  fi
}

expect 'control: getline v < file' 'x' 'a b' '{getline v < "g2"; print v}'
expect 'getline arr[1] < file' 'x' 'a b' '{getline arr[1] < "g2"; print arr[1]}'
expect 'cmd | getline a["k"]' 'z' 'a b' '{"echo z" | getline a["k"]; print a["k"]}'
expect 'read a file into an array' '2|x|y' 'a' \
  '{while ((getline line[n+1] < "g2") > 0) n++; print n; print line[1]; print line[2]}'
expect 'getline a[i,j] (SUBSEP key)' 'x' 'a' '{getline a[1,2] < "g2"; print a[1 SUBSEP 2]}'
expect 'array parameter in a function' 'x' 'a' \
  'function f(arr) { getline arr["q"] < "g2" } {f(t); print t["q"]}'
expect 'getline $3 < file' 'a b x|3' 'a b' '{getline $3 < "g2"; print; print NF}'
expect 'cmd | getline $2' 'a c|2' 'a b' '{"echo c" | getline $2; print; print NF}'
expect 'getline $0 < file' 'x 1' 'a b' '{getline $0 < "g2"; print $0, NF}'
expect 'getline $NF < file' 'a x|2' 'a b' '{getline $NF < "g2"; print; print NF}'
expect 'getline $2 reads the next record' 'l1 l2|2' $'l1\nl2' 'NR==1{getline $2; print; print NR}'
expect 'getline a[NR] from the main input' 'l2|2' $'l1\nl2' 'NR==1{getline a[NR]; print a[1]; print NR}'
expect 'field from getline is a strnum' '1' 'a' '{"echo 10" | getline $2; print ($2 > 9)}'
expect 'getline arr[1] at EOF returns 0' '0|0' 'a' \
  '{close("g2"); getline arr[1] < "g2"; getline arr[2] < "g2"; r = (getline arr[3] < "g2"); print r; print length(arr[3])}'

echo "r91-a3-005: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
