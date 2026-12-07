#!/usr/bin/env bash
# r91-a3-006: either operand of ?: may be an unparenthesised assignment
# (POSIX: non_unary_expr '?' expr ':' expr): x = c ? y = 2 : 3 and
# c ? a = 5 : b = 6. In a print argument, a > after the last operand is
# still a redirection.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r91-a3-006.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t awk) == builtin ]]'; then
  echo 'SKIP: no awk builtin'; exit 0
fi

# expect LABEL WANT PROG: stdout lines joined with "|".
expect() {
  local label=$1 want=$2 prog=$3 out rc
  out=$("$bash" --noprofile --norc -c 'cd "$1" || exit 1; PATH=; awk "$2"' _ "$d" "$prog" 2>"$d/err" </dev/null)
  rc=$?
  out=${out//$'\n'/|}
  if [[ $rc == 0 && "$out" == "$want" && ! -s $d/err ]]; then
    ok "$label"
  else
    no "$label rc=$rc"
    printf '    out [%s]\n    want [%s]\n    err [%s]\n' "$out" "$want" "$(cat "$d/err")"
  fi
}

expect 'control: parenthesised assignment' '2 2' 'BEGIN{x = 1 ? (y = 2) : 3; print x, y}'
expect 'assignment as the middle operand' '2 2' 'BEGIN{x = 1 ? y = 2 : 3; print x, y}'
expect 'assignments in both operands, false' '|6' 'BEGIN{0 ? a = 5 : b = 6; print a "|" b}'
expect 'assignments in both operands, true' '5|' 'BEGIN{1 ? a = 5 : b = 6; print a "|" b}'
expect 'assignment as the last operand' '9 9' 'BEGIN{x = 0 ? 1 : y = 9; print x, y}'
expect 'inside parentheses' '7 7' 'BEGIN{v = (1 ? w = 7 : 8); print v, w}'
expect 'compound assignment operand' '2 2' 'BEGIN{x = 1 ? y += 2 : 3; print x, y}'
expect 'nested conditional stays right-associative' '3' 'BEGIN{x = 0 ? 1 : 2 ? 3 : 4; print x}'
expect 'comparison as the condition' 'many' 'BEGIN{n = 3; s = n > 1 ? "many" : "one"; print s}'
expect 'print c ? a : b > file redirects' 'f:3' \
  'BEGIN{print 0 ? 2 : 3 > "f"; close("f"); getline l < "f"; print "f:" l}'
expect 'print list of conditionals' 'a d' 'BEGIN{print 1 ? "a" : "b", 0 ? "c" : "d"}'

echo "r91-a3-006: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
