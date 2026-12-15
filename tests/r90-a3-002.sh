#!/usr/bin/env bash
# r90-a3-002: a newline may follow a comma (POSIX awk lexical conventions):
# print and printf lists, call arguments, parameter lists, subscripts and
# "(i, j) in a". A comma at the end of the list is still a syntax error.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r90-a3-002.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t awk) == builtin ]]'; then
  echo 'SKIP: no awk builtin'; exit 0
fi

# Run PROG on the one-line input "z". stdout in $out, status in $rc.
run() {
  out=$("$bash" --noprofile --norc -c 'PATH=; cd "$1" || exit 1; printf "z\n" | awk "$2"' _ "$d" "$1" 2>"$d/err")
  rc=$?
}
expect() {
  local label=$1 want=$2 prog=$3
  run "$prog"
  if [[ $rc == 0 && "$out" == "$want" && ! -s $d/err ]]; then
    ok "$label"
  else
    no "$label rc=$rc"
    printf '    out [%s]\n    want [%s]\n    err [%s]\n' "$out" "$want" "$(cat "$d/err")"
  fi
}

# Like expect, for programs that must fail: stderr in $err.
expect_fail() {
  local label=$1 want_err=$2 prog=$3
  run "$prog"
  local err; err=$(cat "$d/err")
  if [[ $rc == 2 && "$err" == *"$want_err"* ]]; then
    ok "$label"
  else
    no "$label rc=$rc"
    printf '    out [%s]\n    err [%s]\n' "$out" "$err"
  fi
}

expect 'control: print list on one line' 'a b' 'BEGIN{ print "a", "b" }'
expect 'print a,<NL>b' 'a b' $'BEGIN{ print "a",\n"b" }'
expect 'print a,<NL><NL>b' 'a b' $'BEGIN{ print "a",\n\n"b" }'
expect 'print a, # comment<NL>b' 'a b' $'BEGIN{ print "a", # note\n"b" }'
expect 'printf fmt,<NL>args' 'a b' $'BEGIN{ printf "%s %s\\n",\n"a", "b" }'
expect 'printf (fmt,<NL>args)' 'a b' $'BEGIN{ printf("%s %s\\n",\n"a",\n"b") }'
expect 'builtin call substr(s,<NL>n)' 'bc' $'BEGIN{ print substr("abc",\n2) }'
expect 'split(s,<NL>arr)' '2' $'BEGIN{ print split("p q",\narr) }'
expect 'user call f(1,<NL>2)' '12' $'function f(a, b) { return a b } BEGIN{ print f(1,\n2) }'
expect 'parameter list function f(a,<NL>b)' '12' $'function f(a,\nb) { return a b } BEGIN{ print f(1, 2) }'
expect 'subscript a[1,<NL>2]' '3' $'BEGIN{ a[1,\n2] = 3; for (k in a) print length(k) }'
expect '(1,<NL>2) in a' 'yes' $'BEGIN{ a[1,2]; if ((1,\n2) in a) print "yes" }'
expect 'range pattern p1,<NL>p2' 'z' $'NR==1,\nNR==2'
expect_fail 'a trailing comma is still an error' 'syntax error' $'BEGIN{ print "a",\n}'

echo "r90-a3-002: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
