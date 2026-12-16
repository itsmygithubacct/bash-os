#!/bin/bash
# r87-a3-004: top -b -n 0 must reject the iteration count instead of looping.
# A count of 0 or 00 is not "until killed". Omitting -n still is.
# Usage: tests/r87-a3-004.sh BASH [top.so]
# When top.so is given, enable -f replaces the top compiled into BASH.
set -u
bash=$(readlink -f "${1:?built bash}")
so=${2:-}
export LC_ALL=C
pass=0
fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
d=$(mktemp -d /tmp/r87-a3-004.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT

if [[ -n $so ]]; then
  so=$(readlink -f "$so")
  load='enable -f "$1" top || exit 98; shift; '
  pre=("$so")
else
  load=''
  pre=()
fi

if ! "$bash" --noprofile --norc -c "${load}"'[[ $(type -t top) == builtin ]]' _ "${pre[@]}"; then
  echo 'SKIP: no top builtin'
  exit 0
fi

# timeout wraps the shell, not `top`. An external timeout would search PATH
# and run another top. `builtin top` is the loadable under test.
run() {
  : >"$d/out"
  : >"$d/err"
  s=0
  OUT=$d/out ERR=$d/err \
    timeout "$TIMEOUT" "$bash" --noprofile --norc -c \
      "${load}"'builtin top "$@" >"$OUT" 2>"$ERR"' _ "${pre[@]}" "$@" \
    || s=$?
}

check_reject() { # name want-text args...
  local name=$1 want=$2
  shift 2
  TIMEOUT=3 run "$@"
  local frames msg
  frames=$(grep -c '^top -' "$d/out" || true)
  msg=$(cat "$d/err")
  if [[ $s == 1 && $frames == 0 && ! -s $d/out && $msg == "top: bad iterations argument '$want'" ]]; then
    ok "$name"
  else
    no "$name: rc=$s frames=$frames err=[$msg] out=[$(head -c 80 "$d/out")]"
  fi
}

check_reject '-b -n 0' 0 -b -n 0 -d 0.5 -p $$
check_reject '-b -n 00' 00 -b -n 00 -d 0.5 -p $$
check_reject '-bn0' 0 -bn0 -p $$
check_reject '--iterations=0' 0 -b --iterations=0 -p $$
check_reject '--iterations 00' 00 -b --iterations 00 -p $$
check_reject '-n 000' 000 -n 000
check_reject '--once -n 0' 0 --once -n 0

TIMEOUT=5 run -b -n 1 -d 0.1 -p $$
frames=$(grep -c '^top -' "$d/out" || true)
[[ $s == 0 && $frames == 1 && ! -s $d/err ]] && ok '-b -n 1 is one frame' \
  || no "-b -n 1: rc=$s frames=$frames err=[$(cat "$d/err")]"

TIMEOUT=5 run -b -n 01 -d 0.1 -p $$
frames=$(grep -c '^top -' "$d/out" || true)
[[ $s == 0 && $frames == 1 && ! -s $d/err ]] && ok '-b -n 01 is one frame' \
  || no "-b -n 01: rc=$s frames=$frames err=[$(cat "$d/err")]"

check_reject '-b -n x' x -b -n x -p $$

TIMEOUT=2 run -b -d 0.5 -p $$
frames=$(grep -c '^top -' "$d/out" || true)
[[ $s == 124 && $frames -ge 1 && ! -s $d/err ]] && ok 'omitted -n still runs until killed' \
  || no "omitted -n: rc=$s frames=$frames err=[$(cat "$d/err")]"

TIMEOUT=3 run --help
grep -q 'at least 1' "$d/out" && [[ $s == 2 && ! -s $d/err ]] && ok '--help says the count is at least 1' \
  || no "--help: rc=$s err=[$(cat "$d/err")]"

echo "r87-a3-004: $pass passed, $fail failed"
(( fail == 0 ))
