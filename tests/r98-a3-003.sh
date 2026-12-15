#!/bin/bash
# r98-a3-003: cat refused "input file is output file" on inode equality
# alone. As GNU cat, it now refuses only when the copy could read back its
# own output: unread input remains and the writes land past the read
# position (append mode, or a write offset beyond the read offset). So
# cat f > f (input truncated first), cat EMPTY >> EMPTY and cat f 1<> f
# succeed, and cat f >> f still fails.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
SH() { "$bash" --noprofile --norc -c "PATH=; $1" sh; }
if ! "$bash" --noprofile --norc -c '[[ $(type -t cat) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no cat builtin'; exit 0
fi
cd "$d" || exit 1
flat() { tr '\n' ' ' < "$1"; }
# CASE LABEL WANT-RC WANT-STDERR WANT-CONTENT SCRIPT
check() {
  local label=$1 want_rc=$2 want_err=$3 want=$4 rc err
  SH "$5" 2> e; rc=$?; err=$(< e)
  if [[ $rc == "$want_rc" && $err == "$want_err" && $(flat f) == "$want" ]]; then
    ok "$label"
  else
    no "$label: rc=$rc err='$err' f='$(flat f)'"
  fi
}
msg='cat: f: input file is output file'
seq 3 > f; check 'cat f > f' 0 '' '' 'cat f > f'
: > f;     check 'cat EMPTY >> EMPTY' 0 '' '' 'cat f >> f'
seq 3 > f; check 'cat f 1<> f rewrites in place' 0 '' '1 2 3 ' 'cat f 1<> f'
seq 3 > f; check 'cat f >> f still refused' 1 "$msg" '1 2 3 ' 'cat f >> f'
seq 3 > f; check 'cat - < f >> f still refused' 1 'cat: -: input file is output file' '1 2 3 ' 'cat - < f >> f'
# Read offset ahead of the write offset: safe, copies the rest down.
seq 3 > f; check 'read offset ahead of write offset' 0 '' '2 3 3 ' '{ read -r l; cat; } < f 1<> f'
# An earlier operand moved the write offset past the read offset.
seq 3 > f; echo x > a
check 'write offset past read offset refused' 1 "$msg" 'x 2 3 ' 'cat a f 1<> f'
seq 3 > f; check 'other files unaffected' 0 '' '1 2 3 ' 'cat /dev/null f > g; cat g > f'

echo "r98-a3-003: $pass passed, $fail failed"
(( fail == 0 ))
