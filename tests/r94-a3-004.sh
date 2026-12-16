#!/bin/bash
# r94-a3-004: strings takes options placed after a file operand, as binutils'
# getopt_long permutes them: "strings FILE -n 6" applies the minimum length
# instead of treating "-n" and "6" as missing files. "--" still ends the
# options, and POSIXLY_CORRECT stops them at the first operand. Expected
# values are binutils 2.44 results.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r94-a3-004.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable strings 2>/dev/null; [[ $(type -t strings) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no strings builtin'; exit 0
fi
cd "$d" || exit 1
printf 'ab\0abcdefgh\0xyz\n' > b.dat
printf 'zz\0longer\0abcd\0' > c.dat
S() { "$bash" --noprofile --norc -c 'PATH=; enable strings 2>/dev/null; strings "$@"' strings "$@" 2>&1; echo "rc=$?"; }
check() {   # LABEL WANT GOT
  [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"
}
check 'strings b.dat -n 6'    $'abcdefgh\nrc=0'        "$(S b.dat -n 6)"
check 'strings b.dat -t x'    $'      3 abcdefgh\nrc=0' "$(S b.dat -t x)"
check 'strings b.dat -tx -n6' $'      3 abcdefgh\nrc=0' "$(S b.dat -tx -n6)"
check 'strings b.dat c.dat -f -n 5' $'b.dat: abcdefgh\nc.dat: longer\nrc=0' "$(S b.dat c.dat -f -n 5)"
check 'strings b.dat -s : -n 6 (separator argument)' 'abcdefgh:rc=0' "$(S b.dat -s : -n 6)"
: > ./-n
check 'strings b.dat -- -n: -n after -- is a file' $'abcdefgh\nrc=0' "$(S b.dat -- -n)"
check 'POSIXLY_CORRECT: options stop at the first operand' \
  $'abcdefgh\nstrings: \'6\': No such file\nrc=1' "$(POSIXLY_CORRECT=1 S b.dat -n 6)"
got=$(S b.dat -n 0)
[[ $got == *'minimum string length is too small: 0'*rc=1 ]] && [[ $got != *abcdefgh* ]] \
  && ok 'a bad option after an operand is an error before any output' || no "bad option: got [$got]"
echo "r94-a3-004: $pass passed, $fail failed"
(( fail == 0 ))
