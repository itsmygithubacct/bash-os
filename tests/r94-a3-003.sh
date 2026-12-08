#!/bin/bash
# r94-a3-003: hexdump (and hd) take options placed after a file operand, as
# util-linux's getopt_long permutes them: "hexdump -C FILE -n 4" dumps four
# bytes instead of the whole file followed by "-n" and "4" as missing files,
# and "hexdump -C /dev/zero -n 32" ends. "--" still ends the options, and
# POSIXLY_CORRECT stops them at the first operand. Expected values are
# util-linux 2.41 results.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r94-a3-003.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable hexdump 2>/dev/null; [[ $(type -t hexdump) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no hexdump builtin'; exit 0
fi
cd "$d" || exit 1
seq 1 200 > f
printf 'XYZW' > g
H() { timeout 10 "$bash" --noprofile --norc -c 'PATH=; enable hexdump 2>/dev/null; hexdump "$@"' hexdump "$@" 2>&1; echo "rc=$?"; }
HD() { timeout 10 "$bash" --noprofile --norc -c 'PATH=; enable hexdump 2>/dev/null; BASHOS_SHIM_COMMAND=hexdump=hd; hexdump "$@"' hd "$@" 2>&1; echo "rc=$?"; }
check() {   # LABEL WANT GOT
  [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"
}
c4='00000000  31 0a 32 0a                                       |1.2.|
00000004
rc=0'
check 'hexdump -C f -n 4'      "$c4" "$(H -C f -n 4)"
check 'hexdump f -n 4 -C'      "$c4" "$(H f -n 4 -C)"
check 'hexdump f --length=4 -C' "$c4" "$(H f --length=4 -C)"
check 'hd f -n 4'              "$c4" "$(HD f -n 4)"
check 'hexdump f -s 4 -n 4 -C' '00000004  33 0a 34 0a                                       |3.4.|
00000008
rc=0' "$(H f -s 4 -n 4 -C)"
check 'hexdump f g -n 24 -C (two files)' '00000000  31 0a 32 0a 33 0a 34 0a  35 0a 36 0a 37 0a 38 0a  |1.2.3.4.5.6.7.8.|
00000010  39 0a 31 30 0a 31 31 0a                           |9.10.11.|
00000018
rc=0' "$(H f g -n 24 -C)"
check 'hexdump -C /dev/zero -n 32 ends' '00000000  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|
*
00000020
rc=0' "$(H -C /dev/zero -n 32)"
: > ./-n
check 'hexdump -C g -- -n: -n after -- is a file' '00000000  58 59 5a 57                                       |XYZW|
00000004
rc=0' "$(H -C g -- -n)"
got=$(POSIXLY_CORRECT=1 H -C g -n 4)
[[ $got == *'00000000  58 59 5a 57'* && $got == *'hexdump: 4: No such file or directory'* && $got == *rc=1 ]] \
  && ok 'POSIXLY_CORRECT: options stop at the first operand' || no "POSIXLY_CORRECT: got [$got]"
got=$(H g -Q)
[[ $got == *"invalid option -- 'Q'"*rc=1 ]] && [[ $got != *XYZW* ]] \
  && ok 'a bad option after an operand is an error before any output' || no "bad option: got [$got]"
echo "r94-a3-003: $pass passed, $fail failed"
(( fail == 0 ))
