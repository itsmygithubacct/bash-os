#!/bin/bash
# r81-a3-007: lz4 -D DICT (and -DDICT) compresses and decompresses with
# the last 64 KiB of DICT as a dictionary, as lz4 1.10 does; a dictionary
# that cannot be opened is lz4's error 27 before any output is made.
# Byte comparison against lz4(1) when the host has version 1.10.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r81-a3-007.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
L() { "$bash" --noprofile --norc -c 'PATH=; lz4 "$@"' _ "$@"; }

if [[ $("$bash" --noprofile --norc -c 'type -t lz4' 2>/dev/null) != builtin ]]; then
  echo 'SKIP: no lz4 builtin'; exit 0
fi
cd "$d" || exit 1
seq 100 > dict; seq 50 > data; seq 300000 > big
: > empty
{ seq 30000; seq 100; } > longdict      # more than 64 KiB: its tail is seq 100
L -q data plain.lz4

L -q -D dict data dd.lz4; rc=$?
[[ $rc == 0 && $(stat -c %s dd.lz4) -lt $(stat -c %s plain.lz4) ]] && ok "-D DICT compresses, smaller than without" || no "-D: rc=$rc"
[[ $(L -q -dc -D dict dd.lz4 | wc -l) == 50 ]] && L -q -dc -D dict dd.lz4 | cmp -s - data && ok "-dc -D DICT restores the data" || no "-dc -D"
L -q -Ddict data at.lz4 && cmp -s at.lz4 dd.lz4 && ok "-DDICT is -D DICT" || no "-DDICT"
! L -q -dc dd.lz4 > /dev/null 2>&1 && ok "without the dictionary the frame does not decode" || no "decoded without the dictionary"
L -q -D longdict data ld.lz4 && cmp -s ld.lz4 dd.lz4 && ok "only the last 64 KiB of DICT is used" || no "long dictionary"
L -q -D empty data e.lz4 && cmp -s e.lz4 plain.lz4 && ok "an empty dictionary is no dictionary" || no "empty dictionary"
L -q -D dict -BD -B4 big big.lz4 && L -q -dc -D dict big.lz4 | cmp -s - big && ok "linked 64 KiB blocks round trip" || no "big linked"
L -q -D dict -c data | L -q -d -D dict -c | cmp -s - data && ok "a pipe both ways" || no "pipe"
L -q -t -D dict dd.lz4 && ok "-t -D" || no "-t -D"
L -q -dc -m -D dict dd.lz4 dd.lz4 | cmp -s - <(cat data data) && ok "-m with -D" || no "-m -D"

L -q -D nosuch data n.lz4 2>err; rc=$?
[[ $rc == 27 && ! -e n.lz4 && $(cat err) == $'nosuch: No such file or directory \nError 27 : Dictionary error : could not open dictionary file ' ]] \
  && ok "a missing dictionary: error 27, no output" || no "missing dictionary: rc=$rc err=[$(cat err)]"
L -D 2>/dev/null; rc=$?
[[ $rc == 1 ]] && ok "-D without a name is a usage error" || no "-D alone: rc=$rc"

if command -v lz4 >/dev/null && [[ $(lz4 -V 2>&1) == *' v1.10.'* ]]; then
  lz4 -q -D dict data h.lz4 && cmp -s h.lz4 dd.lz4 && ok "the frame is lz4 1.10's" || no "frame differs from lz4 1.10"
  lz4 -q -D dict -BD -B4 big hb.lz4 && cmp -s hb.lz4 big.lz4 && ok "linked blocks are lz4 1.10's" || no "linked frame differs"
else
  echo "  (no lz4 1.10 on the host: byte comparison skipped)"
fi

echo "r81-a3-007: $pass passed, $fail failed"
(( fail == 0 ))
