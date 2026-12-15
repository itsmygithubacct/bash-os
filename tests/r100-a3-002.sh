#!/bin/bash
# r100-a3-002: a % skip does not create a leading piece, and a line number
# the skip has already passed is out of range with no output files.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r100-a3-002.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t csplit) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no csplit builtin'; exit 0
fi
cd "$d" || exit 1
cs() { "$bash" --noprofile --norc -c 'PATH=/bin:/usr/bin; csplit "$@"' sh "$@"; }

printf 'h\nDROP\nmiddle\nDROP\nend\n' > t
cs -s -f xx t '%^DROP%' '/^DROP/' '{*}'
printf 'DROP\nmiddle\n' > exp00
printf 'DROP\nend\n' > exp01
if cmp -s xx00 exp00 && cmp -s xx01 exp01 && [ ! -e xx02 ]; then ok 'percent skip has no empty piece'
else no 'percent skip has no empty piece'; fi

rm -f yy*
printf 'keep\nDROP\nkeep2\n' > g
cs -s -f yy g '%2%' 3 >o 2>e
nrc=$?
if [ "$nrc" -ne 0 ] && ! ls yy* >/dev/null 2>&1 && grep -q 'line number out of range' e; then
  ok 'line number past the skip'
else
  no "line number past the skip (rc=$nrc err=$(tr '\n' ' ' < e))"
fi

# A match on the first line still opens an empty piece.
rm -f zz*
printf 'DROP\nkeep\n' > s
cs -s -f zz s '/^DROP/' '{*}'
if [ -f zz00 ] && [ ! -s zz00 ] && cmp -s zz01 <(printf 'DROP\nkeep\n'); then
  ok 'leading match still emits an empty piece'
else
  no 'leading match still emits an empty piece'
fi

# A numeric regexp that does not land on the last line still accepts a later line.
rm -f ww*
printf '1\n2\n3\n4\n5\n6\n' > n
if cs -s -f ww n '%3%' 6 && cmp -s ww00 <(printf '3\n4\n5\n') && cmp -s ww01 <(printf '6\n'); then
  ok 'skip then a later line number'
else
  no 'skip then a later line number'
fi
echo "r100-a3-002: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
