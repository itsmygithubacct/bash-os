#!/bin/bash
# r99-a3-001: dd conv=sync padded a short input block with NULs, or (with
# conv=block/unblock) not at all. As GNU dd, sync now pads to ibs with
# spaces when block or unblock is active (the pad spaces form trailing
# records and are translated like input), and with NULs otherwise.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a3-001.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t dd) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no dd builtin'; exit 0
fi
cd "$d" || exit 1
printf 'abc\nde\n' > f
printf 'abcdefgh' > g
printf 'ab\n' > h
printf 'ab' > k
# check LABEL WANT-HEX ARGS... (dd's output bytes, as hex)
check() {
  local label=$1 want=$2 got; shift 2
  got=$("$bash" --noprofile --norc -c 'PATH=; dd "$@" status=none' sh "$@" | od -An -tx1 | tr -s ' \n' ' ')
  got=${got# }; got=${got% }
  if [[ $got == "$want" ]]; then ok "$label"; else no "$label: got '$got'"; fi
}
check 'sync,block cbs=4' '61 62 63 20 64 65 20 20 20 20 20 20' if=f conv=sync,block cbs=4
check 'sync,unblock cbs=4 ibs=6' '61 62 63 0a 0a 64 65 0a 0a 0a' if=f conv=sync,unblock cbs=4 ibs=6
check 'sync,unblock cbs=4 ibs=6, no newline' '61 62 63 64 0a 65 66 67 68 0a 0a' if=g conv=sync,unblock cbs=4 ibs=6
check 'sync,block pad is translated (ebcdic)' '81 82 40 40 40 40' if=h conv=sync,ebcdic cbs=3 ibs=6
check 'sync,noerror,block cbs=3 ibs=5' '61 62 63 64 65 20 20 20 20' if=f conv=sync,noerror,block cbs=3 ibs=5
check 'sync alone still pads with NULs' '61 62 63 0a 64 65 0a 00' if=f conv=sync ibs=8
check 'sync,block without cbs pads with NULs' '61 62 00 00' if=k conv=sync,block ibs=4
check 'sync,ucase,block cbs=3 ibs=5' '41 42 43 44 45 20 20 20 20' if=f conv=sync,ucase,block cbs=3 ibs=5
check 'block without sync unchanged' '61 62 63 20 64 65 20 20' if=f conv=block cbs=4
# conv=swab runs before block/unblock, as in GNU dd; a held odd byte is
# fed to the reblocker at the end (it used to be skipped there).
printf 'ab\ncd\nefg' > m
check 'block,swab cbs=4' '62 61 20 20 63 65 64 20' if=f conv=block,swab cbs=4
check 'unblock,swab cbs=3' '62 61 0a 0a 63 65 64 0a 0a 0a' if=f conv=unblock,swab cbs=3
check 'block,swab across odd reads' '62 61 63 20 20 20 20 20 64 66 65 67' if=m conv=block,swab cbs=4 ibs=3
check 'unblock,swab across odd reads' '62 61 64 0a 63 66 65 0a 68 67 0a' if=g conv=unblock,swab cbs=3 ibs=3
check 'sync,block,swab' '62 61 20 20 63 65 64 20 20 20 20 20' if=f conv=sync,block,swab cbs=4 ibs=5
check 'ebcdic,swab carries the odd byte' '82 81 83 40 40 40 84 86 85' if=m conv=ebcdic,swab cbs=3 ibs=5
echo "r99-a3-001: $pass passed, $fail failed"
(( fail == 0 ))
