#!/bin/bash
# r96-a3-007: binhex -x and -r do xxd.sh's dump and reverse in C, so xxd runs
# in milliseconds per MiB instead of ~20 s. The layout is xxd's (vim 9.1);
# expected values are Debian 13 xxd results.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r96-a3-007.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable binhex 2>/dev/null; binhex -x - -n 0 </dev/null' >/dev/null 2>&1; then
  echo 'SKIP: no binhex -x'; exit 0
fi
cd "$d" || exit 1
H() { "$bash" --noprofile --norc -c 'enable binhex 2>/dev/null; binhex "$@"; echo "rc=$?"' binhex "$@" 2>&1; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }

check 'dump layout' $'00000000: 6162 6364 6566 6768 0001                 abcdefgh..\nrc=0' \
  "$(printf 'abcdefgh\0\001' | H -x - -c 16 -g 2)"
check 'C include body' $'  0x61, 0x62, 0x63\nrc=0' "$(printf abc | H -x i -c 12 -g 12)"
check 'plain hex' $'616263\nrc=0' "$(printf abc | H -x p -c 30 -g 30)"
check '-t VAR gets the byte count' '5' \
  "$(printf hello | "$bash" --noprofile --norc -c 'enable binhex; binhex -x p -c 30 -g 30 -t n >/dev/null; echo $n')"
check 'reverse fills gaps with zeros' ' 41 42 00 00 00 00 00 00 43' \
  "$(printf '0000: 41 42\n0008: 43\n' | "$bash" --noprofile --norc -c 'enable binhex; binhex -r - -c 16' | od -An -tx1)"
check 'reverse into a pipe cannot seek back: bytes so far, status 5' \
  ' 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 41 rc=5' \
  "$(printf '0010: 41\n0000: 42\n' | "$bash" --noprofile --norc -c 'enable binhex; binhex -r - -c 16 | od -An -tx1 | tr -s " \n" "  "; echo "rc=${PIPESTATUS[0]}"')"

head -c 262144 /dev/zero | tr '\0' x > in.dat
s=$(date +%s%N)
"$bash" --noprofile --norc -c 'enable binhex; binhex -x - -c 16 -g 2 in.dat' > out.hex
ms=$(( ($(date +%s%N) - s) / 1000000 ))
sum=$(sha256sum < out.hex); sum=${sum%% *}
check 'dump of 256 KiB matches xxd' dab721675f7e1c50ab173280f57c4b296631af087af4a934239222e4922537bc "$sum"
(( ms < 3000 )) && ok "dump 256 KiB in ${ms} ms" || no "dump 256 KiB took ${ms} ms"
"$bash" --noprofile --norc -c 'enable binhex; binhex -r - -c 16 out.hex' | cmp -s - in.dat \
  && ok 'reverse round trip' || no 'reverse round trip'
echo "r96-a3-007: $pass passed, $fail failed"
(( fail == 0 ))
