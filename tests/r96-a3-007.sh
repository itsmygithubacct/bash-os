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

# A write error stops the dump and the reverse at once (status 1), also on
# endless input or with a huge zero-filled gap; bounded by timeout (124
# would be a hang).
T() { timeout -k 2 10 "$bash" --noprofile --norc -c "enable binhex 2>/dev/null; $1" 2>/dev/null; echo "rc=$?"; }
check 'reverse with a 128 TiB gap to /dev/full: status 1' 'rc=1' \
  "$(T "printf '7fffffffffff0000: 41\n' | binhex -r - -c 16 >/dev/full")"
check 'reverse to an ignored-SIGPIPE pipe stops' 'rc=1' \
  "$(T "trap '' PIPE; printf '7fffffffffff0000: 41\n' | binhex -r - -c 16 | head -c 1 >/dev/null; exit \${PIPESTATUS[1]}")"
check 'dump of /dev/zero to /dev/full: status 1' 'rc=1' "$(T 'binhex -x - -c 16 -g 2 </dev/zero >/dev/full')"
check 'plain dump of /dev/zero to /dev/full: status 1' 'rc=1' "$(T 'binhex -x p -c 30 -g 30 </dev/zero >/dev/full')"
check 'include dump of /dev/zero to /dev/full: status 1' 'rc=1' "$(T 'binhex -x i -c 12 -g 12 </dev/zero >/dev/full')"
# The zero fill of a huge gap is interruptible (it used to need SIGKILL).
setsid -w timeout -s INT -k 5 1 "$bash" --noprofile --norc -c \
  "enable binhex; printf '7fffffffffff0000: 41\n' | binhex -r - -c 16 >/dev/null" 2>/dev/null
check 'SIGINT stops a huge zero fill' 124 "$?"
# An offset sum past the 64-bit range cannot be sought to: status 5;
# a byte past the largest offset is a write error: status 1.
check 'reverse: -o plus a dump offset past INTMAX: status 5' 'rc=5' \
  "$(T "printf '00000001: 4142\n' | binhex -r - -c 16 -o 9223372036854775807 -O $d/o1")"
check 'reverse: bytes past the largest offset: status 1' 'rc=1' \
  "$(T "printf '7ffffffffffffffe: 41424344\n' | binhex -r - -c 16 -O $d/o2")"
check 'the shown address wraps as in xxd' \
  $'7fffffffffffffff: 6162  ab\n8000000000000001: 63    c\nrc=0' \
  "$(printf abc | H -x - -c 2 -g 2 -o 9223372036854775807)"
check 'the decimal address wraps as in xxd -d' \
  $'9223372036854775807: 6162  ab\n-9223372036854775807: 63    c\nrc=0' \
  "$(printf abc | H -x d -c 2 -g 2 -o 9223372036854775807)"
# -O naming a FIFO is written in order, gaps zero-filled, as xxd does.
mkfifo ff
timeout 10 od -An -tx1 < ff > ff.out & odpid=$!
check '-O FIFO: written in order' 'rc=0' "$(T "printf '0000: 41 42\n0008: 43\n' | binhex -r - -c 16 -O $d/ff")"
wait "$odpid"
check '-O FIFO: gap zero-filled' ' 41 42 00 00 00 00 00 00 43' "$(cat ff.out)"
# -O naming a character device that lseek accepts (/dev/null) is sought
# like a file, as xxd's fseek does: a backward offset and a huge gap both
# give status 0 at once (124 would be a zero fill that does not end).
check '-O /dev/null: backward offset, status 0' 'rc=0' \
  "$(T "printf '0010: 41\n0000: 42\n' | binhex -r - -c 16 -O /dev/null")"
check '-O /dev/null: huge gap sought over, status 0' 'rc=0' \
  "$(T "printf '7fff00000000: 41\n' | binhex -r - -c 16 -O /dev/null")"
# -t VAR naming a readonly variable fails, as read and printf -v do.
check '-t on a readonly variable: status 1' 'rc=1 t=7' \
  "$("$bash" --noprofile --norc -c 'enable binhex; readonly t=7; binhex -x - -n 4 -t t in.dat >/dev/null 2>&1; echo "rc=$? t=$t"')"
echo "r96-a3-007: $pass passed, $fail failed"
(( fail == 0 ))
