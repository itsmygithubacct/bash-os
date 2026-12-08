#!/bin/bash
# r96-a3-006: binhex -e ENC encodes and decodes the basenc(1) encodings in C,
# so basenc.sh and base32.sh (which hand their data to it) run in
# milliseconds per MiB instead of minutes. Output bytes, wrapping and the
# invalid-input status follow GNU coreutils 9.7 basenc; expected values are
# its results.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r96-a3-006.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable binhex 2>/dev/null; binhex -e base16 </dev/null' >/dev/null 2>&1; then
  echo 'SKIP: no binhex -e'; exit 0
fi
cd "$d" || exit 1
H() { "$bash" --noprofile --norc -c 'enable binhex 2>/dev/null; binhex "$@"; echo "rc=$?"' binhex "$@" 2>&1; }
hexof() { od -An -tx1 -v | tr -d ' \n'; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }

check 'base32 keeps NUL bytes'   $'MEAGE===\nrc=0'   "$(printf 'a\0b' | H -e base32)"
check 'base32hex -w 4 wraps'     $'D1IM\nOR3F\nrc=0' "$(printf hello | H -e base32hex -w 4)"
check 'base2lsbf'                $'1000000011111111\nrc=0' "$(printf '\001\377' | H -e base2lsbf)"
check '-w 0: one line, no newline' 'MFRA====rc=0' "$(printf ab | H -e base32 -w 0)"
check 'z85 length not a multiple of 4: status 4, no output' 'rc=4' "$(printf 12345 | H -e z85)"
check 'decode base32 with padding' '616263' "$(printf 'MFRGG===\n' | "$bash" --noprofile --norc -c 'enable binhex; binhex -d -e base32' | hexof)"
check 'invalid input: bytes before it, then status 4' 'abcderc=4' "$(printf 'MFRGGZDF!!' | H -d -e base32 | tr -d '\n')"
check '-i skips bytes outside the alphabet' 'abcderc=0' "$(printf 'MFR!GGZDF' | H -d -i -e base32 | tr -d '\n')"

# Throughput: 256 KiB, as the finding's repro, well inside a second here.
head -c 262144 /dev/zero | tr '\0' Q > in.dat
s=$(date +%s%N)
"$bash" --noprofile --norc -c 'enable binhex; binhex -e base32 in.dat' > out.b32
ms=$(( ($(date +%s%N) - s) / 1000000 ))
sum=$(sha256sum < out.b32); sum=${sum%% *}
check 'base32 of 256 KiB matches GNU' d34b9bfa869fef6a870e9ee4929707da4483d3f967c68d0fdd1a962b1c12589f "$sum"
(( ms < 3000 )) && ok "base32 256 KiB in ${ms} ms" || no "base32 256 KiB took ${ms} ms"
"$bash" --noprofile --norc -c 'enable binhex; binhex -d -e base32 out.b32' | cmp -s - in.dat \
  && ok 'base32 decode round trip' || no 'base32 decode round trip'

# A write error stops the codec at once (status 1), also on endless input;
# every run is bounded by timeout (124 would be a hang).
T() { timeout -k 2 10 "$bash" --noprofile --norc -c "enable binhex 2>/dev/null; $1" 2>/dev/null; echo "rc=$?"; }
check '-e base64 from /dev/zero to /dev/full: status 1' 'rc=1' "$(T 'binhex -e base64 </dev/zero >/dev/full')"
check '-e base16 from /dev/zero to /dev/full: status 1' 'rc=1' "$(T 'binhex -e base16 </dev/zero >/dev/full')"
check '-d -e base64 from an endless pipe to /dev/full: status 1' 'rc=1' \
  "$(T 'while :; do echo QUFBQUFBQUFB; done | binhex -d -e base64 >/dev/full')"
# -v VAR naming a readonly variable fails, as read and printf -v do.
check '-v on a readonly variable: status 1' 'rc=1 v=7' \
  "$("$bash" --noprofile --norc -c 'enable binhex; readonly v=7; binhex -v v -n 0 in.dat >/dev/null 2>&1; echo "rc=$? v=$v"')"
echo "r96-a3-006: $pass passed, $fail failed"
(( fail == 0 ))
