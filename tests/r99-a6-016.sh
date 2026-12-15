#!/bin/bash
# r99-a6-016: zstd -l / -lv show sizes as zstd 1.5.7 does, to three
# significant digits in the largest unit reached ("131 KiB", "47.7 KiB",
# "1.90 MiB", "1.000 KiB"), and in whole bytes from -lvv up. The builtin
# printed two decimals ("130.88 KiB"). Inputs are runs of zero bytes of
# chosen sizes, so the decompressed sizes are fixed.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a6-016.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable zstd 2>/dev/null; [[ $(type -t zstd) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no zstd builtin'; exit 0
fi
cd "$d" || exit 1
Z() { "$bash" --noprofile --norc -c 'PATH=; zstd "$@"' zstd "$@"; }
mk() { head -c "$2" /dev/zero > "$1"; Z -q "$1" 2>/dev/null; }
if ! mk b21 21; then echo "SKIP: zstd builtin does not compress"; exit 0; fi
mk k1 1024; mk k10 10240; mk k47 48896; mk k131 134021; mk m2 1988895; mk k575 588890
lv() {   # FILE WANT  -> the Decompressed Size line of -lv
  local got
  got=$(Z -lv "$1.zst" 2>/dev/null | grep '^Decompressed Size:')
  [[ $got == "Decompressed Size: $2" ]] && ok "-lv $1: $2" || no "-lv $1: [$got], want [$2]"
}
lv b21 '21 B (21 B)'
lv k1 '1.000 KiB (1024 B)'
lv k10 '10.0 KiB (10240 B)'
lv k47 '47.8 KiB (48896 B)'
lv k131 '131 KiB (134021 B)'
lv k575 '575 KiB (588890 B)'
lv m2 '1.90 MiB (1988895 B)'
got=$(Z -lvv k131.zst 2>/dev/null | grep '^Decompressed Size:')
[[ $got == 'Decompressed Size: 134021 B (134021 B)' ]] && ok "-lvv: whole bytes" || no "-lvv: [$got]"
got=$(Z -l k1.zst | sed -n 2p)
[[ $got == *'  1.000 KiB  '* ]] && ok "-l table: 1.000 KiB" || no "-l table: [$got]"
got=$(Z -l k10.zst | sed -n 2p)
[[ $got == *'  10.0 KiB  '* ]] && ok "-l table: 10.0 KiB" || no "-l table: [$got]"
echo "r99-a6-016: $pass passed, $fail failed"
exit $(( fail > 0 ))
