#!/bin/bash
# r97-a5-005: iconv converts Mac Roman (MACINTOSH) and the EBCDIC code pages
# IBM037, IBM500, IBM1047 and EBCDIC-US in its own tables, so a C library
# without them (musl) still has them. Names, -l entries, errors and -c
# follow glibc; expected values are Debian 13 glibc iconv results.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r97-a5-005.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable iconv 2>/dev/null; type -t iconv' 2>/dev/null | grep -qx builtin; then
  echo 'SKIP: no iconv builtin'; exit 0
fi
cd "$d" || exit 1
# iconv ARGS... < stdin: stdout as hex, then rc, then the first stderr line.
I() {
  "$bash" --noprofile --norc -c 'PATH=; iconv "$@"' iconv "$@" > out 2> err
  local rc=$?
  echo "$(od -An -tx1 < out | tr -s ' \n' '  ')rc=$rc $(head -1 err)"
}
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
printf 'caf\303\251' > cafe.txt
i=0; : > all.bin; while ((i < 256)); do printf "\\$(printf %03o $i)" >> all.bin; i=$((i + 1)); done

check 'UTF-8 -> MACINTOSH' ' 63 61 66 8e rc=0 ' "$(I -f UTF-8 -t MACINTOSH < cafe.txt)"
check 'UTF-8 -> IBM037' ' 83 81 86 51 rc=0 ' "$(I -f UTF-8 -t IBM037 < cafe.txt)"
check 'UTF-8 -> IBM500' ' 83 81 86 51 rc=0 ' "$(I -f UTF-8 -t IBM500 < cafe.txt)"
check 'UTF-8 -> IBM1047' ' 83 81 86 51 rc=0 ' "$(I -f UTF-8 -t IBM1047 < cafe.txt)"
check 'MAC -> UTF-8' ' 63 61 66 c3 a9 rc=0 ' "$(printf 'caf\216' | I -f MAC -t UTF-8)"
check 'cp037 -> UTF-8 (alias, any case)' ' 63 61 66 c3 a9 rc=0 ' "$(printf '\203\201\206\121' | I -f cp037 -t UTF-8)"
# Code pages differ where they should: [ ] and ^ in IBM037, IBM500, IBM1047.
check 'IBM037 brackets' ' ba bb b0 rc=0 ' "$(printf '[]^' | I -f ASCII -t EBCDIC-CP-US)"
check 'IBM500 brackets' ' 4a 5a 5f rc=0 ' "$(printf '[]^' | I -f ASCII -t CP500)"
check 'IBM1047 brackets' ' ad bd 5f rc=0 ' "$(printf '[]^' | I -f ASCII -t IBM-1047)"
check 'EBCDIC-US text' ' c8 85 93 93 96 40 f1 f2 rc=0 ' "$(printf 'Hello 12' | I -f ASCII -t EBCDICUS)"

# Every byte decodes as glibc decodes it (sha256 prefix of the UTF-8 output).
for pair in MACINTOSH:aa58c43704e79ed4 IBM037:5324efcff066d6ba IBM500:1fc831a58bad8d73 \
            IBM1047:2453a52a523b0c33 EBCDIC-US:aeb133705358f7b0; do
  cs=${pair%%:*} want=${pair#*:}
  "$bash" --noprofile --norc -c 'PATH=; iconv -c -f "$1" -t UTF-8' iconv "$cs" < all.bin > "u.$cs" 2>/dev/null
  got=$(sha256sum < "u.$cs" | cut -c1-16)
  check "$cs: all 256 bytes decode as glibc" "$want" "$got"
  "$bash" --noprofile --norc -c 'PATH=; iconv -f UTF-8 -t "$1"' iconv "$cs" < "u.$cs" > "b.$cs" 2>/dev/null
  if [[ $cs == EBCDIC-US ]]; then want=160; else want=256; fi
  check "$cs: decoded text encodes back" "$want" "$(wc -c < "b.$cs" | tr -d ' ')"
done
cmp -s b.IBM037 all.bin && ok 'IBM037 round trip is the identity' || no 'IBM037 round trip differs'

# Unmappable characters and undefined bytes stop as glibc does; -c drops them.
check 'MACINTOSH holds the euro at 0xDB, as glibc maps it' ' 63 61 66 db rc=0 ' \
  "$(printf 'caf\342\202\254' | I -f UTF-8 -t MACINTOSH)"
check 'U+4E2D not in MACINTOSH: error position' \
  ' 63 61 66 rc=1 iconv: illegal input sequence at position 3' \
  "$(printf 'caf\344\270\255' | I -f UTF-8 -t MACINTOSH)"
check 'U+0153 not in IBM037' ' 83 81 86 rc=1 iconv: illegal input sequence at position 3' \
  "$(printf 'caf\305\223' | I -f UTF-8 -t IBM037)"
check '-c drops the unmappable character' ' 83 81 86 81 rc=1 ' \
  "$(printf 'caf\305\223a' | I -c -f UTF-8 -t IBM1047)"
check 'EBCDIC-US undefined byte 0x41' ' 61 rc=1 iconv: illegal input sequence at position 1' \
  "$(printf '\201\101\202' | I -f EBCDIC-US -t ISO-8859-1)"
check 'U+FFFF has no EBCDIC-US byte' ' 81 rc=1 iconv: illegal input sequence at position 1' \
  "$(printf 'a\357\277\277' | I -f UTF-8 -t EBCDIC-US)"
check 'EBCDIC-US -c skips it' ' 61 62 rc=1 ' "$(printf '\201\101\202' | I -c -f CSEBCDICUS -t ASCII)"
check '//TRANSLIT to IBM500' ' 83 81 86 51 40 c5 e4 d9 rc=0 ' \
  "$(printf 'caf\303\251 \342\202\254' | I -f UTF-8 -t IBM500//TRANSLIT)"

# -l lists the glibc names and aliases; names glibc rejects stay rejected.
"$bash" --noprofile --norc -c 'PATH=; iconv -l' > list.txt
for n in MACINTOSH MAC CSMACINTOSH IBM037 CP037 CSIBM037 EBCDIC-CP-US IBM500 CP500 500 \
         IBM1047 IBM-1047 CP1047 1047 EBCDIC-US EBCDICUS CSEBCDICUS; do
  grep -qx "$n//" list.txt && ok "-l lists $n" || no "-l lacks $n"
done
check 'IBM-037 is not a glibc name' 'rc=1 iconv: conversion from `IBM-037'"'"' is not supported' \
  "$(printf a | I -f IBM-037 -t UTF-8)"
echo "r97-a5-005: $pass passed, $fail failed"
(( fail == 0 ))
