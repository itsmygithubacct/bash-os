#!/bin/bash
# r98-a5-007: iconv's GBK is glibc's GBK (Windows code page 936): the euro
# is 80 both ways, A2 E3 (the GB18030 euro) and the other codes glibc
# leaves undefined are rejected, and CP936, MS936, WINDOWS-936 and GB13000
# name it. GB2312 (EUC-CN) follows glibc's table the same way. musl reads
# both as subsets of GB18030. Expected values are Debian 13 glibc iconv
# results.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-a5-007.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable iconv 2>/dev/null; type -t iconv' 2>/dev/null | grep -qx builtin; then
  echo 'SKIP: no iconv builtin'; exit 0
fi
cd "$d" || exit 1
I() {
  "$bash" --noprofile --norc -c 'PATH=; iconv "$@"' iconv "$@" > out 2> err
  local rc=$?
  echo "$(od -An -tx1 < out | tr -s ' \n' '  ')rc=$rc $(head -1 err)"
}
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }

# The finding's cases.
check 'UTF-8 euro -> GBK is 80' ' 80 rc=0 ' "$(printf '\342\202\254' | I -f UTF-8 -t GBK)"
check 'GBK 80 -> euro' ' e2 82 ac rc=0 ' "$(printf '\200' | I -f GBK -t UTF-8)"
for cs in CP936 MS936 WINDOWS-936 GB13000 cp936; do
  check "UTF-8 euro -> $cs" ' 61 80 rc=0 ' "$(printf 'a\342\202\254' | I -f UTF-8 -t "$cs")"
done
check 'GBK A2 E3 is undefined' ' 61 rc=1 iconv: illegal input sequence at position 1' \
  "$(printf 'a\242\343b' | I -f GBK -t UTF-8)"
check '-c drops A2 E3 whole' ' 61 62 rc=1 ' "$(printf 'a\242\343b' | I -c -f CP936 -t UTF-8)"
check 'U+01F9 is not in GBK' 'rc=1 iconv: illegal input sequence at position 0' "$(printf '\307\271' | I -f UTF-8 -t GBK)"
check 'GBK private use A1 40 is undefined' 'rc=1 iconv: illegal input sequence at position 0' \
  "$(printf '\241\100' | I -f GBK -t UTF-8)"
# GB2312: no euro (//TRANSLIT gives EUR), and glibc's A1 A4 / A1 AA.
check 'euro is not in GB2312' 'rc=1 iconv: illegal input sequence at position 0' \
  "$(printf '\342\202\254' | I -f UTF-8 -t GB2312)"
check 'euro to GB2312//TRANSLIT' ' 45 55 52 rc=0 ' "$(printf '\342\202\254' | I -f UTF-8 -t EUC-CN//TRANSLIT)"
check 'GB2312 A1 A4 A1 AA' ' e3 83 bb e2 80 95 rc=0 ' "$(printf '\241\244\241\252' | I -f GB2312 -t UTF-8)"
check 'GBK A1 A4 A1 AA' ' c2 b7 e2 80 94 rc=0 ' "$(printf '\241\244\241\252' | I -f GBK -t UTF-8)"

# Whole tables: every BMP character into GBK and GB2312 with -c, and every
# byte pair out of them with -c, as glibc converts them (sha256 prefixes).
LC_ALL=C.UTF-8 "$BASH" -c 's=; for ((c=1; c<0x10000; c++)); do ((c>=0xD800 && c<=0xDFFF)) && continue
  printf -v x "\\\\u%04x" $c; s+=$x; if ((${#s} > 6000)); then printf "$s"; s=; fi; done; printf "$s"' > bmp
for ((a=0x21; a<256; a++)); do printf -v A '\\x%02x' $a
  for ((b=0x21; b<256; b++)); do printf -v B '\\x%02x' $b; printf "$A$B\n"; done; done > pairs
for t in GBK:a37d1b68dfb8b150:2d8fb51a2d927ae2 GB2312:125a68fbd06646c6:0fff82fc34da324d; do
  IFS=: read -r cs enc dec <<< "$t"
  "$bash" --noprofile --norc -c 'PATH=; iconv -c -f UTF-8 -t "$1"' iconv "$cs" < bmp > "e.$cs" 2>/dev/null
  check "$cs: every BMP character encodes as glibc" "$enc" "$(sha256sum < "e.$cs" | cut -c1-16)"
  "$bash" --noprofile --norc -c 'PATH=; iconv -c -f "$1" -t UTF-8' iconv "$cs" < pairs > "d.$cs" 2>/dev/null
  check "$cs: every byte pair decodes as glibc" "$dec" "$(sha256sum < "d.$cs" | cut -c1-16)"
done

"$bash" --noprofile --norc -c 'PATH=; iconv -l' > list.txt
for n in GBK CP936 MS936 WINDOWS-936 GB13000 GB2312 EUC-CN EUCCN CSGB2312 CN-GB; do
  grep -qx "$n//" list.txt && ok "-l lists $n" || no "-l lacks $n"
done
echo "r98-a5-007: $pass passed, $fail failed"
(( fail == 0 ))
