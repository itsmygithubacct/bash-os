#!/bin/bash
# r98-a5-009: iconv's EUC-JP has the JIS X 0212 supplementary plane (the
# three-byte 8F R C codes: é is 8F AB B1), which musl's EUC-JP lacks, and
# matches glibc's EUC-JP elsewhere: C1 control bytes, A1 C0 as U+FF3C, the
# yen sign and overline written as 5C and 7E, and glibc's aliases.
# Expected values are Debian 13 glibc iconv results.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-a5-009.XXXXXX") || exit 1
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
check 'é ü -> EUC-JP' ' 8f ab b1 20 8f ab e4 rc=0 ' "$(printf '\303\251 \303\274' | I -f UTF-8 -t EUC-JP)"
check '8F AB B1 -> é' ' c3 a9 rc=0 ' "$(printf '\217\253\261' | I -f EUC-JP -t UTF-8)"
for cs in EUCJP UJIS CSEUCPKDFMTJAPANESE OSF00030010; do
  check "$cs names EUC-JP" ' 8f ab b1 rc=0 ' "$(printf '\303\251' | I -f UTF-8 -t "$cs")"
done
check 'a JIS X 0212 kanji' ' e4 b8 82 rc=0 ' "$(printf '\217\260\241' | I -f EUC-JP -t UTF-8)"
# JIS X 0208 still wins where a character is there.
check 'JIS X 0208 unchanged' ' c6 fc 8e b6 rc=0 ' "$(printf '\346\227\245\357\275\266' | I -f UTF-8 -t EUC-JP)"
# The other places glibc's EUC-JP differs from musl's.
check 'yen, overline, U+FF3C, C1' ' 5c 7e a1 c0 85 rc=0 ' \
  "$(printf '\302\245\342\200\276\357\274\274\302\205' | I -f UTF-8 -t EUC-JP)"
check 'A1 C0 is U+FF3C; C1 bytes read' ' ef bc bc c2 85 rc=0 ' "$(printf '\241\300\205' | I -f EUC-JP -t UTF-8)"
# Errors as glibc reports them.
check 'undefined 8F A1 A1' 'rc=1 iconv: illegal input sequence at position 0' "$(printf '\217\241\241' | I -f EUC-JP -t UTF-8)"
check 'bad 8F trail byte' 'rc=1 iconv: illegal input sequence at position 0' "$(printf '\217\101\241' | I -f EUC-JP -t UTF-8)"
check 'truncated 8F AB' 'rc=1 iconv: incomplete character or shift sequence at end of buffer' \
  "$(printf '\217\253' | I -f EUC-JP -t UTF-8)"
check 'euro is not in EUC-JP' ' 61 rc=1 iconv: illegal input sequence at position 1' \
  "$(printf 'a\342\202\254' | I -f UTF-8 -t EUC-JP)"

# Whole tables (sha256 prefixes): every BMP character into EUC-JP with -c,
# every 8F R C sequence and every byte pair out of it with -c.
LC_ALL=C.UTF-8 "$BASH" -c 's=; for ((c=1; c<0x10000; c++)); do ((c>=0xD800 && c<=0xDFFF)) && continue
  printf -v x "\\\\u%04x" $c; s+=$x; if ((${#s} > 6000)); then printf "$s"; s=; fi; done; printf "$s"' > bmp
for ((a=0x21; a<256; a++)); do printf -v A '\\x%02x' $a
  for ((b=0x21; b<256; b++)); do printf -v B '\\x%02x' $b; printf "$A$B\n"; done; done > pairs
for ((a=0x21; a<256; a++)); do printf -v A '\\x%02x' $a
  for ((b=0x21; b<256; b++)); do printf -v B '\\x%02x' $b; printf "\\x8f$A$B\n"; done; done > triples
R() { "$bash" --noprofile --norc -c 'PATH=; iconv -c "$@"' iconv "$@" 2>/dev/null | sha256sum | cut -c1-16; }
check 'every BMP character encodes as glibc' 36dd6b9ecd3b6d28 "$(R -f UTF-8 -t EUC-JP < bmp)"
check 'every 8F sequence decodes as glibc' 504a079c0c9a32ce "$(R -f EUC-JP -t UTF-8 < triples)"
check 'every byte pair decodes as glibc' 46549563723784a3 "$(R -f EUC-JP -t UTF-8 < pairs)"

"$bash" --noprofile --norc -c 'PATH=; iconv -l' > list.txt
for n in EUC-JP EUCJP UJIS CSEUCPKDFMTJAPANESE OSF00030010; do
  grep -qx "$n//" list.txt && ok "-l lists $n" || no "-l lacks $n"
done
echo "r98-a5-009: $pass passed, $fail failed"
(( fail == 0 ))
