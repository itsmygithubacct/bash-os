#!/bin/bash
# r98-a5-008: iconv -t ISO-2022-JP switches character sets only where the
# text changes set, as glibc and Python do, instead of wrapping every kanji
# and kana in ESC $ B ... ESC ( B as musl's encoder does. Expected values
# are Debian 13 glibc iconv results.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-a5-008.XXXXXX") || exit 1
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
nichi='\346\227\245' hon='\346\234\254' go='\350\252\236' ka='\343\202\253' na='\343\203\212'

# The finding's case: one ESC $ B per run of kanji or kana.
check 'one escape per run' \
  ' 61 62 63 20 1b 24 42 46 7c 4b 5c 38 6c 1b 28 42 20 78 20 1b 24 42 25 2b 25 4a 1b 28 42 0a rc=0 ' \
  "$(printf "abc $nichi$hon$go x $ka$na\\n" | I -f UTF-8 -t ISO-2022-JP)"
check 'CSISO2022JP and ISO2022JP name it' ' 1b 24 42 46 7c 4b 5c 1b 28 42 rc=0 ' \
  "$(printf "$nichi$hon" | I -f UTF-8 -t CSISO2022JP)"
# JIS-Roman (ESC ( J) for the yen sign and overline; it stays for the
# graphic characters it shares with ASCII, not for space, controls, \ or ~.
check 'JIS-Roman runs' \
  ' 1b 28 4a 5c 61 1b 28 42 5c 7e 1b 28 4a 7e 1b 24 42 46 7c 1b 28 42 61 rc=0 ' \
  "$(printf "\\302\\245a\\\\~\\342\\200\\276${nichi}a" | I -f UTF-8 -t ISO-2022-JP)"
check 'JIS-Roman ends before a space' ' 1b 28 4a 5c 1b 28 42 20 61 rc=0 ' \
  "$(printf '\302\245 a' | I -f UTF-8 -t ISO-2022-JP)"
check 'JIS-Roman ends before a newline' ' 1b 28 4a 5c 1b 28 42 0a rc=0 ' \
  "$(printf '\302\245\n' | I -f UTF-8 -t ISO-2022-JP)"
check 'fullwidth backslash is 21 40' ' 1b 24 42 21 40 1b 28 42 rc=0 ' \
  "$(printf '\357\274\274' | I -f UTF-8 -t ISO-2022-JP)"
check '21 40 reads back as U+FF3C' ' ef bc bc rc=0 ' \
  "$(printf '\033$B!@\033(B' | I -f ISO-2022-JP -t UTF-8)"
# Errors: the output still returns to ASCII; halfwidth katakana is not in
# ISO-2022-JP; -c drops a character without leaving the run.
check 'unconvertible: back to ASCII, then the error' \
  ' 1b 24 42 46 7c 4b 5c 1b 28 42 rc=1 iconv: illegal input sequence at position 6' \
  "$(printf "$nichi$hon\\342\\202\\254" | I -f UTF-8 -t ISO-2022-JP)"
check 'halfwidth katakana is not in ISO-2022-JP' \
  ' 1b 24 42 46 7c 1b 28 42 rc=1 iconv: illegal input sequence at position 3' \
  "$(printf "$nichi\\357\\275\\266" | I -f UTF-8 -t ISO-2022-JP)"
check '-c keeps the run' ' 1b 24 42 46 7c 4b 5c 1b 28 42 rc=1 ' \
  "$(printf "$nichi\\342\\202\\254$hon" | I -c -f UTF-8 -t ISO-2022-JP)"
check 'empty input is empty' 'rc=0 ' "$(printf '' | I -f UTF-8 -t ISO-2022-JP)"

# Every BMP character with -c, as glibc writes it (sha256 prefix and size),
# and that stream (less raw ESC, SO, SI) read back as glibc reads it.
LC_ALL=C.UTF-8 "$BASH" -c 's=; for ((c=1; c<0x10000; c++)); do ((c>=0xD800 && c<=0xDFFF)) && continue
  printf -v x "\\\\u%04x" $c; s+=$x; if ((${#s} > 6000)); then printf "$s"; s=; fi; done; printf "$s"' > bmp
"$bash" --noprofile --norc -c 'PATH=; iconv -c -f UTF-8 -t ISO-2022-JP' < bmp > e 2>/dev/null
check 'every BMP character encodes as glibc' '83a294f983187582 13905' \
  "$(sha256sum < e | cut -c1-16) $(wc -c < e | tr -d ' ')"
tr -d '\033\016\017' < bmp > bmp2
"$bash" --noprofile --norc -c 'PATH=; iconv -c -f UTF-8 -t ISO-2022-JP | iconv -f ISO-2022-JP -t UTF-8' < bmp2 > r 2>/dev/null
check 'and decodes back as glibc' 'ade0a728e9b9daef' "$(sha256sum < r | cut -c1-16)"
echo "r98-a5-008: $pass passed, $fail failed"
(( fail == 0 ))
