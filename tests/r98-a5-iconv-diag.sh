#!/bin/bash
# r98-a5-006..009 follow-up: iconv reports truncated and invalid input with
# glibc's diagnostics and status. ISO-2022-KR wants both bytes of a shifted
# pair before judging it; EUC-JP rejects an 8F row outside A2-ED and a lone
# FF at once; EUC-CN takes 8E and 8F as lead bytes; Shift_JIS rejects leads
# past EA and drops undefined pairs whole under -c. A character cut off at
# the end of an input is reported with -c too, the partial character is
# dropped and the next input is converted; error positions count from the
# start of each input; //IGNORE drops are reported at the end of the input
# that had them; the output returns to its initial state however the input
# ended. Expected values are Debian 13 glibc iconv results.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-a5-iconv-diag.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable iconv 2>/dev/null; type -t iconv' 2>/dev/null | grep -qx builtin; then
  echo 'SKIP: no iconv builtin'; exit 0
fi
cd "$d" || exit 1
# Output bytes, status and every diagnostic line.
I() {
  "$bash" --noprofile --norc -c 'PATH=; iconv "$@"' iconv "$@" > out 2> err
  local rc=$?
  echo "$(od -An -tx1 < out | tr -s ' \n' '  ')rc=$rc $(tr '\n' '|' < err)"
}
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
INC='iconv: incomplete character or shift sequence at end of buffer|'
ill() { printf 'iconv: illegal input sequence at position %s|' "$1"; }

# F1: ISO-2022-KR, a shifted byte alone at the end.
for b in '\040' '\012' '\177' '\001'; do
  check "ISO-2022-KR shifted $b at end" "rc=1 $INC" "$(printf "\\016$b" | I -f ISO-2022-KR -t UTF-8)"
done
check 'ISO-2022-KR shifted pair, bad trail' "rc=1 $(ill 1)" "$(printf '\016\041\177' | I -f ISO-2022-KR -t UTF-8)"
check 'ISO-2022-KR shifted 8-bit byte at end' "rc=1 $(ill 1)" "$(printf '\016\200' | I -f ISO-2022-KR -t UTF-8)"
check 'ISO-2022-KR shifted, bad lead mid-input' "rc=1 $(ill 1)" "$(printf '\016\040a' | I -f ISO-2022-KR -t UTF-8)"
check 'ISO-2022-KR -c, truncated pair' " e3 80 80 rc=1 $INC" "$(printf '\016\041\041\041' | I -c -f ISO-2022-KR -t UTF-8)"
# F1: EUC-JP 8F with a row outside A2-ED.
for r in '\241' '\356' '\376'; do
  check "EUC-JP 8F $r at end" "rc=1 $(ill 0)" "$(printf "\\217$r" | I -f EUC-JP -t UTF-8)"
done
check 'EUC-JP 8F ED at end' "rc=1 $INC" "$(printf '\217\355' | I -f EUC-JP -t UTF-8)"
check 'EUC-JP 8F A1 at end, -c' "rc=1 $INC" "$(printf '\217\241' | I -c -f EUC-JP -t UTF-8)"
# F2: EUC-JP lone FF, EUC-CN lone 8E and 8F.
check 'EUC-JP lone FF' " 61 rc=1 $(ill 1)" "$(printf 'a\377' | I -f EUC-JP -t UTF-8)"
check 'EUC-JP lone FF, -c' ' 61 rc=1 ' "$(printf 'a\377' | I -c -f EUC-JP -t UTF-8)"
check 'EUC-CN lone 8E' " 61 rc=1 $INC" "$(printf 'a\216' | I -f EUC-CN -t UTF-8)"
check 'GB2312 lone 8F, -c' " 61 rc=1 $INC" "$(printf 'a\217' | I -c -f GB2312 -t UTF-8)"
check 'GB2312 8E 41' " 61 rc=1 $(ill 1)" "$(printf 'a\216A' | I -f GB2312 -t UTF-8)"
# Shift_JIS: leads past EA, undefined pairs under -c.
check 'SJIS lone F9' "rc=1 $(ill 0)" "$(printf '\371' | I -f SHIFT_JIS -t UTF-8)"
check 'SJIS undefined 81 EC, -c' ' 41 rc=1 ' "$(printf '\201\354A' | I -c -f SHIFT_JIS -t UTF-8)"
check 'SJIS undefined 81 C7, -c' ' 41 rc=1 ' "$(printf '\201\307A' | I -c -f SHIFT_JIS -t UTF-8)"
check 'SJIS 81 20, -c' ' 20 41 rc=1 ' "$(printf '\201\040A' | I -c -f SHIFT_JIS -t UTF-8)"
# F2: -c reports a character cut off at the end.
check 'UTF-8 -c, truncated end' " 61 00 rc=1 $INC" "$(printf 'a\344' | I -c -f UTF-8 -t UTF-16LE)"
check 'GBK -c, truncated end' " 61 rc=1 $INC" "$(printf 'a\260' | I -c -f GBK -t UTF-8)"
check 'UTF-16LE odd length' " 61 rc=1 $INC" "$(printf 'a\000b' | I -f UTF-16LE -t UTF-8)"
check 'UTF-8 F5 cut off' " 61 rc=1 $INC" "$(printf 'a\365\200' | I -f UTF-8 -t UTF-8)"
check 'UTF-8 FC cut off, -c' " 61 rc=1 $INC" "$(printf 'a\374' | I -c -f UTF-8 -t UTF-8)"
check 'UTF-8 F5 then a byte' " 61 rc=1 $(ill 1)" "$(printf 'a\365A' | I -f UTF-8 -t UTF-8)"
# -c drops a bad UTF-16 unit whole.
check 'UTF-16LE -c, high surrogate then a letter' ' 41 42 rc=1 ' "$(printf '\000\330A\000B\000' | I -c -f UTF-16LE -t UTF-8)"
check 'UTF-16LE -c, lone low surrogate' ' 41 rc=1 ' "$(printf '\000\334A\000' | I -c -f UTF-16LE -t UTF-8)"
check 'UTF-32LE -c, out of range' ' 41 rc=1 ' "$(printf '\000\000\021\000A\000\000\000' | I -c -f UTF-32LE -t UTF-8)"
# F2: a character split across two inputs; positions per input.
printf 'a\303' > f1; printf '\251b' > f2; printf 'c\377' > f3; printf 'd' > f4; printf 'xyz' > f5
check 'split character' " 61 rc=1 $INC$(ill 0)" "$(I -f UTF-8 -t UTF-8 f1 f2)"
check 'split character, -c' " 61 62 rc=1 $INC" "$(I -c -f UTF-8 -t UTF-8 f1 f2)"
check 'truncated input, next converted' " 61 64 rc=1 $INC" "$(I -f UTF-8 -t UTF-8 f1 f4)"
check 'truncated, then bad input stops' " 61 63 rc=1 $INC$(ill 1)" "$(I -f UTF-8 -t UTF-8 f1 f3 f4)"
check 'position counts from the input start' " 78 79 7a 78 79 7a 63 rc=1 $(ill 1)" "$(I -f UTF-8 -t UTF-8 f5 f5 f3)"
check 'ISO-2022-KR pair split across inputs' " e3 80 80 rc=1 $INC" \
  "$(printf '\016\041' > k1; printf '\041\041' > k2; I -f ISO-2022-KR -t UTF-8 k1 k2)"
# //IGNORE: reported at the end of the input with drops, which stops there.
check '//IGNORE stops after the input' " ff fe 78 00 79 00 7a 00 61 00 rc=1 $(ill 2)" \
  "$(printf 'a\377' | I -f UTF-8 -t UTF-16//IGNORE f5 - f5)"
check '//IGNORE then truncated: no drop report' " ff fe 61 00 78 00 79 00 7a 00 rc=1 $INC" \
  "$(printf 'a\377\303' > g2; I -f UTF-8 -t UTF-16//IGNORE g2 f5)"
check '//IGNORE drops, then truncated: bad input' " 1b 24 29 43 7e rc=1 $(ill 3)" \
  "$(printf '\303\251~\343' > h1; I -f UTF-8 -t ISO-2022-KR//IGNORE h1 f5)"
# The output returns to its initial state after bad or truncated input.
check 'UTF-7 closed after truncated input' " 2b 41 4f 6b 2d 78 79 7a rc=1 $INC" \
  "$(printf '\303\251\303' > u7; I -f UTF-8 -t UTF-7 u7 f5)"
check 'UTF-7 closed after bad input' " 2b 41 4f 6b 2d rc=1 $(ill 2)" "$(printf '\303\251\377' | I -f UTF-8 -t UTF-7)"
check 'UTF-7 closed after a missing input' \
  " 2b 41 4f 6b 67 72 41 2d rc=1 iconv: cannot open input file \`nosuch': No such file or directory|" \
  "$(printf '\303\251\342\202\254' > u9; I -f UTF-8 -t UTF-7 u9 nosuch)"
check 'ISO-2022-JP back to ASCII after truncated input' " 1b 24 42 24 22 1b 28 42 78 79 7a rc=1 $INC" \
  "$(printf '\343\201\202\303' > j1; I -f UTF-8 -t ISO-2022-JP j1 f5)"

echo "r98-a5-iconv-diag: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
