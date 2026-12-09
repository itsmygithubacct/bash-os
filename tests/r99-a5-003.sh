#!/bin/bash
# r99-a5-003: iconv -t CHARSET//TRANSLIT replaces a character CHARSET lacks
# as glibc does: Romanian comma-below letters, dotless i, fullwidth forms,
# super- and subscripts, circled and roman numerals, ligatures, plus-minus,
# division, inverted exclamation, currency signs and the rest of glibc's
# C.UTF-8 (any UTF-8 locale here) and C locale tables. The first
# replacement CHARSET can hold is used, and nothing is written for one it
# cannot; a character with none is still '?'. Expected values are Debian 13
# glibc iconv results.
set -u
bash=$(readlink -f "${1:?built bash}")
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a5-003.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable iconv 2>/dev/null; type -t iconv' 2>/dev/null | grep -qx builtin; then
  echo 'SKIP: no iconv builtin'; exit 0
fi
cd "$d" || exit 1
# I LOCALE ARGS... < stdin: stdout as hex, then rc, then the first stderr line.
I() {
  local loc=$1; shift
  LC_ALL=$loc "$bash" --noprofile --norc -c 'PATH=; iconv "$@"' iconv "$@" > out 2> err
  local rc=$?
  echo "$(od -An -tx1 < out | tr -s ' \n' '  ')rc=$rc $(head -1 err)"
}
# T LOCALE CHARSET TEXT: TEXT through CHARSET//TRANSLIT, as text.
T() { printf '%s' "$3" | LC_ALL=$1 "$bash" --noprofile --norc -c 'PATH=; iconv -f UTF-8 -t "$1"' iconv "$2//TRANSLIT"; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }

# The finding's cases, C.UTF-8 to ASCII.
U=C.UTF-8
check 'comma-below s and t' 'Bucuresti Iasi' "$(T $U ASCII 'Bucureșți Iași')"
check 'cedilla and comma-below T' 'Stefan Tara tara' "$(T $U ASCII 'Ştefan Ţară țară')"
check 'dotless i' 'Diyarbakir' "$(T $U ASCII 'Diyarbakır')"
check 'fullwidth forms' 'ABC123!' "$(T $U ASCII 'ＡＢＣ１２３！')"
check 'super- and subscripts' 'm2 x3 H2O' "$(T $U ASCII 'm² x³ H₂O')"
check 'circled numbers' '(1)(2)' "$(T $U ASCII '①②')"
check 'roman numerals' 'IV viii' "$(T $U ASCII 'Ⅳ ⅷ')"
check 'ffi ligature' 'office' "$(T $U ASCII 'oﬃce')"
check 'plus-minus, division, inverted !' '+-5 6/2 !hola' "$(T $U ASCII '±5 6÷2 ¡hola')"
check 'pound, yen, rupee' 'GBP5 JPY6 INR7' "$(T $U ASCII '£5 ¥6 ₹7')"
check 'quotes and dash' '"x"--' "$(T $U ASCII '“x”—')"
# Latin-1 holds some of them, and takes a replacement ASCII cannot.
check 'Latin-1 keeps what it has' ' b1 f7 a1 a3 rc=0 ' "$(printf '±÷¡£' | I $U -f UTF-8 -t ISO-8859-1//TRANSLIT)"
check 'degree Celsius to Latin-1' ' b0 43 rc=0 ' "$(printf '℃' | I $U -f UTF-8 -t ISO-8859-1//TRANSLIT)"
# ASCII cannot hold "°C" whole: nothing of it is written.
check 'degree Celsius to ASCII' ' 3f rc=0 ' "$(printf '℃' | I $U -f UTF-8 -t ASCII//TRANSLIT)"
check 'Dz caron to Latin-2' ' 44 be rc=0 ' "$(printf 'ǅ' | I $U -f UTF-8 -t ISO-8859-2//TRANSLIT)"
check 'Cyrillic Ie grave to CP1251' ' c5 rc=0 ' "$(printf 'Ѐ' | I $U -f UTF-8 -t CP1251//TRANSLIT)"
check 'squared kilo to EUC-JP' ' a5 ad a5 ed rc=0 ' "$(printf '㌔' | I $U -f UTF-8 -t EUC-JP//TRANSLIT)"
check 'combining acute dropped' ' 65 rc=0 ' "$(printf 'e\314\201' | I $U -f UTF-8 -t ASCII//TRANSLIT)"
check 'tag character dropped' ' 61 62 rc=0 ' "$(printf 'a\363\240\201\201b' | I $U -f UTF-8 -t ASCII//TRANSLIT)"
check 'tag character in ISO-2022-JP' ' 61 3f 62 rc=0 ' "$(printf 'a\363\240\201\201b' | I $U -f UTF-8 -t ISO-2022-JP//TRANSLIT)"
check 'math bold to UCS-2' ' 41 00 31 00 rc=0 ' "$(printf '𝐀𝟏' | I $U -f UTF-8 -t UCS-2LE//TRANSLIT)"
# Replacements only a wider target can hold: a BMP one for a supplementary
# character, GBK's katakana, Greek mu before the micro sign, Hebrew, Arabic.
check 'Latin Extended-F to UCS-2' ' d1 02 rc=0 ' "$(printf '\360\220\236\202' | I $U -f UTF-8 -t UCS-2LE//TRANSLIT)"
check 'halfwidth prolonged sound to GBK' ' a9 60 rc=0 ' "$(printf 'ｰ' | I $U -f UTF-8 -t GBK//TRANSLIT)"
check 'squared microampere to CP1253' ' ec 41 rc=0 ' "$(printf '㎂' | I $U -f UTF-8 -t CP1253//TRANSLIT)"
check 'Yiddish double vav to ISO-8859-8' ' e5 e5 rc=0 ' "$(printf 'װ' | I $U -f UTF-8 -t ISO-8859-8//TRANSLIT)"
check 'heh goal hamza to CP1256' ' c0 rc=0 ' "$(printf 'ۂ' | I $U -f UTF-8 -t CP1256//TRANSLIT)"
check 'no replacement: ?' ' 3f rc=0 ' "$(printf '中' | I $U -f UTF-8 -t ASCII//TRANSLIT)"
check 'without //TRANSLIT: still an error' ' 61 rc=1 iconv: illegal input sequence at position 1' \
  "$(printf 'aț' | I $U -f UTF-8 -t ASCII)"
# The C locale has glibc's smaller table: no base letters, combining marks
# not dropped, but fullwidth forms and Cyrillic look-alikes.
check 'C: comma-below t and a breve are ?' 'Bucure??i ?ar?' "$(T C ASCII 'Bucureșți țară')"
check 'C: fullwidth forms' 'ABC123!' "$(T C ASCII 'ＡＢＣ１２３！')"
check 'C: combining acute is ?' ' 65 3f rc=0 ' "$(printf 'e\314\201' | I C -f UTF-8 -t ASCII//TRANSLIT)"
check 'C: Cyrillic A' ' 41 rc=0 ' "$(printf 'А' | I C -f UTF-8 -t ASCII//TRANSLIT)"

# Whole tables: the BMP, the mathematical alphanumerics, enclosed
# alphanumerics and CJK compatibility supplement, as glibc converts them
# (sha256 prefixes).
LC_ALL=C.UTF-8 "$BASH" -c 's=; for r in 80:FFFF 1D400:1D7FF 1F100:1F2FF 2F800:2FA1F; do for ((c=16#${r%:*}; c<=16#${r#*:}; c++)); do ((c>=0xD800 && c<=0xDFFF)) && continue
  printf -v x "\\\\U%08x" $c; s+=$x; if ((${#s} > 6000)); then printf "$s"; s=; fi; done; done; printf "$s"' > tbl
for t in C.UTF-8:ASCII:b6ee949480cb2b79 C.UTF-8:ISO-8859-1:b989212593ac1305 C.UTF-8:CP1251:7cbada057414d639 \
         C.UTF-8:EUC-JP:0eb192bce3b70312 C:ASCII:8338d887d70fe957 C:ISO-8859-1:ec634efc1bfe2dd4; do
  IFS=: read -r loc cs sum <<< "$t"
  LC_ALL=$loc "$bash" --noprofile --norc -c 'PATH=; iconv -f UTF-8 -t "$1"' iconv "$cs//TRANSLIT" < tbl > "o.$cs" 2>/dev/null
  check "$loc $cs//TRANSLIT: every character as glibc" "$sum" "$(sha256sum < "o.$cs" | cut -c1-16)"
done

echo "r99-a5-003: $pass passed, $fail failed"
(( fail == 0 ))
