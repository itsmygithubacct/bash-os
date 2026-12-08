#!/bin/bash
# r98-a5-006: iconv converts IBM852 (CP852), MAC-UK (MACCYRILLIC), IBM273
# and ISO-2022-KR, which musl's iconv(3) lacks. Names, -l entries, errors
# and the ISO-2022-KR header and shifts follow glibc; expected values are
# Debian 13 glibc iconv results.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-a5-006.XXXXXX") || exit 1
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
i=0; : > all.bin; while ((i < 256)); do printf "\\$(printf %03o $i)" >> all.bin; i=$((i + 1)); done

# The finding's cases.
check 'UTF-8 -> CP852' ' 9d a2 64 ab rc=0 ' "$(printf '\305\201\303\263d\305\272' | I -f UTF-8 -t CP852)"
check 'UTF-8 -> MACCYRILLIC' ' 8c e8 f0 rc=0 ' "$(printf '\320\234\320\270\321\200' | I -f UTF-8 -t MACCYRILLIC)"
check 'UTF-8 -> IBM273' ' c7 99 d0 a1 85 rc=0 ' "$(printf 'Gr\303\274\303\237e' | I -f UTF-8 -t IBM273)"
check 'UTF-8 -> ISO-2022-KR' ' 1b 24 29 43 0e 47 51 0f rc=0 ' "$(printf '\355\225\234' | I -f UTF-8 -t ISO-2022-KR)"
check 'ISO-2022-KR -> UTF-8' ' ed 95 9c rc=0 ' "$(printf '\033$)C\016GQ\017' | I -f ISO-2022-KR -t UTF-8)"
check 'IBM273 brackets differ from IBM037' ' 63 fc 43 dc b5 rc=0 ' "$(printf '[]{}@' | I -f ASCII -t CP273)"
check 'MAC-UK Ukrainian letters' ' dd de a2 rc=0 ' "$(printf '\320\201\321\221\322\220' | I -f UTF-8 -t MAC-UK)"

# Every byte decodes as glibc decodes it (sha256 prefix of the UTF-8 output),
# and the decoded text encodes back to the same 256 bytes.
for pair in IBM852:a5798618e5ecfe1b MAC-UK:e90e000c425d18d8 IBM273:94a3e74dcd70999e; do
  cs=${pair%%:*} want=${pair#*:}
  "$bash" --noprofile --norc -c 'PATH=; iconv -f "$1" -t UTF-8' iconv "$cs" < all.bin > "u.$cs" 2>/dev/null
  check "$cs: all 256 bytes decode as glibc" "$want" "$(sha256sum < "u.$cs" | cut -c1-16)"
  "$bash" --noprofile --norc -c 'PATH=; iconv -f UTF-8 -t "$1"' iconv "$cs" < "u.$cs" > "b.$cs" 2>/dev/null
  cmp -s "b.$cs" all.bin && ok "$cs round trip is the identity" || no "$cs round trip differs"
done
check 'U+20AC not in IBM852: error position' ' 63 61 66 rc=1 iconv: illegal input sequence at position 3' \
  "$(printf 'caf\342\202\254' | I -f UTF-8 -t IBM852)"

# ISO-2022-KR as glibc writes it: the header first (even for empty input),
# SO before KS X 1001, SI before ASCII and at the end, also after an error.
check 'ISO-2022-KR: empty input is the header' ' 1b 24 29 43 rc=0 ' "$(printf '' | I -f UTF-8 -t ISO-2022-KR)"
check 'ISO-2022-KR: one SO per run' ' 1b 24 29 43 61 0e 47 51 31 39 0f 62 0a 0e 47 51 0f rc=0 ' \
  "$(printf 'a\355\225\234\352\265\255b\n\355\225\234' | I -f UTF-8 -t ISO-2022-KR)"
check 'ISO-2022-KR: euro and U+327E' ' 1b 24 29 43 0e 22 66 22 68 0f rc=0 ' \
  "$(printf '\342\202\254\343\211\276' | I -f UTF-8 -t ISO-2022-KR)"
check 'ISO-2022-KR: shifts back in after an error' \
  ' 1b 24 29 43 0e 47 51 0f rc=1 iconv: illegal input sequence at position 3' \
  "$(printf '\355\225\234\303\251b' | I -f UTF-8 -t ISO-2022-KR)"
check 'ISO-2022-KR: -c drops the character' ' 1b 24 29 43 0e 47 51 0f 62 rc=1 ' \
  "$(printf '\355\225\234\303\251b' | I -c -f UTF-8 -t CSISO2022KR)"
check 'ISO-2022-KR input: no header needed' ' ed 95 9c 61 rc=0 ' "$(printf '\016GQ\017a' | I -f ISO2022KR -t UTF-8)"
check 'ISO-2022-KR input: other escapes are text' ' ed 95 9c 1b 28 42 rc=0 ' \
  "$(printf '\033$)C\016GQ\017\033(B' | I -f ISO-2022-KR -t UTF-8)"
check 'ISO-2022-KR input: 8-bit byte' 'rc=1 iconv: illegal input sequence at position 4' \
  "$(printf '\033$)C\307\321' | I -f ISO-2022-KR -t UTF-8)"
check 'ISO-2022-KR input: newline while shifted' ' ed 95 9c rc=1 iconv: illegal input sequence at position 7' \
  "$(printf '\033$)C\016GQ\nGQ\017' | I -f ISO-2022-KR -t UTF-8)"
check 'ISO-2022-KR input: truncated pair' 'rc=1 iconv: incomplete character or shift sequence at end of buffer' \
  "$(printf '\033$)C\016G' | I -f ISO-2022-KR -t UTF-8)"

# -l lists the glibc names and aliases.
"$bash" --noprofile --norc -c 'PATH=; iconv -l' > list.txt
for n in IBM852 CP852 852 CSPCP852 OSF10020354 MAC-UK MACUK MACUKRAINIAN MAC-CYRILLIC MACCYRILLIC \
         IBM273 CP273 CSIBM273 OSF10020111 ISO-2022-KR ISO2022KR CSISO2022KR; do
  grep -qx "$n//" list.txt && ok "-l lists $n" || no "-l lacks $n"
done
echo "r98-a5-006: $pass passed, $fail failed"
(( fail == 0 ))
