#!/usr/bin/env bash
# tests/printf-quote-byte.sh [BINARY]
# r94-a1-003. printf's leading-quote numeric argument ("'c") is the value
# of the character in the locale's codeset. In the single-byte C and POSIX
# locales that is the byte: 0xC3 is 195, not musl's internal 57283
# (0xDF00 + byte) for bytes 0x80..0xFF. Checked for bash's printf builtin,
# for `coreutils printf` and for `env printf` when those builtins are in
# BINARY. A UTF-8 locale keeps the code point (233 for U+00E9). Nothing
# outside the shell's own output is touched.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'printf-quote-byte: missing %s\n' "$BX" >&2; exit 1; }

pass=0; fail=0
expect() { # NAME EXPECTED SCRIPT
  local got
  got=$("$BX" -c "$3" 2>&1)
  if [[ $got == "$2" ]]; then pass=$((pass+1)); echo "  PASS  $1"
  else fail=$((fail+1)); echo "  FAIL  $1: expected '$2', got '$got'"; fi
}
has() { "$BX" -c "type -t $1" 2>/dev/null | grep -qx builtin; }

for loc in C POSIX; do
  expect "builtin, LC_ALL=$loc" '65 195 169 ff 128' \
    "export LC_ALL=$loc; printf '%d %d %d %x %d' \"'A\" \"'\"\$'\\xc3' \"'\"\$'\\xa9' \"'\"\$'\\xff' \"'\"\$'\\x80'"
  expect "builtin percent-encoding, LC_ALL=$loc" '%63%61%66%C3%A9' \
    "export LC_ALL=$loc; s=\$'caf\\xc3\\xa9'; o=; for ((i=0;i<\${#s};i++)); do o+=\$(printf '%%%02X' \"'\${s:i:1}\"); done; printf %s \"\$o\""
  if has coreutils; then
    expect "coreutils printf, LC_ALL=$loc" '65 195 255' \
      "export LC_ALL=$loc; coreutils printf '%d %d %d' \"'A\" \"'\"\$'\\xc3' \"'\"\$'\\xff'"
  fi
  if has env && has coreutils; then
    # PATH finds no printf program, so env runs `coreutils printf` (its %q
    # form 'a b' shows which printf ran), as on an image with no printf file.
    expect "env printf, LC_ALL=$loc" "195 'a b'" \
      "export LC_ALL=$loc PATH=/nonexistent; env printf '%d %q' \"'\"\$'\\xc3' 'a b'"
  fi
done

# A UTF-8 locale gives the code point (C.UTF-8 is built into musl; on glibc
# it is checked only where the host has it).
if "$BX" -c 'export LC_ALL=C.UTF-8; v=$'"'"'\xc3\xa9'"'"'; (( ${#v} == 1 ))' 2>/dev/null; then
  expect 'builtin, LC_ALL=C.UTF-8' '233 8364' \
    "export LC_ALL=C.UTF-8; printf '%d %d' \"'\"\$'\\xc3\\xa9' \"'\"\$'\\xe2\\x82\\xac'"
  if has coreutils; then
    expect 'coreutils printf, LC_ALL=C.UTF-8' '233' \
      "export LC_ALL=C.UTF-8; coreutils printf '%d' \"'\"\$'\\xc3\\xa9'"
  fi
  # A lone byte that is not valid UTF-8 is still the byte.
  expect 'builtin, invalid byte in C.UTF-8' '195' \
    "export LC_ALL=C.UTF-8; printf '%d' \"'\"\$'\\xc3'"
else
  echo "  SKIP  C.UTF-8 checks (no C.UTF-8 locale)"
fi

echo "printf-quote-byte: $pass passed, $fail failed"
[[ $fail == 0 ]]
