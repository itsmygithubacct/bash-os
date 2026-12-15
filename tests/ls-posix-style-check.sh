#!/usr/bin/env bash
# tests/ls-posix-style-check.sh [BINARY] — ls --time-style=posix-STYLE uses
# STYLE outside the C/POSIX locale and keeps the POSIX format inside it, as
# GNU ls does (r84-a3-002). musl reports LC_TIME of C.UTF-8 as "C", so that
# locale is checked explicitly.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
cd "$d"
TZ=UTC touch -d '2020-03-04 05:06:07' g
# Prints the date columns of `ls -l g` with the given environment words.
run(){ env -i TZ=UTC "$@" "$BX" -c 'PATH=; ls -l "$@" g' _ ${OPT+"$OPT"} | awk '{print $6, $7, $8}'; }
check(){ # label want env...
  local label=$1 want=$2; shift 2
  local got; got=$(run "$@")
  [[ $got == "$want" ]] && ok "$label" || no "$label: got '$got' want '$want'"
}
POSIX='Mar 4 2020'
OPT=--time-style=posix-long-iso
check "C keeps POSIX format"          "$POSIX"               LC_ALL=C
check "POSIX keeps POSIX format"      "$POSIX"               LC_ALL=POSIX
check "C.UTF-8 uses long-iso"         "2020-03-04 05:06 g"   LC_ALL=C.UTF-8
check "LANG=C.UTF-8 uses long-iso"    "2020-03-04 05:06 g"   LANG=C.UTF-8
check "en_US.UTF-8 uses long-iso"     "2020-03-04 05:06 g"   LC_ALL=en_US.UTF-8
check "LC_ALL=C overrides LANG"       "$POSIX"               LANG=C.UTF-8 LC_ALL=C
check "LC_TIME=C overrides LANG"      "$POSIX"               LANG=en_US.UTF-8 LC_TIME=C
OPT=--time-style=posix-junk
check "C accepts any posix- style"    "$POSIX"               LC_ALL=C
unset OPT
check "TIME_STYLE=posix-iso in C.UTF-8"     "2020-03-04 g "  LC_ALL=C.UTF-8 TIME_STYLE=posix-iso
check "TIME_STYLE=posix-+FMT in en_US"      "2020 g "        LC_ALL=en_US.UTF-8 TIME_STYLE=posix-+%Y
check "TIME_STYLE=posix-full-iso in C"      "$POSIX"         LC_ALL=C TIME_STYLE=posix-full-iso
echo "ls-posix-style-check: $pass passed, $fail failed"
exit $(( fail>0 ? 1 : 0 ))
