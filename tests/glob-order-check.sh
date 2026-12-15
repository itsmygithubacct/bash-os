#!/usr/bin/env bash
# tests/glob-order-check.sh [BINARY] — pathname expansion sorts by LC_COLLATE;
# in C and C.UTF-8 that is byte order, so names with bytes >= 0x80 follow
# ASCII names, as sort(1), ls and [[ < ]] order them (r84-a3-009). A cross
# configure must not leave HAVE_STRCOLL unset (signed-char fallback).
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
cd "$d"
for f in a b z '~' $'\xc3\xa9' $'\xc3\xbc' $'\xff'; do : > "$f"; done
want=$'a b z ~ \xc3\xa9 \xc3\xbc \xff'
for L in C C.UTF-8; do
  got=$(env -i LC_ALL=$L "$BX" -c 'echo *')
  [[ $got == "$want" ]] && ok "$L: echo *" || no "$L: echo * -> '$got'"
  got=$(env -i LC_ALL=$L "$BX" -c 'GLOBSORT=name; echo *')
  [[ $got == "$want" ]] && ok "$L: GLOBSORT=name" || no "$L: GLOBSORT=name -> '$got'"
  got=$(env -i LC_ALL=$L "$BX" -c 'GLOBSORT=-name; echo *')
  rwant=$'\xff \xc3\xbc \xc3\xa9 ~ z b a'
  [[ $got == "$rwant" ]] && ok "$L: GLOBSORT=-name" || no "$L: GLOBSORT=-name -> '$got'"
  got=$(env -i LC_ALL=$L "$BX" -c 'compgen -G "*" | tr "\n" " "')
  [[ $got == "$want " ]] && ok "$L: compgen -G" || no "$L: compgen -G -> '$got'"
done
echo "glob-order-check: $pass passed, $fail failed"
exit $(( fail>0 ? 1 : 0 ))
