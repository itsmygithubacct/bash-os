#!/bin/bash
# r87-a1-010: the GNU '+' format flag zero-pads, and puts '+' before a
# positive year when the width is wider than the field's default.
# Usage: tests/r87-a1-010.sh LOADER_BASH BASH_TREE
# LOADER_BASH must be able to enable -f a new bashdate. A bash that already
# defines bashdate_struct keeps that copy, so pass one that does not.
# BASH_TREE is the build tree whose headers match that bash (config.h,
# examples/loadables/loadables.h).
set -u
loader=$(readlink -f "${1:?loader bash}")
tree=$(readlink -f "${2:?bash header tree}")
root=$(cd "$(dirname "$0")/.." && pwd)
cc=${CC:-cc}
d=$(mktemp -d /tmp/r87-a1-010.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
if nm -D "$loader" 2>/dev/null | grep -q ' bashdate_struct$'; then
  echo "loader already defines bashdate_struct; enable -f would not replace it" >&2
  exit 2
fi
if ! "$cc" -shared -fPIC -DHAVE_CONFIG_H -DSHELL -O2 \
    -I"$root/loadables/common" -I"$root/loadables" \
    -I"$tree" -I"$tree/include" -I"$tree/lib" -I"$tree/builtins" -I"$tree/examples/loadables" \
    -o "$d/bashdate.so" "$root/loadables/date.c"; then
  echo "compile failed" >&2
  exit 2
fi
pass=0
fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
run() {
  "$loader" --noprofile --norc -c \
    'enable -f "$1" bashdate; bashdate -d "$2" "+$3"' _ "$d/bashdate.so" "$1" "$2"
}
check() { # name when format want
  local name=$1 when=$2 fmt=$3 want=$4 got rc
  got=$(run "$when" "$fmt" 2>"$d/err"); rc=$?
  if [[ $rc == 0 && $got == "$want" && ! -s $d/err ]]; then
    ok "$name"
  else
    no "$name: rc=$rc got=[$got] want=[$want] err=[$(cat "$d/err")]"
  fi
}
export LC_ALL=C.UTF-8 TZ=UTC
check 'control %04Y|%_6Y' '2026-01-04' '%04Y|%_6Y' '2026|  2026'
check '%+4Y' '2026-01-04' '%+4Y' '2026'
check '%+6Y' '2026-01-04' '%+6Y' '+02026'
check '%+C' '2026-01-04' '%+C' '20'
check '%+Y' '2026-01-04' '%+Y' '2026'
check '%+5Y' '2026-01-04' '%+5Y' '+2026'
check '%+3C' '2026-01-04' '%+3C' '+20'
check '%+4y' '2026-01-04' '%+4y' '+026'
check '%+4d' '2026-01-04 03:05:06' '%+4d' '0004'
check '%+k' '2026-01-04 03:05:06' '%+k' '03'
check 'last flag is +' '2026-01-04' '%0_+6Y' '+02026'
check 'last flag is _' '2026-01-04' '%+0_6Y' '  2026'
check 'last flag is -' '2026-01-04' '%+-6Y' '2026'
check 'bare %+ stays literal' '2026-01-04' '%+' '%+'
check 'year 10000 %+Y' '10000-01-01' '%+Y' '+10000'
check 'year 10000 %+7Y' '10000-01-01' '%+7Y' '+010000'
check 'year 99 %+6Y' '0099-01-01' '%+6Y' '+00099'
echo "r87-a1-010: $pass passed, $fail failed"
(( fail == 0 ))
