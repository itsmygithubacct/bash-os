#!/bin/bash
# r87-a1-009: a relative day that lands in a DST gap moves forward by the
# gap. Bash's mktime returns -1 for that civil time and does not set errno,
# which must not be printed as 1969-12-31. An absolute time in the gap stays
# invalid.
#
# Usage: tests/r87-a1-009.sh BASH_TREE
# BASH_TREE contains config.h, examples/loadables/loadables.h and
# lib/sh/mktime.c. CC selects the compiler. The image is musl, so a musl
# cross compiler should be static.
set -u
tree=$(readlink -f "${1:?bash tree with config.h and lib/sh/mktime.c}")
root=$(cd "$(dirname "$0")/.." && pwd)
src=$root/tests/r87-a1-009.c
cc=${CC:-cc}
case " $(${cc} -dumpmachine 2>/dev/null) " in
  *musl*) static=(-static) ;;
  *) static=() ;;
esac
for need in "$tree/config.h" "$tree/examples/loadables/loadables.h" "$tree/lib/sh/mktime.c" "$src"; do
  if [[ ! -f $need ]]; then
    echo "missing $need" >&2
    exit 2
  fi
done
d=$(mktemp -d /tmp/r87-a1-009.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
if ! "$cc" -O2 -Wall -Wno-comment -DHAVE_CONFIG_H -DSHELL \
    -I"$root/loadables/common" -I"$root/loadables" \
    -I"$tree" -I"$tree/include" -I"$tree/lib" -I"$tree/builtins" -I"$tree/examples/loadables" \
    "${static[@]}" -o "$d/gap" "$src" "$tree/lib/sh/mktime.c"; then
  echo "compile failed" >&2
  exit 2
fi
"$d/gap"
rc=$?
echo "r87-a1-009: compiler=$($cc -dumpmachine 2>/dev/null || echo "$cc") rc=$rc"
exit $rc
