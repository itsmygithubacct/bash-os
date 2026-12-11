#!/bin/bash
# r100-a1-004: an explicit date, a relative day or week, and a clock time
# land on that clock, including a space after the plus. GNU touch is the
# expected result. A zone written after the clock ("12:00:00 +1 day")
# stays a numeric zone and is not part of this check.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t touch) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no touch builtin'; exit 0
fi
d=$(mktemp -d "${TMPDIR:-/tmp}/r100-a1-004.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
ref=$d/ref
exp=$d/exp
got=$d/got
touch -d @1704068100 "$ref" || exit 1
one() {
  local zone=$1 s=$2 grc es gs
  TZ=$zone /usr/bin/touch -r "$ref" -d "$s" "$exp" || { no "$zone gnu touch failed: $s"; return; }
  TZ=$zone timeout 10 "$bash" --noprofile --norc -c 'touch "$@"' touch -r "$ref" -d "$s" "$got" 2>"$d/e"; grc=$?
  es=$(date -r "$exp" -u +%s)
  gs=$(date -r "$got" -u +%s 2>/dev/null || echo missing)
  [[ $grc == 0 && $gs == "$es" ]] && ok "$zone $s" || no "$zone $s: got $gs rc $grc want $es ($(tr '\n' ' ' <"$d/e"))"
}
for zone in UTC America/New_York; do
  for s in '2026-12-10 +1 day 12:00:00' '2026-12-10 +1 week 00:00:00' \
           '2026-12-10 +2 days 15:30:00' '2026-12-10 + 1 day 12:00:00'; do
    one "$zone" "$s"
  done
done
echo "r100-a1-004: $pass passed, $fail failed"
(( fail == 0 ))
