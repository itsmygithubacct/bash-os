#!/bin/bash
# r100-a1-003: "friday UTC" is midnight UTC on the Friday of the local
# calendar. The reference instant is 2024-01-01 00:15:00 UTC, which is
# still Sunday 2023-12-31 in Pacific/Pago_Pago, so the UTC and local
# dates differ. GNU touch is the expected result.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t touch) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no touch builtin'; exit 0
fi
d=$(mktemp -d "${TMPDIR:-/tmp}/r100-a1-003.XXXXXX") || exit 1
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
  [[ $grc == 0 && $gs == "$es" ]] && ok "$zone $s" || no "$zone $s: got $gs rc $grc want $es"
}
for zone in UTC Pacific/Pago_Pago; do
  one "$zone" 'friday UTC'
  one "$zone" 'last friday UTC'
done
echo "r100-a1-003: $pass passed, $fail failed"
(( fail == 0 ))
