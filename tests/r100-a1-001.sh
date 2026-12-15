#!/bin/bash
# r100-a1-001: a relative phrase plus a zone uses the current instant.
# "now UTC" keeps the clock; it is not midnight in that zone. "now EST"
# reads that same clock as EST. The base is a fixed reference file so the
# result does not follow the host clock. Expected times are GNU touch.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t touch) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no touch builtin'; exit 0
fi
d=$(mktemp -d "${TMPDIR:-/tmp}/r100-a1-001.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
ref=$d/ref
exp=$d/exp
got=$d/got
touch -d @1704068100 "$ref" || exit 1
one() {
  local zone=$1 s=$2 erc grc es gs
  TZ=$zone /usr/bin/touch -r "$ref" -d "$s" "$exp" 2>"$d/eexp"; erc=$?
  TZ=$zone timeout 10 "$bash" --noprofile --norc -c 'touch "$@"' touch -r "$ref" -d "$s" "$got" 2>"$d/egot"; grc=$?
  if [[ $erc != 0 ]]; then
    [[ $grc != 0 ]] && ok "$zone invalid: $s" || no "$zone accepted: $s"
    return
  fi
  es=$(date -r "$exp" -u +%s)
  gs=$(date -r "$got" -u +%s 2>/dev/null || echo missing)
  [[ $grc == 0 && $gs == "$es" ]] && ok "$zone $s" || no "$zone $s: got $gs rc $grc want $es"
}
for zone in UTC Pacific/Pago_Pago; do
  for s in 'now UTC' 'now GMT' 'now Z' 'today UTC' 'yesterday UTC' \
           '1 hour ago UTC' '3 days ago UTC' 'now EST'; do
    one "$zone" "$s"
  done
done
one UTC 'noon UTC'
one UTC 'midnight UTC'
echo "r100-a1-001: $pass passed, $fail failed"
(( fail == 0 ))
