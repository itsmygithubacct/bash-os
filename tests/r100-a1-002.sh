#!/bin/bash
# r100-a1-002: "now + 1 hour UTC", "now - 1 hour UTC" and
# "today + 1 hour UTC" are the reference instant plus or minus one hour,
# read in that zone. A fixed reference file is the base. GNU touch is
# the expected result.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t touch) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no touch builtin'; exit 0
fi
d=$(mktemp -d "${TMPDIR:-/tmp}/r100-a1-002.XXXXXX") || exit 1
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
  for s in 'now + 1 hour UTC' 'now - 1 hour UTC' 'today + 1 hour UTC'; do
    one "$zone" "$s"
  done
done
echo "r100-a1-002: $pass passed, $fail failed"
(( fail == 0 ))
