#!/usr/bin/env bash
# tests/col-h-tabs-check.sh [BINARY]
#
# r86-a2-004: util-linux col -h / --tabs converts spaces to tabs (the
# same bytes as plain col). Help is -H / --help, so -h must not print
# a usage banner.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "col-h-tabs-check: missing binary $BX"; exit 1; }
GNU=/usr/bin/col
[[ -x $GNU ]] || { echo "col-h-tabs-check: SKIP (no host col)"; exit 0; }

d=$(mktemp -d "${TMPDIR:-/tmp}/col-h-tabs.XXXXXX")
trap 'rm -rf -- "$d"' EXIT
pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

t=$("$BX" --noprofile --norc -c 'PATH=; type -t col' 2>/dev/null) || t=
[[ $t == builtin ]] && ok "col is a builtin" || no "type -t col -> '$t'"

printf 'a\tb    c\n        eight\n' > "$d/sp.txt"
"$BX" --noprofile --norc -c 'PATH=; col -h' < "$d/sp.txt" > "$d/h" 2>"$d/he"
rc=$?
$GNU -h < "$d/sp.txt" > "$d/gnu"
[[ $rc == 0 && ! -s $d/he ]] && cmp -s "$d/h" "$d/gnu" \
  && ok "col -h matches util-linux and writes no usage" \
  || no "col -h rc=$rc stderr=$(cat "$d/he") got=$(od -An -tx1 "$d/h" | tr -s ' ')"

# Usage text is not filtered input.
if [[ -s $d/h ]] && ! grep -q '^Usage' "$d/h"; then
  ok "col -h stdout is not a usage banner"
else
  no "col -h stdout looks like usage"
fi

"$BX" --noprofile --norc -c 'PATH=; col' < "$d/sp.txt" > "$d/plain"
cmp -s "$d/h" "$d/plain" && ok "col -h matches plain col (tabs are the default)" \
  || no "col -h differs from plain col"

"$BX" --noprofile --norc -c 'PATH=; col --tabs' < "$d/sp.txt" > "$d/tabs" 2>"$d/te"
rc=$?
[[ $rc == 0 ]] && cmp -s "$d/tabs" "$d/gnu" && ok "col --tabs matches util-linux -h" \
  || no "col --tabs rc=$rc"

"$BX" --noprofile --norc -c 'PATH=; col -H' </dev/null > "$d/H" 2>"$d/He"
rc=$?
[[ $rc == 0 ]] && head -n 1 "$d/H" | grep -q '^Usage' \
  && ok "col -H prints usage" || no "col -H rc=$rc first=$(head -n 1 "$d/H")"

"$BX" --noprofile --norc -c 'PATH=; col --help' </dev/null > "$d/help"
rc=$?
[[ $rc == 0 ]] && head -n 1 "$d/help" | grep -q '^Usage' \
  && ok "col --help prints usage" || no "col --help rc=$rc first=$(head -n 1 "$d/help")"

echo "col-h-tabs-check: $pass passed, $fail failed"
exit $(( fail>0 ? 1 : 0 ))
