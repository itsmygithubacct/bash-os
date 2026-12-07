#!/usr/bin/env bash
# r91-a3-004: in a sub()/gsub() replacement, a backslash before a character
# other than "&" or "\" is a literal backslash (POSIX): gsub("/", "\\/")
# turns /usr/bin into \/usr\/bin. \& (a literal &) and \\& (a backslash,
# then the match) keep their meaning.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t awk) == builtin ]]'; then
  echo 'SKIP: no awk builtin'; exit 0
fi

# expect LABEL WANT INPUT PROG
expect() {
  local label=$1 want=$2 input=$3 prog=$4 out rc err
  err=$(mktemp /tmp/r91-a3-004.XXXXXX) || exit 1
  out=$(printf '%s\n' "$input" | "$bash" --noprofile --norc -c 'PATH=; awk "$1"' _ "$prog" 2>"$err")
  rc=$?
  if [[ $rc == 0 && "$out" == "$want" && ! -s $err ]]; then
    ok "$label"
  else
    no "$label rc=$rc"
    printf '    out [%s]\n    want [%s]\n    err [%s]\n' "$out" "$want" "$(cat "$err")"
  fi
  rm -f "$err"
}

expect 'control: \\\\& is a backslash then the match' 'a\.b\*c' 'a.b*c' '{gsub(/[.*]/, "\\\\&"); print}'
expect 'control: \\& is a literal &' 'f&&' 'foo' '{gsub(/o/, "\\&"); print}'
expect 'gsub("/", "\\/") escapes slashes' '\/usr\/local\/bin' '/usr/local/bin' '{gsub("/", "\\/"); print}'
expect 'gsub(/\./, "\\.")' 'a\.b' 'a.b' '{gsub(/\./, "\\."); print}'
expect 'sub(/:/, "\\:")' 'C\:/x' 'C:/x' '{sub(/:/, "\\:"); print}'
expect 'backslash inside the replacement' 'ax\yc' 'abc' '{gsub(/b/, "x\\y"); print}'
expect 'trailing backslash' 'ax\c' 'abc' '{gsub(/b/, "x\\"); print}'
expect 'replacement from a variable' 'a\/b' 'a/b' '{r = "\\/"; gsub("/", r); print}'
expect 'literal backslash around &' '\qb\q' 'b' '{sub(/b/, "\\q&\\q"); print}'
expect 'backslash before an escaped &' '[\&]' 'b' '{gsub(/b/, "[\\\\\\&]"); print}'

echo "r91-a3-004: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
