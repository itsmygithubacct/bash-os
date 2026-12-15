#!/usr/bin/env bash
# r98-a4-001: in a sub()/gsub() replacement, backslashes are special only
# before an &. "\\\\" (the string \\) inserts two backslashes in mawk and gawk,
# so gsub(/\\/, "\\\\") doubles every backslash. A run of N backslashes before
# & gives N/2 backslashes, then & (N odd) or the match (N even). gawk differs
# from mawk only for 4 or more backslashes before another character.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t awk) == builtin ]]'; then
  echo 'SKIP: no awk builtin'; exit 0
fi

# expect LABEL DIALECT WANT INPUT REPL: sub(/ /, REPL) with REPL from ENVIRON,
# so the replacement string reaches sub() exactly as written here.
expect() {
  local label=$1 dialect=$2 want=$3 input=$4 repl=$5 out rc err
  err=$(mktemp "${TMPDIR:-/tmp}/r98-a4-001.XXXXXX") || exit 1
  out=$(printf '%s\n' "$input" | R=$repl BASHOS_AWK_DIALECT=$dialect \
    "$bash" --noprofile --norc -c 'PATH=; awk "{gsub(/ /, ENVIRON[\"R\"]); print}"' 2>"$err")
  rc=$?
  if [[ $rc == 0 && "$out" == "$want" && ! -s $err ]]; then
    ok "$label"
  else
    no "$label rc=$rc"
    printf '    out [%s]\n    want [%s]\n    err [%s]\n' "$out" "$want" "$(cat "$err")"
  fi
  rm -f "$err"
}

for d in mawk gawk; do
  expect "$d: \\\\ inserts two backslashes" $d 'a\\b' 'a b' '\\'
  expect "$d: \\\\\\ inserts three" $d 'a\\\b' 'a b' '\\\'
  expect "$d: \\\\q keeps both" $d 'a\\qb' 'a b' '\\q'
  expect "$d: \\& is a literal &" $d 'a&b' 'a b' '\&'
  expect "$d: \\\\& is a backslash then the match" $d 'a\ b' 'a b' '\\&'
  expect "$d: \\\\\\& is a backslash then &" $d 'a\&b' 'a b' '\\\&'
  expect "$d: \\\\\\\\& is two backslashes then the match" $d 'a\\ b' 'a b' '\\\\&'
  expect "$d: backslash pair after &" $d 'a \\b' 'a b' '&\\'
done
expect 'mawk: four backslashes stay four' mawk 'a\\\\b' 'a b' '\\\\'
expect 'gawk: four backslashes give two' gawk 'a\\b' 'a b' '\\\\'
expect 'gawk: six backslashes give four' gawk 'a\\\\b' 'a b' '\\\\\\'

# The program literal form and the escaping idiom from the report.
out=$(printf '%s\n' 'C:\temp\new' | "$bash" --noprofile --norc -c 'PATH=; awk "$1"' _ \
  '{gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); printf "{\"v\": \"%s\"}\n", $0}')
if [[ $out == '{"v": "C:\\temp\\new"}' ]]; then ok 'gsub(/\\/, "\\\\") doubles backslashes'
else no "gsub(/\\/, \"\\\\\\\\\") doubles backslashes: [$out]"; fi

echo "r98-a4-001: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
