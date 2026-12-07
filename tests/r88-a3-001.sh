#!/usr/bin/env bash
# r88-a3-001: a pattern ended by ';' or a newline is its own awk item.
# Its action is "print the record". A '{' after that terminator is the
# next item, not a guard on this pattern. A '{' with no terminator
# between it and the pattern is still that pattern's action.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r88-a3-001.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t awk) == builtin ]]'; then
  echo 'SKIP: no awk builtin'; exit 0
fi

# Run PROG on "a b" / "c d". stdout in $out, status in $rc, stderr in $d/err.
run() {
  out=$("$bash" --noprofile --norc -c 'PATH=; cd "$1" || exit 1; printf "a b\nc d\n" | awk "$2"' _ "$d" "$1" 2>"$d/err")
  rc=$?
}
expect() {
  local label=$1 want=$2 prog=$3
  run "$prog"
  if [[ $rc == 0 && "$out" == "$want" && ! -s $d/err ]]; then
    ok "$label"
  else
    no "$label rc=$rc"
    printf '    out [%s]\n    want [%s]\n    err [%s]\n' "$out" "$want" "$(cat "$d/err")"
  fi
}

x=$'x'
abxx=$'a b\nx\nx'
expect 'control: pattern and action are one item' "$x" 'NR==1 {print "x"}'
expect 'control: no space before the action' "$x" 'NR==1{print "x"}'
expect 'semicolon ends a pattern-only item' "$abxx" 'NR==1; {print "x"}'
expect 'newline ends a pattern-only item' "$abxx" $'NR==1\n{print "x"}'
expect 'regex pattern, semicolon, then a counter' $'a b\n2' '/a/; {n++} END{print n}'
expect 'pattern 1 after a field rebuild, then another item' $'a-b\nend\nc-d\nend' 'BEGIN{OFS="-"} {$1=$1}1; {print "end"}'
expect 'range and action on one line stay one item' $'x\nx' 'NR==1, NR==2 {print "x"}'
expect 'newline after a range ends that item' $'a b\nx\nc d\nx' $'NR==1, NR==2\n{print "x"}'
expect 'newline after a comma stays inside the range' $'x\nx' $'NR==1,\nNR==2 {print "x"}'
expect 'backslash-newline joins a pattern to its action' "$x" $'NR==1\\\n{print "x"}'
expect 'newline after || stays inside the pattern' $'x\nx' $'NR==1 ||\nNR==2 {print "x"}'
expect 'a pattern with no action prints the record' $'a b' 'NR==1'
expect 'two pattern-only items' $'a b\nc d' 'NR==1; NR==2'
expect 'a blank line still ends the pattern-only item' "$abxx" $'NR==1\n\n{print "x"}'
expect 'a comment does not attach the next line'\''s action' "$abxx" $'NR==1 # note\n{print "x"}'
expect 'BEGIN action on the same line is still BEGIN' $'B\na b' $'BEGIN {print "B"}\nNR==1'
expect 'a function, then a pattern-only item, then an action' $'a b\nF\nF' $'function f() { print "F" }\n/a/; { f() }'

echo "r88-a3-001: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
