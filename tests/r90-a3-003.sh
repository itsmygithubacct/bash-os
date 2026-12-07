#!/usr/bin/env bash
# r90-a3-003: `cmd | getline [var]` may be followed by a comparison, as in
# the classic `while (cmd | getline line > 0)`: it means
# `(cmd | getline line) > 0`. && and || may follow that comparison. In a
# print list the `>` after a parenthesised getline stays a comparison.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r90-a3-003.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t awk) == builtin ]]'; then
  echo 'SKIP: no awk builtin'; exit 0
fi

# Run PROG with no input. sh must be found for the getline commands.
run() {
  out=$("$bash" --noprofile --norc -c 'PATH=/bin:/usr/bin; cd "$1" || exit 1; awk "$2" </dev/null' _ "$d" "$1" 2>"$d/err")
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

expect 'control: (cmd | getline line) > 0' '2 y' 'BEGIN{ while (("echo x; echo y" | getline line) > 0) n++; print n, line }'
expect 'cmd | getline > 0' '2 y' 'BEGIN{ while ("echo x; echo y" | getline > 0) n++; print n, $0 }'
expect 'cmd | getline line > 0' '2 y' 'BEGIN{ while ("echo x; echo y" | getline line > 0) n++; print n, line }'
expect 'cmd | getline v >= 1' 'got x' 'BEGIN{ if ("echo x" | getline v >= 1) print "got", v }'
expect 'cmd | getline v == 0 at end of output' 'eof' 'BEGIN{ if ("exit 0" | getline v == 0) print "eof" }'
expect 'cmd | getline v != 1 in an assignment' '0 x' 'BEGIN{ r = "echo x" | getline v != 1; print r, v }'
expect 'comparison then &&' '1 y' 'BEGIN{ while ("echo x; echo y" | getline line > 0 && n < 1) n++; print n, line }'
expect 'comparison then ||' 'got x' 'BEGIN{ if ("echo x" | getline v > 0 || 0) print "got", v }'
expect 'inside print parentheses' '1' 'BEGIN{ print ("echo a" | getline v > 0) }'
expect 'control: plain cmd | getline' '6' 'BEGIN{ "echo 5" | getline; print $0 + 1 }'
expect 'control: print to a pipe' 'q' 'BEGIN{ print "echo q" | "sh" }'

echo "r90-a3-003: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
