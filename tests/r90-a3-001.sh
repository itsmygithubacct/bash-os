#!/usr/bin/env bash
# r90-a3-001: a lone ';' as the body of while, for, for-in, if, else or
# do is an empty statement. The statement after it runs once, after the
# loop or conditional, not as its body.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r90-a3-001.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t awk) == builtin ]]'; then
  echo 'SKIP: no awk builtin'; exit 0
fi
printf 'a\nb\n' > "$d/two"

# Run PROG on the one-line input "z". stdout in $out, status in $rc.
run() {
  out=$("$bash" --noprofile --norc -c 'PATH=; cd "$1" || exit 1; printf "z\n" | awk "$2"' _ "$d" "$1" 2>"$d/err")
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

expect 'control: while with an empty {} body' 'after 3' 'BEGIN{while (i++<2) {}; print "after", i}'
expect 'while (c) ;' 'after 3' 'BEGIN{while (i++<2); print "after", i}'
expect 'while (c) newline ;' 'after 3' $'BEGIN{while (i++<2)\n;\nprint "after", i}'
expect 'for (;c;) ;' 'after 2' 'BEGIN{for (;n<2;n++); print "after", n}'
expect 'for (k in a) ;' 'after' 'BEGIN{a[1];a[2]; for (k in a); print "after"}'
expect 'if (0) ;' 'after' 'BEGIN{if (0); print "after"}'
expect 'if (1) ;' 'after' 'BEGIN{if (1); print "after"}'
expect 'if (0) ; else stmt' 'else' 'BEGIN{if (0) ; else print "else"}'
expect 'if (1) stmt; else ;' 'after' 'BEGIN{if (1) x=1; else; print "after"}'
expect 'if (0) stmt; else ;' 'after' 'BEGIN{if (0) x=1; else; print "after"}'
expect 'do ; while (c)' 'after 3' 'BEGIN{do ; while (j++<2); print "after", j}'
expect 'search loop with an empty body' '3' '{$0="p q r s"; for (i = 1; i <= NF && $i != "r"; i++); print i}'
expect 'drain a file with an empty while body' '1 z' '{while ((getline l < "two") > 0); print NR, $0}'
expect 'control: if/else with statements' 'y' 'BEGIN{if (0) print "x"; else print "y"}'
expect 'control: nested if inside while' $'1\n2' 'BEGIN{while (i++<2) if (i) print i}'

echo "r90-a3-001: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
