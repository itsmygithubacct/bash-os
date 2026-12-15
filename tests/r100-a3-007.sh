#!/bin/bash
# r100-a3-007: xargs with standard input closed exits 1 and reports
# Bad file descriptor. The command still runs unless -r is set.
# An empty pipe, and -a with stdin closed, stay successful.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r100-a3-007.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t xargs) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no xargs builtin'; exit 0
fi
cd "$d" || exit 1
"$bash" --noprofile --norc -c 'PATH=/bin:/usr/bin; xargs echo RAN' <&- >"$d/o" 2>"$d/e"
rc=$?
if [ "$rc" -eq 1 ] && grep -q 'Bad file descriptor' "$d/e" && grep -q RAN "$d/o"; then
  ok 'closed stdin exits 1 after the command'
else
  no "closed stdin (rc=$rc out=$(cat "$d/o") err=$(cat "$d/e"))"
fi
"$bash" --noprofile --norc -c 'PATH=/bin:/usr/bin; xargs -r echo RAN' <&- >"$d/o2" 2>"$d/e2"
rc=$?
if [ "$rc" -eq 1 ] && grep -q 'Bad file descriptor' "$d/e2" && ! grep -q RAN "$d/o2"; then
  ok 'closed stdin with -r does not run'
else
  no "closed stdin -r (rc=$rc out=$(cat "$d/o2") err=$(cat "$d/e2"))"
fi
printf '' | "$bash" --noprofile --norc -c 'PATH=/bin:/usr/bin; xargs echo EMPTY' >"$d/o3" 2>"$d/e3"
rc=$?
if [ "$rc" -eq 0 ] && grep -q EMPTY "$d/o3" && [ ! -s "$d/e3" ]; then
  ok 'empty pipe stays success'
else
  no "empty pipe (rc=$rc out=$(cat "$d/o3") err=$(cat "$d/e3"))"
fi
printf 'z\n' > args
"$bash" --noprofile --norc -c 'PATH=/bin:/usr/bin; xargs -a args echo KEEP' <&- >"$d/o4" 2>"$d/e4"
rc=$?
if [ "$rc" -eq 0 ] && grep -q 'KEEP z' "$d/o4" && [ ! -s "$d/e4" ]; then
  ok '-a ignores a closed stdin'
else
  no "-a closed stdin (rc=$rc out=$(cat "$d/o4") err=$(cat "$d/e4"))"
fi
echo "r100-a3-007: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
