#!/bin/bash
# r100-a3-001: patch --batch -R with no filename restores the file named
# by the --- header. Forward patch still updates that same file.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r100-a3-001.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t patch) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no patch builtin'; exit 0
fi
cd "$d" || exit 1
run() { "$bash" --noprofile --norc -c 'PATH=/bin:/usr/bin; '"$1"; }

printf 'hello\n' > old
printf 'hello\nworld\n' > new
diff -u old new > p || [ $? -eq 1 ] || { echo 'diff failed'; exit 1; }
run 'patch --batch -p0 < p >/dev/null'
printf 'hello\nworld\n' > exp_fwd
if cmp -s old exp_fwd && cmp -s new exp_fwd; then
  # new was already hello\nworld\n; old must have gained the line.
  printf 'hello\nworld\n' > exp_new
  if cmp -s old exp_fwd && cmp -s new exp_new; then ok 'forward patches ---'; else no 'forward patches ---'; fi
else
  no 'forward patches ---'
fi
run 'patch --batch -R -p0 < p >log 2>&1'
rrc=$?
printf 'hello\n' > exp_old
printf 'hello\nworld\n' > exp_new
if [ "$rrc" -eq 0 ] && cmp -s old exp_old && cmp -s new exp_new && grep -q 'patching file old' log; then
  ok 'reverse restores ---'
else
  no "reverse restores --- (rc=$rrc log=$(tr '\n' ' ' < log))"
fi
echo "r100-a3-001: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
