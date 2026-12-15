#!/bin/bash
# r99-a6-017: zstd 1.5.7 reads only a regular file or a FIFO. A device such
# as /dev/null (with or without -f, -c, -d or -t) or a directory is skipped
# with "zstd: NAME is not a regular file -- ignored" (or "is a directory"),
# nothing is written, and the status is 1; the other operands still run.
# The builtin compressed /dev/null into an empty frame with status 0.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a6-017.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable zstd 2>/dev/null; [[ $(type -t zstd) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no zstd builtin'; exit 0
fi
cd "$d" || exit 1
Z() { "$bash" --noprofile --norc -c 'PATH=; zstd "$@"' zstd "$@"; }
ZC() { "$bash" --noprofile --norc -c 'PATH=; zstdcat "$@"' zstdcat "$@"; }
seq 10 > f
if ! Z -q -c f > f.zst 2>err; then echo "SKIP: $(head -1 err)"; exit 0; fi
dn='zstd: /dev/null is not a regular file -- ignored '
skip() {   # WANT-STDERR ARGS...
  local want=$1 rc; shift
  Z "$@" > out 2> err; rc=$?
  [[ $rc == 1 && $(cat err) == "$want" && ! -s out && ! -e o2 && ! -e null.zst ]] \
    && ok "zstd $*: skipped, status 1" || no "zstd $*: rc=$rc err=[$(cat err)] out=$(wc -c < out) files=[$(ls -A | tr '\n' ' ')]"
}
skip "$dn" -q -c /dev/null
skip "$dn" -qf -c /dev/null
skip "$dn" -q -o o2 /dev/null
skip "$dn" -dc /dev/null
skip "$dn" -d -o o2 /dev/null
skip "$dn" -t /dev/null
skip '' -qq -c /dev/null
mkdir dir
skip 'zstd: dir is a directory -- ignored ' -q dir

Z -q -c /dev/null f > out 2> err; rc=$?
[[ $rc == 1 && $(cat err) == "$dn" ]] && Z -dc out | cmp -s - f && ok "the other operands still run" || no "with others: rc=$rc err=[$(cat err)]"
ZC /dev/null f.zst > out 2> err; rc=$?
[[ $rc == 1 && $(cat err) == "$dn" ]] && cmp -s out f && ok "zstdcat skips /dev/null too" || no "zstdcat: rc=$rc err=[$(cat err)]"
Z -q -c <(cat f) > out 2> err; rc=$?
[[ $rc == 0 && ! -s err ]] && Z -dc out | cmp -s - f && ok "a process substitution (FIFO) is still read" || no "FIFO: rc=$rc err=[$(cat err)]"
echo "r99-a6-017: $pass passed, $fail failed"
exit $(( fail > 0 ))
