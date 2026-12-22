#!/bin/bash
# r81-a3-001: zstd -0 selects the default level, 3, as zstd(1) and libzstd
# do: with or without --ultra the file is written, status 0, and the frame
# is the one -3 writes.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r81-a3-001.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
Z() { "$bash" --noprofile --norc -c 'PATH=; zstd "$@"' _ "$@"; }

if ! "$bash" --noprofile --norc -c 'enable zstd 2>/dev/null; [[ $(type -t zstd) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no zstd builtin'; exit 0
fi
cd "$d" || exit 1
seq 100 > in
if ! Z -q -3 -o c3.zst in 2>err; then echo "SKIP: $(head -1 err)"; exit 0; fi

Z -q -0 -o c0.zst in 2>err; rc=$?
[[ $rc == 0 && ! -s err && $(Z -dc c0.zst | wc -l) == 100 ]] && ok "-0 compresses" || no "-0: rc=$rc err=[$(cat err)]"
cmp -s c0.zst c3.zst && ok "-0 writes the -3 frame" || no "-0 and -3 frames differ"

Z -q --ultra -0 -o u0.zst in 2>err; rc=$?
[[ $rc == 0 && ! -s err ]] && cmp -s u0.zst c3.zst && ok "--ultra -0 is the default level" || no "--ultra -0: rc=$rc err=[$(cat err)]"

Z -0 -c in 2>err | Z -dc > out; rc=${PIPESTATUS[0]}
[[ $rc == 0 && ! -s err ]] && cmp -s out in && ok "-0 -c to a pipe, no warning" || no "-0 -c: rc=$rc err=[$(cat err)]"

# -0c is level 0 and -c. A letter that is not an option is still rejected.
/usr/bin/zstd -q -0x in >ref.out 2>ref.err; ref=$?
Z -q -0x in >out 2>err; rc=$?
[[ $ref == 1 && $rc == "$ref" && ! -s out && $(cat err) == 'Incorrect parameter: -x ' ]] \
  && cmp -s ref.out out && cmp -s ref.err err && [[ ! -e in.zst ]] \
  && ok "-0x still rejected" || no "-0x: rc=$rc err=[$(cat err)]"

echo "r81-a3-001: $pass passed, $fail failed"
(( fail == 0 ))
