#!/bin/bash
# r80-a3-005: a zstd level above the maximum is lowered to it with a
# warning, as zstd(1) does: 19 without --ultra, 22 with it. The output is
# written and the status is 0; -q hides the warning. The completion
# summary follows it on stderr, as zstd prints it (r99-a6-015).
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r80-a3-005.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
Z() { "$bash" --noprofile --norc -c 'PATH=; zstd "$@"' _ "$@"; }

if ! "$bash" --noprofile --norc -c 'enable zstd 2>/dev/null; [[ $(type -t zstd) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no zstd builtin'; exit 0
fi
cd "$d" || exit 1
echo data > in
if ! Z -q -19 -o c19.zst in 2>err; then echo "SKIP: $(head -1 err)"; exit 0; fi

Z -25 -o c25.zst in 2>err; rc=$?
[[ $rc == 0 && $(Z -dc c25.zst) == data && $(head -1 err) == 'Warning : compression level higher than max, reduced to 19 ' && $(sed -n 2p err) == 'in   '*', c25.zst) ' ]] \
  && ok "-25 lowered to 19" || no "-25: rc=$rc err=[$(cat err)]"

Z -30 --ultra -o c30.zst in 2>err; rc=$?
[[ $rc == 0 && $(Z -dc c30.zst) == data && $(head -1 err) == 'Warning : compression level higher than max, reduced to 22 ' && $(sed -n 2p err) == 'in   '*', c30.zst) ' ]] \
  && ok "--ultra -30 lowered to 22" || no "--ultra -30: rc=$rc err=[$(cat err)]"

Z -q -4000000000 -c in 2>err | Z -dc > out; rc=${PIPESTATUS[0]}
[[ $rc == 0 && $(cat out) == data && ! -s err ]] && ok "-q, a huge level: no warning" || no "huge level: rc=$rc err=[$(cat err)]"

Z -21 -o c21.zst in 2>err; rc=$?
[[ $rc == 0 && $(cat err) == *'reduced to 19'* ]] && ok "-21 without --ultra lowered to 19" || no "-21: rc=$rc err=[$(cat err)]"

Z -22 --ultra -o c22.zst in 2>err; rc=$?
[[ $rc == 0 && $(cat err) != *Warning* ]] && ok "--ultra -22 accepted as is" || no "--ultra -22: rc=$rc err=[$(cat err)]"

echo "r80-a3-005: $pass passed, $fail failed"
(( fail == 0 ))
