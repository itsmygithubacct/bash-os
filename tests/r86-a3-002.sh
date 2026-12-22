#!/bin/bash
# r86-a3-002: a compression level may be followed by more short options
# in the same word (-19c, -3qc, -9kf, -9T2c), as zstd 1.5 does. -c19 still
# works. A letter that is not an option after the number is still an error.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r86-a3-002.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
Z() { "$bash" --noprofile --norc -c 'PATH=; zstd "$@"' _ "$@"; }

if ! "$bash" --noprofile --norc -c 'enable zstd 2>/dev/null; [[ $(type -t zstd) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no zstd builtin'; exit 0
fi
cd "$d" || exit 1
for i in $(seq 4000); do printf 'hello hello hello line %s\n' "$i"; done > h
if ! Z -q -3 -c h > c3.zst 2>err; then echo "SKIP: $(head -1 err)"; exit 0; fi
Z -q -19 -c h > c19.zst 2>err || { echo "SKIP: $(head -1 err)"; exit 0; }
[[ $(wc -c < c19.zst) -lt $(wc -c < c3.zst) ]] && ok "level 19 is smaller than level 3" || no "level 19 is not smaller ($(wc -c < c19.zst) vs $(wc -c < c3.zst))"

round() {  # NAME ARGS...  — stdout frame matches the separate level, and decodes
  local n=$1 level=$2 rc
  shift 2
  Z "$@" h > out.zst 2>err; rc=$?
  Z -dc out.zst 2>/dev/null | cmp -s - h && [[ $rc == 0 && ! -s err ]] && cmp -s out.zst "c${level}.zst" \
    && ok "$n" || no "$n: rc=$rc err=[$(cat err)] bytes=$(wc -c < out.zst 2>/dev/null)"
}
round "-19c" 19 -19c
round "-3qc" 3 -3qc
# -9 is not one of the saved frames. Compare with an explicit -9 -c.
Z -q -9 -c h > c9.zst
Z -q -9T2c h > out.zst 2>err; rc=$?
Z -dc out.zst | cmp -s - h && [[ $rc == 0 && ! -s err ]] && cmp -s out.zst c9.zst \
  && ok "-9T2c matches -9 -c" || no "-9T2c: rc=$rc err=[$(cat err)]"
Z -q -19T0c h > out.zst 2>err; rc=$?
[[ $rc == 0 && ! -s err ]] && cmp -s out.zst c19.zst && ok "-19T0c matches -19 -c" || no "-19T0c: rc=$rc err=[$(cat err)]"
Z -q -c19 h > out.zst 2>err; rc=$?
[[ $rc == 0 && ! -s err ]] && cmp -s out.zst c19.zst && ok "-c19 still matches -19 -c" || no "-c19: rc=$rc err=[$(cat err)]"
Z -q -0c h > out.zst 2>err; rc=$?
[[ $rc == 0 && ! -s err ]] && cmp -s out.zst c3.zst && ok "-0c is the default level" || no "-0c: rc=$rc err=[$(cat err)]"

rm -f h.zst
Z -9kf h >stdout 2>err; rc=$?
[[ $rc == 0 && -f h && -f h.zst && ! -s stdout ]] && Z -dc h.zst | cmp -s - h && cmp -s h.zst c9.zst \
  && ok "-9kf writes h.zst and keeps h" || no "-9kf: rc=$rc err=[$(cat err)] files=$(ls h h.zst 2>/dev/null)"

printf 'hello\n' > plain
Z -q -19 -c plain > plain.zst
o=$(Z -1dc plain.zst 2>err); rc=$?
[[ $rc == 0 && $o == hello && ! -s err ]] && ok "-1dc decompresses" || no "-1dc: rc=$rc out=[$o] err=[$(cat err)]"
Z -1d plain >out 2>err; rc=$?
[[ $rc != 0 && $(cat err) != *'compression level'* && ! -s out ]] && ok "-1d on a plain file is not a level error" || no "-1d plain: rc=$rc err=[$(cat err)]"

Z -22c h > out.zst 2>err; rc=$?
[[ $rc == 0 && $(cat err) == 'Warning : compression level higher than max, reduced to 19 ' ]] && cmp -s out.zst c19.zst \
  && ok "-22c lowered to 19 with a warning" || no "-22c: rc=$rc err=[$(cat err)]"

ln -s h link
rm -f link.zst
Z -q -9kf link 2>err; rc=$?
[[ $rc == 0 && -L link && -f link.zst && ! -s err ]] && Z -dc link.zst | cmp -s - h \
  && ok "-9kf follows a symlink" || no "-9kf symlink: rc=$rc err=[$(cat err)]"

cp h.zst before.zst || exit 1
/usr/bin/zstd -q -0x h >ref.out 2>ref.err; ref=$?
Z -q -0x h >out 2>err; rc=$?
[[ $ref == 1 && $rc == "$ref" && ! -s out && $(cat err) == 'Incorrect parameter: -x ' ]] \
  && cmp -s ref.out out && cmp -s ref.err err && cmp -s h.zst before.zst \
  && ok "-0x still rejected" || no "-0x: rc=$rc err=[$(cat err)]"

echo "r86-a3-002: $pass passed, $fail failed"
(( fail == 0 ))
