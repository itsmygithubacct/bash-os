#!/bin/bash
# r99-a6-007: zstd stops with its own error code. Compressed input that is
# not the size --stream-size promised is "zstd: error 11 : Src size is
# incorrect", status 11, nothing published; a missing -D dictionary or
# --patch-from reference is error 31. The builtin printed "-: Src size is
# incorrect" (or the dictionary's open error) and exited 1.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a6-007.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable zstd 2>/dev/null; [[ $(type -t zstd) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no zstd builtin'; exit 0
fi
cd "$d" || exit 1
Z() { "$bash" --noprofile --norc -c 'PATH=; zstd "$@"' zstd "$@"; }
seq 100 > s100
if ! Z -q -c s100 > /dev/null 2>err; then echo "SKIP: $(head -1 err)"; exit 0; fi
e11='zstd: error 11 : Src size is incorrect '

Z -q --stream-size=5 < s100 > out 2>err; rc=$?
[[ $rc == 11 && $(cat err) == "$e11" ]] && ok "--stream-size below the input: error 11" || no "--stream-size=5: rc=$rc err=[$(cat err)]"
Z --stream-size=1000 < s100 > out 2>err; rc=$?
[[ $rc == 11 && $(cat err) == "$e11" ]] && ok "--stream-size above the input: error 11" || no "--stream-size=1000: rc=$rc err=[$(cat err)]"
Z -qq --stream-size=5 < s100 > out 2>err; rc=$?
[[ $rc == 11 && ! -s err ]] && ok "-qq: status 11, no message" || no "-qq: rc=$rc err=[$(cat err)]"
Z -q --stream-size=5 -o named.zst < s100 2>err; rc=$?
[[ $rc == 11 && ! -e named.zst && -z $(ls -A | grep '\.tmp\.') ]] && ok "-o: no output and no temporary left" || no "-o: rc=$rc files=[$(ls -A)]"
Z -q --stream-size=292 -c < s100 | cmp -s - <(Z -q -c s100) && ok "a matching --stream-size still compresses" || no "matching --stream-size"
# Several inputs concatenated into one -o file: a stdin operand keeps its
# --stream-size, as zstd does; a named regular file uses its own size.
printf abc | Z -q --stream-size=10 -f -o cat1.zst - s100 2>err; rc=$?
[[ $rc == 11 && $(cat err) == "$e11" ]] && ok "-o concatenation: stdin --stream-size mismatch is error 11" || no "concat stdin first: rc=$rc err=[$(cat err)]"
printf abc | Z -q --stream-size=10 -f -o cat2.zst s100 - 2>err; rc=$?
[[ $rc == 11 && $(cat err) == "$e11" && $(Z -dc cat2.zst 2>/dev/null) == "$(cat s100)" ]] && ok "-o concatenation: stops at the stdin mismatch after the file before it" || no "concat stdin last: rc=$rc err=[$(cat err)]"
printf abc | Z -q --stream-size=3 -f -o cat3.zst - s100 2>err; rc=$?
[[ $rc == 0 && ! -s err && $(Z -dc cat3.zst) == "abc$(cat s100)" ]] && ok "-o concatenation: a matching stdin --stream-size compresses" || no "concat matching: rc=$rc err=[$(cat err)]"

Z -q -c s100 > s100.zst
e31='zstd: error 31 : Stat failed on dictionary file nosuch: No such file or directory '
Z -d -D nosuch -o back s100.zst 2>err; rc=$?
[[ $rc == 31 && $(cat err) == "$e31" && ! -e back ]] && ok "-d -D missing dictionary: error 31" || no "-D: rc=$rc err=[$(cat err)]"
Z -c --patch-from=nosuch s100 > out 2>err; rc=$?
[[ $rc == 31 && $(cat err) == "$e31" && ! -s out ]] && ok "--patch-from missing reference: error 31" || no "--patch-from: rc=$rc err=[$(cat err)]"
echo "r99-a6-007: $pass passed, $fail failed"
exit $(( fail > 0 ))
