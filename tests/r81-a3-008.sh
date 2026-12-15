#!/bin/bash
# r81-a3-008: zstd -d -MLIMIT / --memory=LIMIT / --memlimit=LIMIT refuse a
# frame whose window is above LIMIT with zstd(1)'s three-line message and
# status 1; a limit that covers the window decodes; --long=N sets the limit
# to 2^N; a limit below 1 KiB is zstd's error 11.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r81-a3-008.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
Z() { "$bash" --noprofile --norc -c 'PATH=; zstd "$@"' _ "$@"; }

if ! "$bash" --noprofile --norc -c 'enable zstd 2>/dev/null; [[ $(type -t zstd) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no zstd builtin'; exit 0
fi
cd "$d" || exit 1
# A frame that declares a 128 MiB window (descriptor 0x88) and holds one
# raw block, "hello", as zstd --long=27 writes for a pipe.
printf '\x28\xb5\x2f\xfd\x00\x88\x29\x00\x00hello' > l27.zst
if ! [[ $(Z -dc l27.zst 2>err) == hello ]]; then echo "SKIP: $(head -1 err)"; exit 0; fi

msg=$'l27.zst : Decoding error (36) : Frame requires too much memory for decoding \n'
msg+=$'l27.zst : Window size larger than maximum : 134217728 > 1048576 \n'
msg+='l27.zst : Use --long=27 or --memory=128MB '
for opt in --memory=1MB -M1MB -M1M --memlimit=1MB '--memory 1MB' -M1024KiB --long=20; do
  Z -dc $opt l27.zst > out 2>err; rc=$?
  [[ $rc == 1 && ! -s out && $(cat err) == "$msg" ]] && ok "$opt refuses a 128 MiB window" || no "$opt: rc=$rc err=[$(cat err)]"
done
Z -t -M1MB l27.zst 2>err; rc=$?
[[ $rc == 1 && $(cat err) == *'Window size larger than maximum'* ]] && ok "-t honours -M" || no "-t -M1MB: rc=$rc"
Z -dc -M1MB < l27.zst 2>err >/dev/null
[[ $(head -1 err) == '/*stdin*\ : Decoding error (36) : Frame requires too much memory for decoding ' ]] && ok "stdin is named as zstd names it" || no "stdin: [$(head -1 err)]"
for opt in -M256MB -M128MB --memory=134217728 --long=27 -M; do
  [[ $(Z -dc $opt l27.zst 2>err) == hello && ! -s err ]] && ok "$opt decodes" || no "$opt: err=[$(cat err)]"
done
[[ $(Z -dc --memory=1MB --long=30 l27.zst 2>/dev/null) == '' ]] && ok "--memory wins over --long" || no "--memory with --long decoded"
Z -dc -M1023 l27.zst 2>err >/dev/null; rc=$?
[[ $rc == 11 && $(cat err) == 'zstd: error 11 : Parameter is out of bound ' ]] && ok "-M1023: error 11" || no "-M1023: rc=$rc err=[$(cat err)]"
Z -dc -M5000M l27.zst 2>err >/dev/null; rc=$?
[[ $rc == 1 && $(cat err) == 'error: numeric value overflows 32-bit unsigned int ' ]] && ok "-M5000M overflows" || no "-M5000M: rc=$rc err=[$(cat err)]"
Z -dc --memory=1GB l27.zst 2>err >/dev/null; rc=$?
[[ $rc == 1 && $(cat err) == 'error: only numeric values with optional suffixes K, KB, KiB, M, MB, MiB are allowed ' ]] && ok "--memory=1GB: bad suffix" || no "--memory=1GB: rc=$rc err=[$(cat err)]"
# Compression ignores the decoder limit.
seq 100 > in
Z -q -M1KB -c in | Z -dc > back && cmp -s in back && ok "-M does not limit compression" || no "-M with compression"

echo "r81-a3-008: $pass passed, $fail failed"
(( fail == 0 ))
