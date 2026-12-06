#!/bin/bash
# r82-a3-001: compressing, zstd --long[=N] matches over a 2^N window and
# --zstd=wlog=N,... sets libzstd's advanced parameters, so a repeat 3 MB
# back (outside the default window at -3) is found; --zstd=wlog wins over
# --long's window, --long allows the --ultra levels, and bad values get
# zstd(1)'s messages and statuses.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r82-a3-001.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
Z() { "$bash" --noprofile --norc -c 'PATH=; zstd "$@"' _ "$@"; }

if ! "$bash" --noprofile --norc -c 'enable zstd 2>/dev/null; [[ $(type -t zstd) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no zstd builtin'; exit 0
fi
cd "$d" || exit 1
printf 'x' > probe; if ! Z -q probe 2>err; then echo "SKIP: $(head -1 err)"; exit 0; fi

head -c 3000000 /dev/urandom > r && cat r r > rr && rm r
size() { local s; s=$(wc -c < "$1" 2>/dev/null); echo "${s// /}"; }
squeeze() {  # NAME LIMIT small|large OPTION...
  local n=$1 lim=$2 want=$3 rc s; shift 3
  Z -q -3 "$@" -o "$n.zst" rr 2>err; rc=$?; s=$(size "$n.zst")
  if [[ $want == small ]]; then (( rc == 0 && s < lim )); else (( rc == 0 && s > lim )); fi &&
    Z -dc --long=27 "$n.zst" 2>/dev/null | cmp -s - rr && [[ ! -s err ]] &&
    ok "$n: $* -> $s bytes" || no "$n: $*: rc=$rc size=$s err=[$(cat err)]"
}
squeeze control 5000000 large
squeeze long-27 4000000 small --long=27
squeeze long 4000000 small --long
squeeze wlog 4000000 small --zstd=wlog=23
squeeze params 4000000 small --zstd=windowLog=23,clog=20,strat=5
squeeze wlog-over-long 5000000 large --long=27 --zstd=wlog=20
squeeze long-over-wlog 5000000 large --zstd=wlog=20 --long=27
squeeze wlog-0 5000000 large --zstd=wlog=

# --long allows -20..-22 without a warning, as zstd.
seq 1000 > in
Z --long -22 -c in 2>err | Z -dc | cmp -s - in && [[ ! -s err ]] && ok "--long -22: no warning" || no "--long -22: err=[$(cat err)]"

bad() {  # RC MESSAGE OPTION...
  local want=$1 msg=$2 rc; shift 2
  Z -q "$@" -c in > out 2>err; rc=$?
  [[ $rc == "$want" && ! -s out && $(cat err) == "$msg" ]] && ok "$* -> $want" || no "$*: rc=$rc err=[$(cat err)]"
}
e11='zstd: error 11 : Parameter is out of bound '
bad 11 "$e11" --long=9
bad 11 "$e11" --long=40
bad 11 "$e11" --zstd=wlog=40
bad 11 "$e11" --zstd=strat=10
bad 11 "$e11" --zstd=tlen=999999
bad 1 'Incorrect parameter: --zstd=nope=1 ' --zstd=nope=1
bad 1 'Incorrect parameter: --zstd= ' --zstd=
bad 1 'Incorrect parameter: --zstd=wlog=20, ' --zstd=wlog=20,
bad 1 'Incorrect parameter: --zstd=wlog=x ' --zstd=wlog=x
bad 1 'error: numeric value overflows 32-bit unsigned int ' --zstd=wlog=4294967296
Z -q -c in > in.zst; Z -dc --long=42 in.zst > out 2>err; rc=$?
[[ $rc == 11 && $(cat err) == "$e11" ]] && ok "-d --long=42: error 11" || no "-d --long=42: rc=$rc err=[$(cat err)]"

echo "r82-a3-001: $pass passed, $fail failed"
(( fail == 0 ))
