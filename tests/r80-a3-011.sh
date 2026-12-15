#!/bin/bash
# r80-a3-011: gzip reads a pipe given by path (/dev/stdin, <(...)) blocking,
# so data that is not there yet is waited for instead of failing with
# EAGAIN. A FIFO without a writer is still refused without waiting.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r80-a3-011.XXXXXX) || exit 1
trap 'sleep 0.7; rm -rf "$d"' EXIT   # late producers finish first
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
G() { "$bash" --noprofile --norc -c 'PATH=; gzip "$@"' _ "$@"; }

if [[ $("$bash" --noprofile --norc -c 'type -t gzip' 2>/dev/null) != builtin ]]; then
  echo 'SKIP: no gzip builtin'; exit 0
fi
cd "$d" || exit 1
seq 1000 > big
G -c big > big.gz

out=$(G -dc <(sleep 0.5; cat big.gz) 2>&1 | tail -1)
[[ $out == 1000 ]] && ok "-dc of a late <(...)" || no "-dc <(...): [$out]"

out=$({ sleep 0.5; cat big.gz; } | G -dc /dev/stdin 2>&1 | tail -1)
[[ $out == 1000 ]] && ok "-dc /dev/stdin with a late writer" || no "-dc /dev/stdin: [$out]"

G -c <(sleep 0.5; cat big) > late.gz 2>err; rc=$?
[[ $rc == 0 && ! -s err && $(G -dc late.gz | tail -1) == 1000 ]] && ok "-c of a late <(...)" || no "-c <(...): rc=$rc [$(cat err)]"

G -t <(sleep 0.5; cat big.gz) 2>err; rc=$?
[[ $rc == 0 && ! -s err ]] && ok "-t of a late <(...)" || no "-t <(...): rc=$rc [$(cat err)]"

out=$(G -dcf <(sleep 0.5; echo plain) 2>&1)
[[ $out == plain ]] && ok "-dcf passes a late plain pipe through" || no "-dcf: [$out]"

mkfifo ff
out=$(timeout 10 "$bash" --noprofile --norc -c 'PATH=; gzip ff' 2>&1); rc=$?
[[ $rc == 2 && $out == *'not a directory or a regular file'* && ! -e ff.gz ]] \
  && ok "a FIFO without a writer is refused at once" || no "FIFO: rc=$rc [$out]"

echo "r80-a3-011: $pass passed, $fail failed"
(( fail == 0 ))
