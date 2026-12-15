#!/usr/bin/env bash
# tests/sleep-check.sh [BINARY] — sleep builtin: interval suffix parsing
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash-sleep}")
[[ -x $BX ]] || { echo "sleep-check: missing binary $BX"; exit 1; }
pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

# r81-a3-014: junk after the unit suffix is an invalid interval, as in GNU
# sleep, and is reported before any waiting. A hang is a FAIL.
for a in 0.1ss 0.1s5 0.1mm 1d2 1m30 2m30ss m5s s 1.s5 0.1s.; do
  err=$(/usr/bin/timeout 3 "$BX" -c 'PATH=; sleep "$1"' _ "$a" 2>&1)
  rc=$?
  if [[ $rc == 1 && $err == *"invalid time interval"* ]]; then
    ok "sleep $a is rejected"
  else
    no "sleep $a rc=$rc err=[$err]"
  fi
done

# Valid forms still sleep and succeed, including the multi-unit extension.
for a in 0 0.01 0.01s .01s 0m 0h0.01s 0.005s0.005s 1e-2 "0 0s 0m"; do
  /usr/bin/timeout 3 "$BX" -c 'PATH=; sleep $1' _ "$a" 2>/dev/null
  rc=$?
  if [[ $rc == 0 ]]; then ok "sleep $a"; else no "sleep $a rc=$rc"; fi
done

# The multi-unit parts are added: 0.2s0.2s waits about 0.4 s.
start=$(date +%s%N)
"$BX" -c 'PATH=; sleep 0.2s0.2s'
elapsed=$(( ($(date +%s%N) - start) / 1000000 ))
if (( elapsed >= 380 && elapsed < 2000 )); then
  ok "sleep 0.2s0.2s waited ${elapsed}ms"
else
  no "sleep 0.2s0.2s waited ${elapsed}ms"
fi

echo "sleep-check: $pass passed, $fail failed"
exit $(( fail>0 ? 1 : 0 ))
