#!/bin/bash
# SPDX-License-Identifier: MIT
# pgrep and pkill --older with a word that is no number select nothing.
# procps takes it for 0, so that pkill ends every process of the user. This
# test only lists and never signals.
set -u
bash=$(readlink -f "${1:?built bash}")
pass=0 fail=0
for word in --help x 1x '' 99999999999999999999x; do
  out=$("$bash" --norc -c 'pgrep --older "$1" 2>&1; echo "rc=$?"' _ "$word" </dev/null)
  if [[ $out == "pgrep: not a number: $word"*rc=2 && $out != *$'\n'[0-9]* ]]; then
    pass=$((pass + 1))
  else
    echo "  FAIL  --older '$word': $out"; fail=$((fail + 1))
  fi
done
out=$("$bash" --norc -c 'pgrep --older 0 . | grep -c .')
((out > 0)) && pass=$((pass + 1)) || { echo "  FAIL  --older 0 lists nothing"; fail=$((fail + 1)); }
echo "pkill-older: $pass passed, $fail failed"
((fail == 0))
