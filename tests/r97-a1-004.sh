#!/bin/bash
# r97-a1-004: every top argument error is status 1 (EXIT_FAILURE), as
# procps-ng 4.0.4 exits; it used to be the builtin usage status 2.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if [[ $("$bash" --noprofile --norc -c 'type -t top' 2>/dev/null) != builtin ]]; then
  echo 'SKIP: no top builtin'; exit 0
fi
T() { timeout 10 "$bash" --noprofile --norc -c 'top "$@" >/dev/null 2>&1; echo "rc=$?"' top "$@"; }
check() { local label=$1 want=$2; shift 2; local got; got=$(T "$@")
  [[ $got == "$want" ]] && ok "$label" || no "$label: got [$got] want [$want]"; }
check '-u unknown user' rc=1 -b -n 1 -u nosuchuser_r97
check '-n 0' rc=1 -b -n 0
check '-d -1' rc=1 -b -n 1 -d -1
check '-p abc' rc=1 -b -n 1 -p abc
check '-w 0' rc=1 -b -n 1 -w 0
check '-n without a value' rc=1 -b -n
check 'unknown short option' rc=1 -b -n 1 -Z
check 'unexpected operand' rc=1 -b -n 1 operand
check '-o unknown field (unchanged)' rc=1 -b -n 1 -o BOGUS
check 'valid run' rc=0 -b -n 1 -p $$
echo "r97-a1-004: $pass passed, $fail failed"
(( fail == 0 ))
