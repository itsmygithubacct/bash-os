#!/bin/bash
# r99-a1-007: in threads mode (-H) top's summary line counts threads and says
# "Threads:", as procps-ng 4.0.4 does; without -H it still says "Tasks:".
# Usage: tests/r99-a1-007.sh BASH
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if [[ $("$bash" --noprofile --norc -c 'type -t top' 2>/dev/null) != builtin ]]; then
  echo 'SKIP: no top builtin'; exit 0
fi
# Line 2 of one batch frame for the shell's own process.
L2() { timeout 10 "$bash" --noprofile --norc -c 'builtin top -b -n 1 "$@" -p $$ | sed -n 2p' top "$@" </dev/null; }
re=': +[0-9]+ total, +[0-9]+ running, +[0-9]+ sleeping, +[0-9]+ stopped, +[0-9]+ zombie$'
got=$(L2); [[ $got =~ ^Tasks$re ]] && ok 'no -H: Tasks:' || no "no -H: [$got]"
got=$(L2 -H); [[ $got =~ ^Threads$re ]] && ok '-H: Threads:' || no "-H: [$got]"
got=$(L2 --threads-show); [[ $got =~ ^Threads$re ]] && ok '--threads-show: Threads:' || no "--threads-show: [$got]"
echo "r99-a1-007: $pass passed, $fail failed"
(( fail == 0 ))
