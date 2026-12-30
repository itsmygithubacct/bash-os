#!/bin/bash
# SPDX-License-Identifier: MIT
# sv: of two orders the later one counts, also when nobody waits for the first
# (-w 0) and its process comes to its work only after the second is done. A small
# library makes that process late, each time; tests/sv-runit.py has the same
# orders without it.
#
# usage: sv-late-order.sh BASH     BASH: linked dynamically
set -u
shell=$(realpath "$1")
d=$(mktemp -d)
export BASHSV_DIR=$d/own BASHSV_RUNDIR=$d/run BASHSV_LOGDIR=$d/log
mkdir "$d"/{own,run,log}
trap '"$shell" --norc -c "sv shutdown" >/dev/null 2>&1; rm -rf "$d"' EXIT
cat >"$d/late.c" <<'C'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <unistd.h>
/* The first child after the file `late` was made takes it away and rests. */
pid_t fork (void)
{
  pid_t pid = ((pid_t (*) (void)) dlsym (RTLD_NEXT, "fork")) ();
  if (!pid && !unlink ("late")) usleep (1500000);
  return pid;
}
C
cc -shared -fPIC -o "$d/late.so" "$d/late.c" -ldl || exit 1
try() { # NAME WANTED FIRST SECOND: the state some time after the two orders
  local got
  mkdir "$d/$1" "$BASHSV_DIR/$1" && cd "$d/$1" || return
  printf '#!/bin/sh\nexec sleep 100\n' >"$BASHSV_DIR/$1/run"
  chmod 755 "$BASHSV_DIR/$1/run"
  got=$(LD_PRELOAD=$d/late.so "$shell" --norc -c '
    [[ $2 == *" start" ]] || sv start $1
    : >late; sv $2 $1; sv $3 $1; [[ -e late ]] && echo "the library has no effect"
    sleep 3; echo; sv status $1' - "$1" "$3" "$4" 2>&1)
  [[ $got != *'no effect'* && ${got##*$'\n'} == "$2: $1: "* ]] || echo "FAIL $3, $4: wanted $2, got ${got//$'\n'/ | }"
}
{
  try a down '-w 0 restart' '-w 6 stop' &
  try b down '-w 0 try-restart' '-w 6 stop' &
  try c down '-w 0 start' '-w 6 stop' &
  try d down '-w 0 force-restart' down &
  try e run '-w 0 stop' '-w 6 start' &
  try f run '-w 0 stop' up &
  wait
} >"$d/said"
cat "$d/said"
bad=$(grep -c ^FAIL "$d/said")
echo "sv-late-order: $((6 - bad)) passed, $bad failed"
exit $((bad > 0))
