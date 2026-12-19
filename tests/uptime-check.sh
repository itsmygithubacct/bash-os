#!/usr/bin/env bash
# tests/uptime-check.sh [BINARY] — uptime builtin against a proc fixture
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
B(){ "$BX" -c 'PATH=; "$@"' _ "$@"; }

t=$(B type -t uptime 2>/dev/null) || t=
[[ $t == builtin ]] && ok "uptime is a builtin with empty PATH" || no "type -t uptime -> '$t'"

mkdir "$d/proc"
# -s is the real time less the fixture's uptime, as in procps; the btime
# (2023-11-14) is a decoy that must not be used.
printf '90061.00 10.00\n' > "$d/proc/uptime"
printf 'cpu 0\nbtime 1700000000\n' > "$d/proc/stat"
printf '0.01 0.02 0.03 1/2 3\n' > "$d/proc/loadavg"

lo=$(( $(date +%s) - 90061 ))
got=$(BASHOS_PROC_ROOT=$d/proc "$BX" -c 'PATH=; uptime -s')
hi=$(( $(date +%s) - 90061 ))
at=$(date -d "$got" +%s 2>/dev/null) || at=0
(( at >= lo && at <= hi )) && ok "uptime -s is now less the fixture uptime: $got" \
  || no "uptime -s '$got' want $(date -d "@$lo" '+%Y-%m-%d %H:%M:%S')"

live=$(B uptime -s 2>/dev/null) || live=
[[ -n $live && $got != "$live" ]] \
  && ok "fixture -s is not the live boot time $live" \
  || no "could not discriminate fixture -s from live '$live'"

gotp=$(BASHOS_PROC_ROOT=$d/proc "$BX" -c 'PATH=; uptime -p')
[[ $gotp == 'up 1 day, 1 hour, 1 minute' ]] \
  && ok "uptime -p pretty from fixture 90061s" \
  || no "uptime -p '$gotp'"

# A unit counts only when the seconds left are longer than that unit.
# Exactly 60 seconds left is not a minute. A zero count is omitted,
# except leftover seconds under 60, which are "0 minutes".
checkp() {
  printf '%s 0\n' "$1" > "$d/proc/uptime"
  gotp=$(BASHOS_PROC_ROOT=$d/proc "$BX" -c 'PATH=; uptime -p')
  [[ $gotp == "$2" ]] && ok "uptime -p $1" || no "uptime -p $1 '$gotp' want '$2'"
}
checkp 60 'up '
checkp 60.1 'up 1 minute'
checkp 3600 'up 60 minutes'
checkp 3660 'up 1 hour'
checkp 86400 'up 24 hours, 0 minutes'
checkp 86460 'up 1 day'
checkp 172800 'up 2 days, 0 minutes'
checkp 604800 'up 7 days, 0 minutes'
checkp 691200 'up 1 week, 24 hours, 0 minutes'
checkp 691260 'up 1 week, 1 day'
checkp 694800 'up 1 week, 1 day, 60 minutes'
checkp 31536000 'up 52 weeks, 24 hours, 0 minutes'
checkp 31536001 'up 1 year, 0 minutes'
checkp 315360000 'up 10 years, 0 minutes'
checkp 315360001 'up 1 decade, 0 minutes'
checkp 630720000 'up 2 decades, 0 minutes'

BASHOS_PROC_ROOT=$d/proc "$BX" -c 'PATH=; uptime' >"$d/def" 2>"$d/def.err"; rc=$?
[[ $rc == 0 && -s $d/def ]] && grep -q 'load average:' "$d/def" \
  && ok "default uptime exits 0 with load average" \
  || no "default rc=$rc out=$(cat "$d/def") err=$(cat "$d/def.err")"

B uptime --help >"$d/help" 2>&1; rc=$?
[[ $rc == 0 && -s $d/help ]] && ok "--help exits 0 with usage" \
  || no "--help rc=$rc out=$(cat "$d/help")"

B uptime -V >"$d/ver" 2>"$d/ver.err"; rc=$?
[[ $rc == 0 && -s $d/ver ]] && ok "-V exits 0 with version text" \
  || no "-V rc=$rc out=$(cat "$d/ver") err=$(cat "$d/ver.err")"

B uptime extra >/dev/null 2>"$d/err"; rc=$?
[[ $rc != 0 && -s $d/err ]] && ok "extra operand fails with a diagnostic" \
  || no "extra operand rc=$rc err=$(cat "$d/err")"

mkdir "$d/empty"
BASHOS_PROC_ROOT=$d/empty "$BX" -c 'PATH=; uptime' >/dev/null 2>"$d/miss"; rc=$?
[[ $rc != 0 ]] && grep -q uptime "$d/miss" \
  && ok "missing proc/uptime fails with a diagnostic" \
  || no "missing uptime rc=$rc err=$(cat "$d/miss")"

if [[ -x /usr/bin/uptime ]]; then
  g=$(/usr/bin/uptime -s)
  b=$(B uptime -s)
  # Both work the boot time out as now minus the uptime, and each reads the
  # clock a moment after the other, so a second between the two answers is
  # this test's own race and not a difference in the builtin.
  gs=$(date -d "$g" +%s 2>/dev/null || true)
  bs=$(date -d "$b" +%s 2>/dev/null || true)
  if [[ -n $gs && -n $bs ]]; then
    delta=$(( gs > bs ? gs - bs : bs - gs ))
    (( delta <= 1 )) \
      && ok "live uptime -s is within a second of uptime(1): $g" \
      || no "live builtin '$b' gnu '$g'"
  else
    [[ $b == "$g" ]] && ok "live uptime -s matches uptime(1): $g" \
      || no "live builtin '$b' gnu '$g'"
  fi
else
  echo "  SKIP  GNU uptime -s comparison (no /usr/bin/uptime)"
fi

echo "uptime-check: $pass passed, $fail failed"
exit $(( fail>0 ? 1 : 0 ))
