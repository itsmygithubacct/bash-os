#!/bin/bash
# r99-a1-002: date --debug notes on stderr how the date string was read,
# as coreutils 9.7 does ("date: parsed date part: ...", the start values,
# adjustments, "date: final: ..." and the output format); stdout is the
# same as without --debug. --debug used to be accepted silently. The
# expected traces are coreutils 9.7's.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t date) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no date builtin'; exit 0
fi
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a1-002.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
D() { timeout 10 "$bash" --noprofile --norc -c 'date "$@"' date "$@" > "$d/out" 2> "$d/err"; }
same() {   # NAME EXPECTED-STDERR
  if [[ $(< "$d/err") == "$2" ]]; then ok "$1"
  else no "$1"; diff <(printf '%s\n' "$2") "$d/err" | sed 's/^/        /'; fi
}

D --debug -d '2026-12-08 10:00' +%F; rc=$?
[[ $rc == 0 && $(< "$d/out") == 2026-12-08 ]] && ok 'stdout unchanged' || no "rc $rc out $(< "$d/out")"
same 'date and time' "date: parsed date part: (Y-M-D) 2026-12-08
date: parsed time part: 10:00:00
date: input timezone: TZ=\"UTC\" environment value
date: using specified time as starting value: '10:00:00'
date: starting date/time: '(Y-M-D) 2026-12-08 10:00:00'
date: '(Y-M-D) 2026-12-08 10:00:00' = 1796724000 epoch-seconds
date: timezone: TZ=\"UTC\" environment value
date: final: 1796724000.000000000 (epoch-seconds)
date: final: (Y-M-D) 2026-12-08 10:00:00 (UTC)
date: final: (Y-M-D) 2026-12-08 10:00:00 (UTC+00)
date: output format: '%F'"

D --debug -d '2026-12-08 third friday' +%F
same 'day ignored next to a date (r99-a1-001)' "date: parsed date part: (Y-M-D) 2026-12-08
date: parsed day part: third Fri (day ordinal=3 number=5)
date: input timezone: TZ=\"UTC\" environment value
date: warning: using midnight as starting time: 00:00:00
date: warning: day (third Fri) ignored when explicit dates are given
date: starting date/time: '(Y-M-D) 2026-12-08 00:00:00'
date: '(Y-M-D) 2026-12-08 00:00:00' = 1796688000 epoch-seconds
date: timezone: TZ=\"UTC\" environment value
date: final: 1796688000.000000000 (epoch-seconds)
date: final: (Y-M-D) 2026-12-08 00:00:00 (UTC)
date: final: (Y-M-D) 2026-12-08 00:00:00 (UTC+00)
date: output format: '%F'"

D --debug -d '2026-12-08 +2 days 3 hours' +%F
same 'relative date and time adjustments' "date: parsed date part: (Y-M-D) 2026-12-08
date: parsed relative part: +2 day(s)
date: parsed relative part: +2 day(s) +3 hour(s)
date: input timezone: TZ=\"UTC\" environment value
date: warning: using midnight as starting time: 00:00:00
date: starting date/time: '(Y-M-D) 2026-12-08 00:00:00'
date: warning: when adding relative days, it is recommended to specify noon
date: after date adjustment (+0 years, +0 months, +2 days),
date:     new date/time = '(Y-M-D) 2026-12-10 00:00:00'
date: '(Y-M-D) 2026-12-10 00:00:00' = 1796860800 epoch-seconds
date: after time adjustment (+3 hours, +0 minutes, +0 seconds, +0 ns),
date:     new time = 1796871600 epoch-seconds
date: timezone: TZ=\"UTC\" environment value
date: final: 1796871600.000000000 (epoch-seconds)
date: final: (Y-M-D) 2026-12-10 03:00:00 (UTC)
date: final: (Y-M-D) 2026-12-10 03:00:00 (UTC+00)
date: output format: '%F'"

D --debug -u -d '2026-12-08T10:00:00+05:30' -R
same 'zone in the string, -u, -R' "date: parsed datetime part: (Y-M-D) 2026-12-08 10:00:00 UTC+05:30
date: input timezone: parsed date/time string (+05:30)
date: using specified time as starting value: '10:00:00'
date: starting date/time: '(Y-M-D) 2026-12-08 10:00:00 TZ=+05:30'
date: '(Y-M-D) 2026-12-08 10:00:00 TZ=+05:30' = 1796704200 epoch-seconds
date: timezone: Universal Time
date: final: 1796704200.000000000 (epoch-seconds)
date: final: (Y-M-D) 2026-12-08 04:30:00 (UTC)
date: final: (Y-M-D) 2026-12-08 04:30:00 (UTC+00)
date: output format: '%a, %d %b %Y %H:%M:%S %z'"

D --debug -d @-1.5 +%s.%N
same '@seconds' "date: parsed number of seconds part: number of seconds: -2
date: input timezone: '@timespec' - always UTC
date: timezone: TZ=\"UTC\" environment value
date: final: -2.500000000 (epoch-seconds)
date: final: (Y-M-D) 1969-12-31 23:59:58 (UTC)
date: final: (Y-M-D) 1969-12-31 23:59:58 (UTC+00)
date: output format: '%s.%N'"

D --debug -d 'garbage xx'; rc=$?
[[ $rc == 1 && ! -s $d/out ]] && ok 'invalid: rc 1' || no "invalid: rc $rc"
same 'invalid date' "date: error: unknown word 'GARBAGE'
date: error: parsing failed, stopped at ' xx'
date: invalid date 'garbage xx'"

D --debug +%Y
same 'no date string: the format only' "date: output format: '%Y'"
LC_ALL=C.UTF-8 D --debug +%Y
same 'UTF-8 locale quotes' "date: output format: "$'‘'"%Y"$'’'

printf '2026-12-08\n' > "$d/f"
D --debug -f "$d/f" +%F
[[ $(grep -c '^date: ' "$d/err") == 10 && $(tail -1 "$d/err") == "date: output format: '%F'" ]] \
  && ok '-f: a trace per line' || no "-f: $(< "$d/err")"

D -d '2026-12-08 10:00' +%F
[[ ! -s $d/err ]] && ok 'no notes without --debug' || no "notes without --debug: $(< "$d/err")"

# A number of 13 or more digits is no item: the trace ends, the string is
# invalid, and the notes stay short (round-99 review H1: the scanner did
# not move past it and wrote to stderr without end).
bounded_debug() {
  # A foreground pipeline waits for head to finish writing the trace.
  # A bare wait after a process substitution can return before that.
  local -a status
  timeout 5 "$bash" --noprofile --norc -c 'date "$@"' date --debug "$@" +%F \
    2>&1 > "$d/out" | head -c 65536 > "$d/err"
  status=("${PIPESTATUS[@]}")
  (( status[1] == 0 )) || return 125
  return "${status[0]}"
}

for s in 1234567890123 2026/1234567890123 2026/12/1234567890123 '+1234567890123 day' \
         '1234567890123 friday' 'TZ="UTC" 99999999999999' '2026-12-08T1234567890123:00' \
         '12/1234567890123/2026'; do
  bounded_debug -d "$s"; rc=$?
  [[ $rc == 1 && ! -s $d/out && $(wc -l < "$d/err") -lt 20 &&
     $(tail -1 "$d/err") == "date: invalid date '$s'" ]] \
    && ok "--debug $s: invalid, trace ends" || no "--debug $s: rc $rc, $(wc -c < "$d/err") bytes"
done
printf '1234567890123\n' > "$d/f"
bounded_debug -f "$d/f"; rc=$?
[[ $rc == 1 && ! -s $d/out && $(wc -l < "$d/err") -lt 20 &&
   $(tail -1 "$d/err") == "date: invalid date '1234567890123'" ]] \
  && ok '--debug -f: a long number ends' \
  || no "--debug -f long number: rc $rc, $(wc -c < "$d/err") bytes"

echo "r99-a1-002: $pass passed, $fail failed"
[[ $fail == 0 ]]
