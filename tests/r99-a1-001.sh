#!/bin/bash
# r99-a1-001: an ordinal day of the week ("third friday", "3 friday")
# next to an explicit calendar date is ignored, as coreutils 9.7 does
# ("day (third Fri) ignored when explicit dates are given"). The day item
# was rewritten to "2 weeks next friday", so the weeks were still added
# after the day itself was dropped; a number before the day could also be
# read as an hour of the date ("2026-12-08 3 friday" was 03:00). Without a
# date the ordinal still counts weeks. Expected values are coreutils 9.7.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t date) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no date builtin'; exit 0
fi
D() { timeout 10 "$bash" --noprofile --norc -c 'date "$@"' date "$@" 2>&1; }

# The explicit date wins over the day item, its ordinal included.
for s in '2026-12-08 third friday' '2026-12-08 3 friday' '2026-12-08 fourth fri' \
         '2026-12-08 next friday' '2026-12-08 2 friday' '2026-12-08 13 friday' \
         '2026-12-08 twelfth sat' 'third friday 2026-12-08' '3 friday 2026-12-08' \
         'Dec 8 2026 third friday' '2026-12-08 third friday UTC'; do
  out=$(D -d "$s" '+%F %T'); rc=$?
  [[ $rc == 0 && $out == '2026-12-08 00:00:00' ]] && ok "$s" || no "$s: rc $rc -> $out"
done
# A time of day and the other relative items still apply.
want=(
  '2026-12-08 10:00 third friday|2026-12-08 10:00:00'
  '2026-12-08 third friday 10:00|2026-12-08 10:00:00'
  '2026-12-08T10:00:00Z third friday|2026-12-08 10:00:00'
  '2026-12-08 10:00 +0100 third friday|2026-12-08 09:00:00'
  '2026-12-08 third friday +1 day|2026-12-09 00:00:00'
  '2026-12-08 third friday 2 days ago|2026-12-06 00:00:00'
  'Dec 3 friday|2026-12-03 00:00:00'
)
for w in "${want[@]}"; do
  s=${w%%|*} e=${w#*|}
  [[ $s == 'Dec 3 friday' ]] && e="$(D -d now +%Y)${e#2026}"
  out=$(D -d "$s" '+%F %T'); rc=$?
  [[ $rc == 0 && $out == "$e" ]] && ok "$s" || no "$s: rc $rc -> $out (want $e)"
done
# Without a date: the Nth such day from today, at midnight.
for w in 'third friday|3' '3 friday|3' 'fourth fri|4' '13 friday|13' '2 friday|2'; do
  s=${w%%|*} n=${w#*|}
  out=$(D -d "$s" '+%a %H:%M:%S %s'); rc=$?
  today=$(D -d 'today 00:00' +%s)
  read -r a hms secs <<< "$out"
  days=$(( (secs - today) / 86400 ))
  [[ $rc == 0 && $a == Fri && $hms == 00:00:00 ]] && (( days > 7 * (n - 1) && days <= 7 * n )) \
    && ok "$s: Fri, $days days on" || no "$s: rc $rc -> $out ($days days)"
done
out=$(D -d 'third friday ago' +%F); rc=$?
[[ $rc == 1 && $out == "date: invalid date 'third friday ago'" ]] && ok 'third friday ago: invalid' \
  || no "third friday ago: rc $rc -> $out"

# "DAY N": a number after the day name is the time of day, not the day's
# ordinal; only "N DAY" is an ordinal (round-99 review H2).
fri=$(D -d friday +%F) sun=$(D -d sunday +%F) fri1=$(D -d 'friday +1 day' +%F)
want=(
  "friday 3|$fri 03:00:00" "sunday 12|$sun 12:00:00" "fri 9|$fri 09:00:00"
  "friday 1030|$fri 10:30:00" "friday 2026|$fri 20:26:00" "friday, 3|$fri 03:00:00"
  "friday 3 +1 day|$fri1 03:00:00" "friday 3 pm|$fri 15:00:00"
  "friday 2026-12-08 3|2026-12-08 03:00:00" "2026-12-08 friday 3|2026-12-08 03:00:00"
)
for w in "${want[@]}"; do
  s=${w%%|*} e=${w#*|}
  out=$(D -d "$s" '+%F %T'); rc=$?
  [[ $rc == 0 && $out == "$e" ]] && ok "$s" || no "$s: rc $rc -> $out (want $e)"
done
# "UNIT N" likewise: the number after a unit is the time of day, and the
# unit alone is one of it ("week 3" is a week on at 03:00, not 3 weeks).
# Expected dates come from the same unit without the number.
want=(
  'week 3|1 week|03:00:00' 'weeks 3|1 week|03:00:00' 'day 5|1 day|05:00:00'
  'month 2|1 month|02:00:00' 'year 10|1 year|10:00:00' 'fortnight 3|1 fortnight|03:00:00'
  'week 1030|1 week|10:30:00' 'week 3 pm|1 week|15:00:00' 'week 3 +1 day|8 days|03:00:00'
  'day 2026|1 day|20:26:00' 'day 5 week 2|36 days|02:00:00'
)
for w in "${want[@]}"; do
  IFS='|' read -r s r t <<< "$w"
  e="$(D -d "today $r" +%F) $t"
  out=$(D -d "$s" '+%F %T'); rc=$?
  [[ $rc == 0 && $out == "$e" ]] && ok "$s" || no "$s: rc $rc -> $out (want $e)"
done
# An hour or minute unit moves the time it follows.
for w in 'hour 4|05:00:00' 'minute 7|07:01:00' 'sec 9|09:00:01'; do
  s=${w%%|*} e="$(D -d today +%F) ${w#*|}"
  out=$(D -d "$s" '+%F %T'); rc=$?
  [[ $rc == 0 && $out == "$e" ]] && ok "$s" || no "$s: rc $rc -> $out (want $e)"
done
for w in '2026-12-08 day 3|2026-12-09 03:00:00' 'day 2026-12-08 3|2026-12-09 03:00:00'; do
  s=${w%%|*} e=${w#*|}
  out=$(D -d "$s" '+%F %T'); rc=$?
  [[ $rc == 0 && $out == "$e" ]] && ok "$s" || no "$s: rc $rc -> $out (want $e)"
done
for s in 'week 25' 'week third' 'week 3 ago'; do
  out=$(D -d "$s" +%F); rc=$?
  [[ $rc == 1 && $out == "date: invalid date '$s'" ]] && ok "$s: invalid" || no "$s: rc $rc -> $out"
done
# "N UNIT" stays an amount.
out=$(D -d '3 week' +%s); rc=$?
now=$(D -d now +%s)
(( rc == 0 && out - now >= 21 * 86400 - 5 && out - now <= 21 * 86400 + 5 )) && ok '3 week: 3 weeks' \
  || no "3 week: rc $rc -> $out"
# The --debug trace says the same: one week and a time of day.
err=$(timeout 10 "$bash" --noprofile --norc -c 'date "$@"' date --debug -d 'week 3' +%T 2>&1 >/dev/null)
[[ $err == *'parsed relative part: +7 day(s)'* && $err == *'parsed number part: 03:00:00'* &&
   $err == *"using specified time as starting value: '03:00:00'"* ]] && ok 'week 3: --debug trace' \
  || no "week 3 trace: $err"

# An ordinal so large the day of the month passes an int is invalid, as in
# GNU, and an ordinal word after the day name is no item (review H3).
for s in '400000000 friday' '999999999999 friday' '1234567890123 friday' 'friday third'; do
  out=$(D -d "$s" +%F); rc=$?
  [[ $rc == 1 && $out == "date: invalid date '$s'" ]] && ok "$s: invalid" || no "$s: rc $rc -> $out"
done
out=$(D -d '1000000 friday' '+%a %T'); rc=$?
[[ $rc == 0 && $out == 'Fri 00:00:00' ]] && ok '1000000 friday' || no "1000000 friday: rc $rc -> $out"

echo "r99-a1-001: $pass passed, $fail failed"
[[ $fail == 0 ]]
