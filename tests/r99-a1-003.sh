#!/bin/bash
# r99-a1-003: date takes one output format. Two of -R, -I[FMT],
# --iso-8601[=FMT], --rfc-3339=FMT and +FORMAT (the same one twice
# included) are "date: multiple output formats specified", status 1,
# nothing on stdout, as coreutils 9.7. The last option used to win
# silently, and "-R +%s" was misreported as an extra operand. Two
# operands are still an extra operand, and a bad timespec is still
# reported as such.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t date) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no date builtin'; exit 0
fi
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a1-003.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
D() { timeout 10 "$bash" --noprofile --norc -c 'date "$@"' date "$@" > "$d/out" 2> "$d/err"; }

for a in '-R +%s' '+%s -R' '-I -R' '-R -I' '--rfc-3339=date -R' '-R -R' '-I -I' \
         '-Idate -Iseconds' '-RI' '-R -- +%s' '--rfc-email --iso-8601' \
         '--rfc-3339=ns --rfc-3339=ns' '-Ins +%F' '-R --iso-8601=hours --bogus'; do
  D -d 2026-12-08 $a; rc=$?
  [[ $rc == 1 && ! -s $d/out && $(< "$d/err") == 'date: multiple output formats specified' ]] \
    && ok "$a" || no "$a: rc $rc out '$(< "$d/out")' err '$(< "$d/err")'"
done
# One format still works, -u is not a format.
for w in '-R|Tue, 08 Dec 2026 00:00:00 +0000' '-Ru|Tue, 08 Dec 2026 00:00:00 +0000' \
         '-uR|Tue, 08 Dec 2026 00:00:00 +0000' '-I|2026-12-08' '+%F|2026-12-08' \
         '--rfc-3339=seconds|2026-12-08 00:00:00+00:00' '-- +%s|1796688000'; do
  a=${w%%|*} e=${w#*|}
  D -d 2026-12-08 $a; rc=$?
  [[ $rc == 0 && $(< "$d/out") == "$e" && ! -s $d/err ]] && ok "$a" || no "$a: rc $rc out '$(< "$d/out")'"
done
# Two operands are an extra operand before they are two formats.
D -d 2026-12-08 -R +%s +%F; rc=$?
[[ $rc == 1 && $(head -1 "$d/err") == "date: extra operand '+%F'" ]] && ok '-R +%s +%F: extra operand' \
  || no "-R +%s +%F: rc $rc err '$(< "$d/err")'"
# A bad timespec is reported as such.
D -d 2026-12-08 -R --rfc-3339=bad; rc=$?
[[ $rc == 1 && $(< "$d/err") != *'multiple output formats'* ]] && ok '-R --rfc-3339=bad: bad timespec' \
  || no "-R --rfc-3339=bad: rc $rc err '$(< "$d/err")'"

echo "r99-a1-003: $pass passed, $fail failed"
[[ $fail == 0 ]]
