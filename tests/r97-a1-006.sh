#!/bin/bash
# r97-a1-006: pgrep/pkill -F with a missing, empty, non-numeric or
# non-regular pidfile says "pidfile not valid" and the Try line on stderr,
# status 1, as procps-ng 4.0.4 does; it used to fail silently.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r97-a1-006.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if [[ $("$bash" --noprofile --norc -c 'type -t pgrep' 2>/dev/null) != builtin ]]; then
  echo 'SKIP: no pgrep builtin'; exit 0
fi
cd "$d" || exit 1
: > empty; echo abc > alpha; printf '%sx\n' $$ > junk; echo 0 > zero; echo -5 > negative
mkdir dir; mkfifo fifo
printf '%s \n' $$ > spaced
for f in missing empty alpha junk zero negative dir fifo; do
  out=$(timeout 10 "$bash" --noprofile --norc -c 'pgrep -F "$1" 2>err; echo "rc=$?"; cat err' pgrep "$f")
  [[ $out == $'rc=1\npgrep: pidfile not valid\nTry `pgrep --help\' for more information.' ]] \
    && ok "-F $f: pidfile not valid" || no "-F $f: got [$out]"
done
out=$("$bash" --noprofile --norc -c 'pkill -F missing; echo "rc=$?"' 2>&1)
[[ $out == $'pkill: pidfile not valid\nTry `pkill --help\' for more information.\nrc=1' ]] \
  && ok 'pkill -F missing names pkill' || no "pkill: got [$out]"
out=$("$bash" --noprofile --norc -c 'pgrep -F spaced; echo "rc=$?"' 2>&1)
[[ $out == "$$"$'\nrc=0' ]] && ok 'a PID followed by blanks is valid' || no "spaced: got [$out]"
echo "r97-a1-006: $pass passed, $fail failed"
(( fail == 0 ))
