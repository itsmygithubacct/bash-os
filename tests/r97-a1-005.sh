#!/bin/bash
# r97-a1-005: pgrep -L -F accepts a pidfile another holder has locked with
# flock(2) or fcntl(2), as procps-ng 4.0.4 checks both; an unlocked pidfile
# is "pidfile not valid", status 1.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r97-a1-005.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if [[ $("$bash" --noprofile --norc -c 'type -t pgrep' 2>/dev/null) != builtin ]]; then
  echo 'SKIP: no pgrep builtin'; exit 0
fi
cd "$d" || exit 1
echo $$ > app.pid
# A separate process holds the lock while the built shell runs pgrep.
locked() { # flock|lockf
  python3 -I - "$1" "$bash" <<'PY'
import fcntl, subprocess, sys
f = open("app.pid", "r+")
(fcntl.flock if sys.argv[1] == "flock" else fcntl.lockf)(f, fcntl.LOCK_EX)
r = subprocess.run([sys.argv[2], "--noprofile", "--norc", "-c",
                    'pgrep -L -F app.pid; echo "rc=$?"'],
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
sys.stdout.write(r.stdout)
PY
}
for k in flock lockf; do
  out=$(locked $k)
  [[ $out == "$$"$'\nrc=0' ]] && ok "-L with a $k lock held" || no "$k: got [$out]"
done
out=$("$bash" --noprofile --norc -c 'pgrep -L -F app.pid; echo "rc=$?"' 2>&1)
[[ $out == $'pgrep: pidfile not valid\nTry `pgrep --help\' for more information.\nrc=1' ]] \
  && ok '-L with no lock: pidfile not valid, status 1' || no "unlocked: got [$out]"
out=$("$bash" --noprofile --norc -c 'pgrep -F app.pid; echo "rc=$?"' 2>&1)
[[ $out == "$$"$'\nrc=0' ]] && ok '-F without -L needs no lock' || no "no -L: got [$out]"
echo "r97-a1-005: $pass passed, $fail failed"
(( fail == 0 ))
