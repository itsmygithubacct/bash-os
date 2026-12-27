#!/usr/bin/env bash
# tests/jobs-after-commands.sh [BINARY]
# A job in the background that ends while a command waits for its own program
# is known to be done afterwards. The command keeps the shell's handler for
# ended children away meanwhile (common/child-wait.h); when it gave the signals
# back in the wrong order, the news was lost and the job stayed "Running".
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'jobs-after-commands: missing %s\n' "$BX" >&2; exit 1; }
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cd "$d" || exit 1
export BASHSV_DIR=$d/sv BASHSV_RUNDIR=$d/run BASHSV_LOGDIR=$d/log LC_ALL=C
mkdir -p sv/one run log
echo 0.6 > seconds
printf '#!%s\nread -t 0.6 < <(exec /bin/sleep 1)\nexit 0\n' "$BX" > sv/one/run
chmod +x sv/one/run
pass=0 failc=0
while IFS= read -r c; do
  # The kernel of a container may refuse a namespace.
  [[ $c != ns* ]] || "$BX" --norc -c "ns spawn user /bin/true" > /dev/null 2>&1 || { echo "jobs-after-commands: ns is not possible here"; continue; }
  got=$("$BX" --norc -c "/bin/sleep 0.2 & $c > out 2>&1 < /dev/null; echo \$?; jobs" 2>&1 | tr -s ' ')
  if [[ $got == $'0\n[1]+ Done /bin/sleep 0.2' ]]; then pass=$((pass + 1)); else
    failc=$((failc + 1)); printf 'FAIL %s: %q\n' "$c" "$got"; cat out; fi
done <<'E'
sv foreground one
ns spawn user /bin/sleep 0.6
nice /bin/sleep 0.6
env /bin/sleep 0.6
timeout 5 /bin/sleep 0.6
flock lock /bin/sleep 0.6
awk 'BEGIN { system("/bin/sleep 0.6") }'
find . -maxdepth 0 -exec /bin/sleep 0.6 \;
awk 'BEGIN { "/bin/sleep 0.6" | getline; print 1 | "cat" }'
xargs -a seconds /bin/sleep
E
printf 'jobs-after-commands: %d passed, %d failed\n' "$pass" "$failc"
((failc == 0))
