#!/usr/bin/env bash
# tests/async-utility-proctitle.sh [BINARY]
# r77-a3-003. A utility builtin a non-interactive shell starts in the
# background ("sleep T &" in a script) runs in a forked copy of the shell,
# whose argument area held the shell's line ("b -s" here, shorter than
# the command). The child now shows "sleep T" to /proc/PID/cmdline, this
# tree's ps -o args, pgrep -f, pkill -f and pidof, as the program would
# after exec; comm stays "sleep". The environment strings the line covers
# move to private copies first: later children and libc still read them.
# A line too long for the argument and environment areas leaves the
# shell's line, unless the kernel lets the child show a new block laid
# out as exec lays it out (r79-a3-005), which holds any line. Each run
# starts and stops only its own sleeps, with a value unique to the run.
# Nothing outside a private directory changes.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'async-utility-proctitle: missing %s\n' "$BX" >&2; exit 1; }
kind=$("$BX" --norc -c 'PATH=; type -t bashproctitle' 2>/dev/null)
[[ $kind == builtin ]] || { echo "async-utility-proctitle: SKIP (bashproctitle is not a builtin)"; exit 0; }
[[ -r /proc/self/stat ]] || { echo "async-utility-proctitle: SKIP (no /proc)"; exit 0; }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
t="77.$(( $$ % 89 + 10 ))3"

# The script, run as "b -s" with a small environment. It uses this tree's
# tools (an empty PATH keeps the builtins) and prints one line per check.
cat > "$d/script" <<'EOF'
PATH=
pause(){ read -r -t "$1" <> <(:) || true; }
sleep "$T" & p=$!
pause 0.3
printf 'self=%s\n' "$(tr '\0' '|' < /proc/$$/cmdline)"
printf 'cmdline=%s\n' "$(tr '\0' '|' < /proc/$p/cmdline)"
printf 'args=%s\n' "$(ps -o args= -p $p)"
printf 'comm=%s\n' "$(ps -o comm= -p $p)"
printf 'pgrep-f=%s\n' "$(pgrep -f "^sleep $T\$" | grep -cx $p)"
printf 'pidof=%s\n' "$(pidof sleep | tr ' ' '\n' | grep -cx $p)"
pkill -f "^sleep $T\$"; printf 'pkill=%s\n' "$?"
wait $p; printf 'wait=%s\n' "$?"
printenv FOO TZ & wait
date +%Z & wait
printf -v long '77.%0400d' 3
sleep "$long" & p=$!
pause 0.3
printf 'long=%s\n' "$(tr '\0' '|' < /proc/$p/cmdline)"
kill $p; wait $p
EOF
got=$(cd "$d" && env -i T="$t" FOO=bar TZ=Asia/Tokyo \
  "$BX" --norc -c 'exec -a b "$0" -s' "$BX" < "$d/script" 2>&1)
want="self=b|-s|
cmdline=sleep $t|
args=sleep $t
comm=sleep
pgrep-f=1
pidof=1
pkill=0
wait=143
bar
Asia/Tokyo
JST
long=b|-s|"
# With PR_SET_MM_MAP (r79-a3-005) the child gets a new block laid out as
# exec lays it out: separate strings, and room for the long line too.
mapped=${want/"cmdline=sleep $t|"/"cmdline=sleep|$t|"}
mapped=${mapped/"long=b|-s|"/"long=sleep|77.$(printf '%0400d' 3)|"}
if [[ $got == "$want" || $got == "$mapped" ]]; then
  echo "async-utility-proctitle: 1 passed, 0 failed"
else
  printf 'FAIL\nwant: %q\ngot:  %q\n' "$want" "$got"
  echo "async-utility-proctitle: 0 passed, 1 failed"
  exit 1
fi
