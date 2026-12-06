#!/usr/bin/env bash
# tests/pipeline-utility-proctitle.sh [BINARY]
# r78-a3-004. A utility builtin run as a pipeline element in a
# non-interactive shell runs in a forked copy of the shell, as "sleep T &"
# does (tests/async-utility-proctitle.sh). Its child now shows the
# command's own line ("sleep T", "tail -n1") to /proc/PID/cmdline, ps -o
# args, pgrep -f and pkill -f, also inside "( ... | ... ) &", as the
# programs would after exec. A bash builtin such as read keeps the shell's
# line, and pgrep run as a pipeline element or in the background does not
# match itself. Each run starts and stops only its own processes, with
# values unique to the run. Nothing outside a private directory changes.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'pipeline-utility-proctitle: missing %s\n' "$BX" >&2; exit 1; }
kind=$("$BX" --norc -c 'PATH=; type -t bashproctitle' 2>/dev/null)
[[ $kind == builtin ]] || { echo "pipeline-utility-proctitle: SKIP (bashproctitle is not a builtin)"; exit 0; }
[[ -r /proc/self/stat ]] || { echo "pipeline-utility-proctitle: SKIP (no /proc)"; exit 0; }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
t="78.$(( $$ % 89 + 10 ))4"

# Run as "b -s" with a small environment; an empty PATH keeps the builtins.
cat > "$d/script" <<'EOF'
PATH=
pause(){ read -r -t "$1" <> <(:) || true; }
args_of(){ local p; for p in $(pgrep -P "$1"); do ps -o args= -p "$p"; done | sort | tr '\n' '|'; }
( sleep "$T" | tail -n1 ) 2>/dev/null & sub=$!
pause 0.3
printf 'children=%s\n' "$(args_of $sub)"
printf 'comms=%s\n' "$(for p in $(pgrep -P $sub); do ps -o comm= -p $p; done | sort | tr '\n' '|')"
printf 'pgrep-f=%s\n' "$(pgrep -c -f "^sleep $T\$")"
printf 'pgrep-f-tail=%s\n' "$(pgrep -c -f '^tail -n1$' -P $sub)"
printf 'pgrep-pipe-self=%s\n' "$(pgrep -f "sleep $T" | wc -l)"
pgrep -f "sleep $T" > pg.out & wait $!
printf 'pgrep-bg-self=%s\n' "$(wc -l < pg.out)"
pkill -f "^sleep $T\$"; printf 'pkill=%s\n' "$?"
pause 0.3; printf 'left=%s\n' "$(pgrep -c -P $sub)"
kill $(pgrep -P $sub) 2>/dev/null; wait $sub
( read -r -t 0.8 <> <(:) | sleep "0.${T/./}" ) & sub=$!
pause 0.3
printf 'builtin=%s\n' "$(args_of $sub)"
wait
printf 'self=%s\n' "$(tr '\0' '|' < /proc/$$/cmdline)"
EOF
got=$(cd "$d" && env -i T="$t" "$BX" --norc -c 'exec -a b "$0" -s' "$BX" < "$d/script" 2>&1)
want="children=sleep $t|tail -n1|
comms=sleep|tail|
pgrep-f=1
pgrep-f-tail=1
pgrep-pipe-self=1
pgrep-bg-self=1
pkill=0
left=0
builtin=b -s|sleep 0.${t/./}|
self=b|-s|"
if [[ $got == "$want" ]]; then
  echo "pipeline-utility-proctitle: 1 passed, 0 failed"
else
  printf 'FAIL\nwant: %q\ngot:  %q\n' "$want" "$got"
  echo "pipeline-utility-proctitle: 0 passed, 1 failed"
  exit 1
fi
