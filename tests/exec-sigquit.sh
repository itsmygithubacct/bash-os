#!/usr/bin/env bash
# tests/exec-sigquit.sh [BINARY]
# r76-a3-006. SIGQUIT is left as an exec would leave it. As sh or dash a
# non-interactive shell does not ignore SIGQUIT itself (dash does not), so
# `sh -c 'kill -QUIT $$'` dies with status 131, and `trap - QUIT` returns it
# to the default. A builtin that a /bin shim runs in place of a program
# (BASHOS_SHIM_COMMAND=NAME=NAME; builtin NAME) drops the shell's own
# ignore, so `timeout -s QUIT` stops it. Bash keeps ignoring SIGQUIT itself,
# and a SIGQUIT ignored on entry stays ignored everywhere. Each process
# signals only itself or its own child. Core files are disabled. A private
# directory holds the links and shims. Nothing outside it is changed.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'exec-sigquit: missing %s\n' "$BX" >&2; exit 1; }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir -p "$d/bin" "$d/shim"
for n in sh dash bash; do ln -s "$BX" "$d/bin/$n"; done
# Shims shaped like bashy.box's _bash_shim: run the builtin as the program.
for n in sleep cat; do
  printf '#!%s\nBASHOS_SHIM_COMMAND=%s=%s\nbuiltin %s "$@"\n' "$BX" "$n" "$n" "$n" > "$d/shim/$n"
  chmod +x "$d/shim/$n"
done
ulimit -c 0

pass=0
failc=0
# check NAME WANT-STDOUT COMMAND... (stdout plus a final rc=N line)
check() {
  local name="$1" want="$2" got
  shift 2
  got=$( cd "$d" && PATH="$d/bin" "$@" 2>/dev/null; printf 'rc=%s\n' "$?" )
  if [[ $got == "$want" ]]; then
    pass=$((pass + 1))
  else
    failc=$((failc + 1))
    printf 'FAIL %s\nwant: %q\ngot:  %q\n' "$name" "$want" "$got"
  fi
}

quit='kill -QUIT $$; echo survived'
for name in sh dash; do
  check "$name dies from SIGQUIT" 'rc=131' "$d/bin/$name" -c "$quit"
  check "$name trap - QUIT is the default" $'caught\nrc=131' "$d/bin/$name" -c \
    "trap 'echo caught' QUIT; kill -QUIT \$\$; trap - QUIT; $quit"
  check "$name keeps an ignore from entry" $'survived\nrc=0' "$d/bin/bash" -c \
    "trap '' QUIT; $d/bin/$name -c '$quit'"
  check "$name keeps trap '' QUIT" $'survived\nrc=0' "$d/bin/$name" -c "trap '' QUIT; $quit"
done
check 'bash ignores SIGQUIT itself' $'survived\nrc=0' "$d/bin/bash" -c "$quit"
check 'bash --posix ignores SIGQUIT itself' $'survived\nrc=0' "$d/bin/bash" --posix -c "$quit"

# The SigIgn bit for SIGQUIT (signal 3) of the process that read
# /proc/self/status: 1 or 0.
sigign='while read -r k v; do [[ $k == SigIgn: ]] && echo $(( 0x$v >> 2 & 1 )); done; :'
check 'shim builtin drops the shell ignore' $'0\nrc=0' "$d/bin/bash" -c \
  "$d/shim/cat /proc/self/status | { $sigign; }"
check 'shim keeps an ignore from entry' $'1\nrc=0' "$d/bin/bash" -c \
  "trap '' QUIT; $d/shim/cat /proc/self/status | { $sigign; }"
check 'plain builtin in bash keeps the ignore' $'1\nrc=0' "$d/bin/bash" -c \
  "builtin cat /proc/self/status > st; { $sigign; } < st"
check 'timeout -s QUIT stops a shim builtin' 'rc=124' "$d/bin/bash" -c \
  "timeout -k 2 -s QUIT 0.3 $d/shim/sleep 5"

printf 'exec-sigquit: %s passed, %s failed\n' "$pass" "$failc"
[[ $failc == 0 ]]
