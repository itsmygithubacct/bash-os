#!/bin/bash
# A signal that ends the shell, while a command waits because the pipe it
# writes to is full: the command gives up and the trap on EXIT runs. The write
# had filled the pipe, so it returned a short count and not an error, and
# commands began it again and waited for ever.
#
# usage: tests/write-cut-short.sh [path-to-bash]
set -u
bash=$(realpath "${1:-out/bash}")
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
fails=0 cases=0

# 200,000 bytes are more than a pipe holds.
printf 'x%.0s' {1..99} > "$dir/line"
for ((i = 0; i < 2000; i++)); do cat "$dir/line"; echo; done > "$dir/text"
mkdir "$dir/many"; (cd "$dir/many" && for ((i = 0; i < 40; i++)); do mkdir "a-long-name-for-a-directory-$i"; (cd "a-long-name-for-a-directory-$i" && touch file-{1..60}); done)

check() {  # NAME COMMAND
  local pid i
  cases=$((cases + 1))
  mkfifo "$dir/pipe.$cases"
  "$bash" --norc --noprofile -c '
    exec 7<>"$1"; trap "echo trap >> \"\$4\"" EXIT
    cd "$2"; buf new -h h; buf load "$h" text
    echo ready > "$4"; eval "$3" >&7' x "$dir/pipe.$cases" "$dir" "$2" "$dir/out.$cases" 2>/dev/null &
  pid=$!
  for ((i = 0; i < 100; i++)); do [[ -s $dir/out.$cases ]] && break; sleep 0.05; done
  sleep 0.3; kill -TERM "$pid"
  for ((i = 0; i < 100; i++)); do [[ $(tail -n 1 "$dir/out.$cases") == trap ]] && break; sleep 0.05; done
  kill -KILL "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  if ((i < 100)); then echo "PASS $1"; else echo "FAIL $1: still waiting"; fails=$((fails + 1)); fi
}

check 'buf text' 'buf text "$h"'
check 'cat' 'cat text'
check 'ls -lR' 'ls -lR many many many many'
check 'du -a' 'du -a many many/../many text ./many .'
check 'base64' 'base64 text'
check 'xxd' 'xxd text'
echo "write-cut-short: $((cases - fails)) of $cases passed"
((fails == 0))
