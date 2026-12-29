#!/bin/bash
# A signal that ends the shell, while a command waits because the pipe it
# writes to is full, or because nothing comes from the one it reads: the command
# gives up and the trap on EXIT runs. A write that has filled the pipe returns a
# short count and not an error, and commands began it again and waited for ever;
# commands of bash-os's own did the same with a read that a signal interrupts.
#
# usage: tests/signal-while-waiting.sh [path-to-bash]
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
  sleep 0.3
  if [[ $(tail -n 1 "$dir/out.$cases") != ready ]]; then
    echo "FAIL $1: did not wait"; fails=$((fails + 1)); wait "$pid"; return
  fi
  kill -TERM "$pid"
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
check 'tail -n +1' 'tail -n +1 text'
# The pipe has this shell as its writer, so there is no end to read.
check 'bashjson reads' 'bashjson type . <&7'
check 'crypto reads' "crypto aes-gcm -e -k $(printf '01%.0s' {1..32}) -n $(printf '02%.0s' {1..12}) <&7"
check 'wg reads' 'wg pubkey <&7'
check 'utf8 reads' 'utf8 length-fd 7'
check 'iconv reads' 'iconv -f latin1 <&7'
check 'cat reads' 'cat <&7'
check 'tail -n +1 reads' 'tail -n +1 <&7'
check 'tail reads' 'tail <&7'
check 'sort reads' 'sort <&7'
echo "signal-while-waiting: $((cases - fails)) of $cases passed"
((fails == 0))
