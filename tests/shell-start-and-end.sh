#!/usr/bin/env bash
# tests/shell-start-and-end.sh [BINARY]
# A command that a signal ends in the background is a program that the signal
# ended; a script without "#!" stays in the shell that started it; functions of
# sh that call themselves end with the message of Debian's dash, not a crash.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'shell-start-and-end: missing %s\n' "$BX" >&2; exit 1; }
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cd "$d" || exit 1
mkdir bin
for n in bash sh dash; do ln -s "$BX" "bin/$n"; done
export LC_ALL=C
ulimit -c 0
pass=0 failc=0
# check NAME WANT SHELL ARGS...: output and status
check() {
  local name=$1 want=$2 got
  shift 2
  got=$(timeout 60 "$@" 2>&1; echo "st $?")
  got=$(tr -s ' ' <<< "$got")
  if [[ $got == "$want" ]]; then pass=$((pass + 1)); else
    failc=$((failc + 1)); printf 'FAIL %s\n want %q\n got  %q\n' "$name" "$want" "$got"; fi
}
B=(bin/bash --norc -c)

for c in 'sleep 9' 'cat < fifo' 'tail -f /dev/null'; do
  rm -f fifo; mkfifo fifo; exec 7<> fifo
  check "broken pipe: $c" "[1]+ Broken pipe $c"$'\n141\nst 0' "${B[@]}" "$c & p=\$!; read -t 0.3 < <(exec sleep 1); kill -PIPE \$p; read -t 0.3 < <(exec sleep 1); jobs; wait \$p; echo \$?"
  exec 7>&-
done
check 'an exit status stays one' $'[1]+ Exit 141 ( exit 141 )\nst 0' "${B[@]}" '(exit 141) & read -t 0.3 < <(exec sleep 1); jobs'
check 'statuses of a pipeline' $'y\n141 0\nst 0' "${B[@]}" 'yes | cat | head -n 1; echo "${PIPESTATUS[1]} ${PIPESTATUS[2]}"'

printf '[[ a = a ]] && echo "works $0 $1"; echo "x\\ty"; echo {1,2}\n' > s; chmod +x s
for n in sh dash /bin/sh bash x; do
  check "script from bash as $n" $'works ./s w\nx\\ty\n1 2\nst 0' "${B[@]}" './s w' "$n"
done
check 'script from a script' $'works ./s w\nx\\ty\n1 2\nst 0' "${B[@]}" 'printf "./s w\n" > t; chmod +x t; ./t' sh
printf 'echo "x\\ty"; echo {1,2}\n' > u; chmod +x u
for n in bash sh; do
  check "script from sh as $n" $'x\ty\n{1,2}\nst 0' bin/sh -c './u' "$n"
  check "script from dash as $n" $'x\ty\n{1,2}\nst 0' bin/dash -c './u' "$n"
done

deep='Maximum function recursion depth (1000) reached'
check 'itself' "bin/sh: 1: $deep"$'\nst 2' bin/sh -c 'f() { f; }; f; echo no'
check 'as dash' "bin/dash: 1: $deep"$'\nst 2' bin/dash -c 'f() { f; echo no; }; f; echo no'
check 'two functions' "bin/sh: 1: $deep"$'\nst 2' bin/sh -c 'a() { b; }; b() { a; }; a; echo no'
check 'with eval' "bin/sh: 1: eval: $deep"$'\nst 2' bin/sh -c 'f() { eval f; }; f; echo no'
check 'in blocks' "bin/sh: 1: $deep"$'\nst 2' bin/sh -c 'f() { local a=1; if :; then for i in 1; do case a in a) while :; do { f "$@" x; }; done;; esac; done; fi; }; f; echo no'
check 'subshell' "bin/sh: 1: $deep"$'\n2\nst 0' bin/sh -c '(f() { f; }; f); echo $?'
check 'substitution' "bin/sh: 1: $deep"$'\n2\nst 0' bin/sh -c 'x=$(f() { f; }; f); echo $?'
check 'trap' "bin/sh: 1: $deep"$'\nbye\nst 2' bin/sh -c 'g() { echo bye; }; trap g EXIT; f() { f; }; f'
check 'a thousand' $'1000\nst 0' bin/sh -c 'n=0; f() { n=$((n+1)); [ $n -ge 1000 ] || f; }; f; echo $n'
check 'one more' "bin/sh: 1: $deep"$'\nst 2' bin/sh -c 'n=0; f() { n=$((n+1)); [ $n -ge 1001 ] || f; }; f; echo $n'
check 'one after the other' $'3000\nst 0' bin/sh -c 'n=0; f() { n=$((n+1)); }; while [ $n -lt 3000 ]; do f; done; echo $n'
echo '. ./self' > self
check 'a file that reads itself' $'bin/sh: 1: ./self: Too many open files\nst 2' bin/sh -c '. ./self; echo no'
check 'bash has no limit' $'1500\nst 0' "${B[@]}" 'n=0; f() { n=$((n+1)); [ $n -ge 1500 ] || f; }; f; echo $n'

printf 'shell-start-and-end: %d passed, %d failed\n' "$pass" "$failc"
[[ $failc == 0 ]]
