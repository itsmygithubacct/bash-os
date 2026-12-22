#!/bin/bash
# SPDX-License-Identifier: MIT
# r134-a6-003: a resource limit a program runs into ends that program, not
# the shell. A builtin that stands for a program runs in a child process
# while the shell has a file size, CPU time or memory limit.
# Usage: tests/utility-limits.sh BASH
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
d=$(mktemp -d "${TMPDIR:-/tmp}/utility-limits.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
cd "$d" || exit 1

# check LABEL WANT SCRIPT
check() {
  local got
  got=$(timeout 60 "$bash" --noprofile --norc -c "$3" 2>/dev/null </dev/null; echo "status $?")
  if [[ $got == "$2" ]]; then
    echo "  PASS  $1"; pass=$((pass + 1))
  else
    echo "  FAIL  $1: want [$2], got [$got]"; fail=$((fail + 1))
  fi
}

xfsz=$((128 + $(kill -l XFSZ)))
for command in 'seq 5000 >big' 'head -c 99999 /dev/zero >big' 'cat in >big' 'cp in big' 'truncate -s 99999 big' \
               'dd if=/dev/zero of=big bs=99999 count=1' 'sort in >big'; do
  seq 5000 > in; rm -f big
  check "$command" "$xfsz"$'\n''still here'$'\n''status 0' "ulimit -f 1; $command; echo \$?; echo still here"
done
check 'the EXIT trap runs' "$xfsz"$'\n''trap'$'\n''status 0' 'ulimit -f 1; trap "echo trap" EXIT; seq 5000 >big; echo $?'
check 'set -e ends the shell with the status' "status $xfsz" 'ulimit -f 1; set -e; seq 5000 >big; echo no'
check 'in a function' "f $xfsz"$'\n''status 0' 'ulimit -f 1; f() { seq 5000 >big; echo f $?; }; f'
check 'through an open descriptor' "$xfsz"$'\n''status 0' 'ulimit -f 1; exec 5>big; seq 5000 >&5; echo $?'
check 'last command in a substitution' "last $xfsz"$'\n''status 0' \
  'ulimit -f 1; x=$(cp in big); echo "last $?"'
check 'another command follows in the substitution' "middle $xfsz"$'\n''status 0' \
  'ulimit -f 1; x=$(cp in big; echo "$?"); echo "middle $x"'
check 'substitution with an EXIT trap' "trap $xfsz exit"$'\n''status 0' \
  'ulimit -f 1; x=$(trap "echo exit" EXIT; cp in big); echo "trap $? $x"'
check 'lsof sees a continuing substitution even without a limit' 'status 0' \
  'PATH=
   exec 7>held
   rows=$(echo "$BASHPID"; lsof -w -t held; echo done) || exit 1
   readarray -t p <<< "$rows"
   [[ ${#p[@]} == 4 && ${p[0]} != "$$" && ${p[3]} == done ]] || exit 1
   [[ ${p[1]} == "$$" && ${p[2]} == "${p[0]}" || ${p[2]} == "$$" && ${p[1]} == "${p[0]}" ]]'
check 'a final command in parentheses with a limit' 'status 0' \
  'PATH=; ulimit -f 1024; exec 7>held; (lsof -w -t held) >owners && [[ $(<owners) == "$$" ]]'
check 'small output is untouched' $'3\n1\n2\nstatus 0' 'ulimit -f 1; seq 3 | tail -1; x=$(seq 2); echo "$x"'
check 'variables set by a builtin stay' $'set\nstatus 0' 'ulimit -f 1; mktemp -v V -p . >/dev/null; echo "${V:+set}"'
check 'cd and shell builtins act on the shell' $'/\nstatus 0' 'ulimit -f 1; cd /; pwd'
check 'CPU time' $'137 or 152\nstatus 0' \
  'ulimit -t 1; seq 1 99999999999 >/dev/null; s=$?; [[ $s == 137 || $s == 152 ]] && echo 137 or 152'

echo "utility-limits: $pass passed, $fail failed"
((fail == 0))
