#!/usr/bin/env bash
# tests/program-wrappers.sh [BINARY]
# nice, env, ionice and the others that run one program become that program,
# as Debian's do: as a command of /bin and in the background the program has
# the process ID that the caller knows, and a signal for it reaches the
# program. In the shell itself the program is a child, and the shell goes on.
# Nothing outside a private directory is changed; each signal goes to a
# process that the test started.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'program-wrappers: missing %s\n' "$BX" >&2; exit 1; }
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir "$d/shim"
cd "$d" || exit 1
wrappers=(nice nohup 'chrt -o 0' 'ionice -c 3' 'taskset 1' 'stdbuf -oL' 'prlimit --core=0' env 'env -u A' 'setsid -w'
  'setarch -R' 'choom -n 0 --' 'setpriv --no-new-privs' 'flock -F lock')
allowed=()
for w in "${wrappers[@]}"; do
  n=${w%% *}
  printf '#!%s\nBASHOS_SHIM_COMMAND=%s=%s\nbuiltin %s "$@"\n' "$BX" "$n" "$n" "$n" > "shim/$n"
  chmod +x "shim/$n"
  # The kernel of a container may refuse one of them, also to Debian's.
  if "$BX" --norc -c "$w true" > /dev/null 2>&1 < /dev/null; then allowed+=("$w"); else echo "program-wrappers: $w is not possible here"; fi
done
pass=0 failc=0
check () {  # NAME WANT GOT
  if [[ $3 == "$2" ]]; then pass=$((pass + 1)); else
    failc=$((failc + 1)); printf 'FAIL %s\nwant: %q\ngot:  %q\n' "$1" "$2" "$3"; fi
}
# The program writes its ID and waits; TERM ends it, and it says so.
printf '%s\n' 'trap "echo ended >> $1; exit 7" TERM' 'echo $$ > "$1"' 'i=0; while [ $i -lt 100 ]; do sleep 0.05; i=$((i + 1)); done; echo lived >> "$1"' > program
script='w=$1 out=$2; [[ $3 == shim ]] && { PATH=$PWD/shim:$PATH; enable -n ${w%% *}; }
$w /bin/sh ./program "$out" < /dev/null > /dev/null 2>&1 & p=$!
for ((i = 0; i < 200; i++)); do [[ -s $out ]] && break; read -t 0.02 < never; done
kill $p; wait $p; r=$?; { read -r id; read -r how; } < "$out"; [[ $id == "$p" ]] && id=same || id="$id, not $p"; echo "$id $how $r"'
mkfifo never; exec 9<> never
run () { "$BX" --norc -c "$script" bash "$@" 2>&1; }
n=0
for w in "${allowed[@]}"; do for how in builtin shim; do n=$((n + 1)); run "$w" "out$n" "$how" > "got$n" & done; done
wait
n=0
for w in "${allowed[@]}"; do for how in builtin shim; do n=$((n + 1)); check "$w & kill \$! ($how)" 'same ended 7' "$(< "got$n")"; done; done
# In the shell itself the script goes on, with the status of the program.
for w in "${allowed[@]}"; do
  check "$w in the shell" $'3\nnext' "$("$BX" --norc -c "$w sh -c 'exit 3'; echo \$?; echo next" 2>/dev/null < /dev/null)"
  want=127; [[ $w == flock* ]] && want=69
  check "$w without its program" "$want"$'\nnext' "$("$BX" --norc -c "$w ./nothere; echo \$?; echo next" 2>/dev/null < /dev/null)"
done
# A program on PATH wins. Only when there is no file can a standalone
# builtin supply it. -R works even on kernels without utilization clamps.
mkdir bin
printf '%s\n' '#!/bin/sh' 'printf "file <%s>\n" "$1"' 'exit 7' > bin/id
chmod +x bin/id
mkdir denied
printf 'no\n' > denied/id
uid=$(id -u)
for w in 'setsid -w' 'chrt -o 0' 'ionice -c 3' 'taskset 1' 'uclampset -R' setpgid; do
  if ! "$BX" --norc -c "$w /bin/true" </dev/null >/dev/null 2>&1; then
    echo "program-wrappers: $w is not possible here"
    continue
  fi
  check "$w built-in id" "$uid"$'\n0' "$("$BX" --norc -c "PATH=; $w id -u; echo \$?" </dev/null 2>&1)"
  check "$w program before builtin" $'file <a b>\n7' "$("$BX" --norc -c "PATH=bin; $w id 'a b'; echo \$?" </dev/null 2>&1)"
  check "$w non-executable id" 126 "$("$BX" --norc -c "PATH=denied; $w id; echo \$?" </dev/null 2>/dev/null)"
  check "$w shell-only command" 127 "$("$BX" --norc -c "PATH=; $w cd /; echo \$?" </dev/null 2>/dev/null)"
done
# A single numeric argument can follow a program name as well as a PID.
check 'setpgid program with a number' $'1\n2\n3\n0' "$("$BX" --norc -c 'PATH=; setpgid seq 3; echo $?' </dev/null 2>&1)"
check 'setpgid explicit program' $'4\n0' "$("$BX" --norc -c 'PATH=; setpgid -- echo 4; echo $?' </dev/null 2>&1)"
printf 'program-wrappers: %d passed, %d failed\n' "$pass" "$failc"
((failc == 0 && pass > 0))
