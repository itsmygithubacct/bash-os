#!/bin/bash
# r97-a1-010: killall parses its options as psmisc 23.7 does with getopt
# permutation: an option word after a NAME is still an option, so
# `killall NAME -s 0` checks NAME and never takes "-s" or "0" as a name.
# Every word after "--" is a NAME, and a real signal still fails when any
# NAME matched nothing. Only children started here, under a unique
# per-run comm, are ever matched.
set -u
bash=$(readlink -f "${1:?built bash}")
d=$(mktemp -d /tmp/r97-a1-010.XXXXXX) || exit 1
kids=()
cleanup() { local p; for p in "${kids[@]}"; do kill -KILL "$p" 2>/dev/null; wait "$p" 2>/dev/null; done; rm -rf "$d"; }
trap cleanup EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t killall) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no killall builtin'; exit 0
fi
sleep_bin=$(type -P sleep) || { echo 'SKIP: no sleep'; exit 0; }
name=r97k$$; name=${name:0:15}
ln -s "$sleep_bin" "$d/$name"
cd "$d" || exit 1

# start: one fresh child named $name; its pid is $kid.
start() {
  "$d/$name" 60 & kid=$!; kids+=("$kid")
  local i; for ((i = 0; i < 50; i++)); do
    [[ $(cat "/proc/$kid/comm" 2>/dev/null) == "$name" ]] && return 0
    sleep 0.05
  done
  echo "FAIL: child comm is not $name"; exit 1
}
alive() { kill -0 "$kid" 2>/dev/null; }
gone() { local i; for ((i = 0; i < 40; i++)); do alive || return 0; sleep 0.05; done; return 1; }
ka() { "$bash" --noprofile --norc -c 'killall "$@"' killall "$@" >out 2>err; rc=$?; }

start
ka "$name" -s 0
[[ $rc == 0 && ! -s out && ! -s err ]] && alive \
  && ok 'NAME -s 0 checks NAME and signals nothing' \
  || no "NAME -s 0: rc=$rc err=$(<err) alive=$(alive && echo yes || echo no)"

ka "$name" --signal 0 -v
[[ $rc == 0 && $(<err) == "Killed $name($kid) with signal 0" ]] && alive \
  && ok 'NAME --signal 0 -v reports the signal-0 check' \
  || no "NAME --signal 0 -v: rc=$rc err=$(<err)"

ka "$name" -0
[[ $rc == 0 && ! -s err ]] && alive \
  && ok 'NAME -0 takes -0 as the signal' \
  || no "NAME -0: rc=$rc err=$(<err)"

ka "$name" -q r97-no-such-$$ -s 0
[[ $rc == 1 && ! -s err ]] && alive \
  && ok '-q and -s after NAMEs apply to every NAME' \
  || no "NAME -q ABSENT -s 0: rc=$rc err=$(<err)"

ka "$name" -u "$UID" -y 1h -s 0
[[ $rc == 0 && ! -s err ]] && alive \
  && ok '-u and -y after NAME are selectors, not names' \
  || no "NAME -u UID -y 1h -s 0: rc=$rc err=$(<err)"

ka "$name" -s
[[ $rc == 1 && $(<err) == Usage:* ]] && alive \
  && ok 'NAME -s without a signal is a usage error' \
  || no "NAME -s: rc=$rc err=$(<err)"

ka "$name" r97-no-such-$$
[[ $rc == 1 && $(<err) == "r97-no-such-$$: no process found" ]] && gone \
  && ok 'TERM to one found and one absent NAME exits 1' \
  || no "NAME ABSENT: rc=$rc err=$(<err)"

start
ka -- "$name" -s
[[ $rc == 1 && $(<err) == "-s: no process found" ]] && gone \
  && ok 'words after -- are NAMEs' \
  || no "-- NAME -s: rc=$rc err=$(<err)"

start
ka "$name"
[[ $rc == 0 && ! -s err ]] && gone \
  && ok 'plain NAME still sends TERM' \
  || no "NAME: rc=$rc err=$(<err)"

echo "r97-a1-010: $pass passed, $fail failed"
[[ $fail == 0 ]]
