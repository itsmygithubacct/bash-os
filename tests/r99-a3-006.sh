#!/bin/bash
# r99-a3-006: a trapped signal sent to the shell while a builtin that stands
# in for a program waits in read(2) made it fail with "Interrupted system
# call" (sort, uniq, tr, paste, cksum, wc) or drop its input with status 0
# (tail, xargs, hexdump). The program is a separate process that never sees
# the signal; the trap runs once the command is done. SIGINT still
# interrupts the builtin, and the read builtin still runs a trap while it
# waits. Each shell signals only itself. Timing only decides whether the
# signal lands during the read: a late signal makes a case pass trivially,
# never fail.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a3-006.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
SH() { "$bash" --noprofile --norc -c "PATH=; $1" sh "${@:2}"; }
cd "$d" || exit 1

# CMD WANT: the shell traps USR1 and signals itself after 0.3 s; CMD's
# input arrives after 1.5 s. CMD prints WANT, exits 0, says nothing on
# stderr, and the trap runs once.
check() {
  local cmd=$1 want=$2 name=${1%% *} got rc
  if ! SH '[[ $(type -t "$1") == builtin ]]' "$name" 2>/dev/null; then
    ok "$name: skipped, not a builtin here"; return
  fi
  got=$(SH 'trap "echo TRAP >> t" USR1; p=$$
            { sleep 0.3; kill -USR1 $p; } &
            '"$cmd"' < <(sleep 1.5; echo z) 2> e; echo "rc=$?"; wait' | tr '\n' '|')
  rc=$?
  [[ $rc == 0 && $got == "$want|rc=0|" && ! -s e && $(cat t 2>/dev/null) == TRAP ]] \
    && ok "trap USR1 during $cmd" \
    || no "trap USR1 during $cmd: got '$got', stderr '$(head -n1 e)', trap '$(cat t 2>/dev/null)'"
  rm -f e t
}
check 'sort' z
check 'uniq' z
check 'tr z y' y
check 'paste -' z
check 'cksum' '2164743594 2'
check 'wc -l' 1
check 'tail -n 1' z
check 'xargs echo' z
check 'hexdump -C' '00000000  7a 0a                                             |z.||00000002'

# A HUP trap and the shim's `builtin NAME' form.
if SH '[[ $(type -t sort) == builtin ]]' 2>/dev/null; then
  got=$(SH 'trap "echo T" HUP; { sleep 0.3; kill -HUP $$; } &
            builtin sort < <(sleep 1.5; echo b; echo a); echo "rc=$?"; wait' 2>&1 | tr '\n' '|')
  [[ $got == 'a|b|T|rc=0|' ]] \
    && ok 'trap HUP during builtin sort' || no "trap HUP during builtin sort: '$got'"

  # The read builtin still runs the trap while it waits, after sort ran:
  # the trap fires within 1 s, not when the input comes after 2 s.
  got=$(SH 'trap "echo T \$(( \${EPOCHREALTIME/./} - s < 1000000 ))" USR1
            sort < /dev/null; s=${EPOCHREALTIME/./}
            { sleep 0.3; kill -USR1 $$; } &
            read -r x < <(sleep 2; echo z); echo "x=$x"; wait' 2>&1 | tr '\n' '|')
  [[ $got == 'T 1|x=z|' ]] && ok 'read still runs a trap while it waits' || no "read trap: '$got'"

  # A trapped SIGINT still interrupts the builtin: it stops well before
  # its input arrives after 4 s.
  got=$(SH 'trap "echo T" INT; s=${EPOCHREALTIME/./}
            { sleep 0.3; kill -INT $$; } &
            sort < <(sleep 4; echo z) 2>/dev/null
            echo "rc=$? quick=$(( ${EPOCHREALTIME/./} - s < 3000000 ))"; wait' 2>&1 | tr '\n' '|')
  [[ $got == 'T|rc=2 quick=1|' ]] && ok 'trapped SIGINT still interrupts sort' || no "SIGINT: '$got'"

  # wait is still interrupted by a trapped signal after a builtin ran.
  got=$(timeout 20 "$bash" --noprofile --norc -c 'PATH=; trap "echo T" USR1
            sort < /dev/null; s=${EPOCHREALTIME/./}
            sleep 3 > /dev/null 2>&1 & { sleep 0.3; kill -USR1 $$; } &
            wait %1; echo "rc=$? quick=$(( ${EPOCHREALTIME/./} - s < 2000000 ))"
            kill %1 2>/dev/null' 2>&1 | tr '\n' '|')
  [[ $got == 'T|rc=138 quick=1|' ]] && ok 'wait is still interrupted by a trap' || no "wait: '$got'"
else
  for _ in 1 2 3 4; do ok 'skipped: no sort builtin'; done
fi

# sed with a trapped HUP reads on, as the separate program does: it used
# to treat the pending HUP as an interrupt, so once HUP restarted its read
# it lost the line it had read and returned 129. The trap runs after sed,
# and what sed left on its input is still there for the next reader. An
# untrapped HUP still kills the shell.
if SH '[[ $(type -t sed) == builtin ]]' 2>/dev/null; then
  T() { timeout 20 "$bash" --noprofile --norc -c "PATH=; $1" 2>&1 | tr '\n' '|'; }
  got=$(T 'trap "echo T" HUP; { sleep 0.3; kill -HUP $$; } &
           sed p < <(sleep 1.5; echo z); echo "rc=$?"; wait')
  [[ $got == 'z|z|T|rc=0|' ]] && ok 'trap HUP during sed' || no "trap HUP during sed: '$got'"
  got=$(T 'trap "echo T" HUP; { sleep 0.3; kill -HUP $$; } &
           { sed q; echo "rc=$?"; cat; } < <(sleep 1.5; echo z; sleep 0.5; echo y); wait')
  [[ $got == 'z|T|rc=0|y|' ]] && ok 'trap HUP during sed q keeps its input' \
    || no "trap HUP during sed q: '$got'"
  got=$(timeout 20 "$bash" --noprofile --norc -c 'PATH=
           { sleep 0.3; kill -HUP $$; } & sed p < <(sleep 3; echo z) > /dev/null; echo after' 2>&1
         echo "rc=$?")
  [[ $got == 'rc=129' ]] && ok 'untrapped HUP still kills the shell in sed' \
    || no "untrapped HUP during sed: '$got'"
else
  for _ in 1 2 3; do ok 'skipped: no sed builtin'; done
fi

echo "r99-a3-006: $pass passed, $fail failed"
[[ $fail == 0 ]]
