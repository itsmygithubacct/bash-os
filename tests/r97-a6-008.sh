#!/bin/bash
# r97-a6-008: a TERM, INT or HUP sent to the process running the timeout
# builtin reaches its command (and the command's process group), as GNU
# timeout relays it, so the command is not left running. This covers the
# builtin running in a shell's own process (`bash -c 'timeout ...'`, a
# subshell, a compound list): once the command has ended the shell gets the
# signal back with its own disposition (dies, runs its trap), `trap ''`
# keeps a signal the shell's, a relayed signal starts the -k timer, and the
# command starts with INT at its default even in an asynchronous subshell.
# Every command is a private /bin/sleep whose pid the fixture records.
set -u
bash=$(readlink -f "${1:?built bash}")
d=$(mktemp -d /tmp/r97-a6-008.XXXXXX) || exit 1
cleanup() {
  local f
  for f in "$d"/*.pid; do
    [[ -s $f ]] && kill -KILL "$(<"$f")" 2>/dev/null
  done
  rm -rf "$d"
}
trap cleanup EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t timeout) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no timeout builtin'; exit 0
fi
cd "$d" || exit 1
export B=$bash PATH=/bin:/usr/bin LC_ALL=C

# run NAME SIG SCRIPT: run the command SCRIPT (which starts a command
# writing NAME.pid) in the background of a fresh non-interactive shell,
# send SIG to that background process once the command runs, and print
# "alive" or "ended" for the command (killed if still alive 2s later),
# then the background process's wait status and its output.
run() {
  local name=$1 sig=$2
  {
    printf '%s\n' "$3"' > '"$name"'.out 2>&1 & p=$!'
    printf '%s\n' "name=$name sig=$sig"
    cat <<'EOS'
for i in {1..100}; do [[ -s $name.pid ]] && break; /bin/sleep 0.05; done
/bin/sleep 0.2
kill -"$sig" "$p"
c=$(<"$name.pid")
for i in {1..40}; do [[ -e /proc/$c ]] || break; /bin/sleep 0.05; done
[[ -e /proc/$c ]] && st=alive || st=ended
[[ $st == alive ]] && kill -KILL "$c"
wait "$p"; s=$?
printf "%s %s|%s\n" "$st" "$s" "$(tr "\n" " " < "$name.out")"
EOS
  } > "$name.drv"
  "$bash" --noprofile --norc "$name.drv"
}
cmd() { printf "/bin/sh -c 'echo \$\$ > %s.pid; exec /bin/sleep 30'" "$1"; }

r=$(run a TERM 'exec "$B" --noprofile --norc -c '\''timeout 30 /bin/sh -c "echo \$\$ > a.pid; exec /bin/sleep 30"'\''')
[[ $r == "ended 143|" ]] && ok "bash -c timeout: TERM ends the command, shell dies of it" || no "bash -c timeout TERM: $r"

r=$(run b TERM "( timeout 30 $(cmd b) )")
[[ $r == "ended 143|" ]] && ok "( timeout ) &: TERM relayed" || no "subshell TERM: $r"

r=$(run c INT "( timeout -s INT 30 $(cmd c) )")
[[ $r == ended* ]] && ok "( timeout ) &: kill -INT relayed despite the async INT ignore" || no "subshell INT: $r"

r=$(run e HUP "( timeout 30 $(cmd e); echo after )")
[[ $r == "ended 129|" ]] && ok "compound subshell: HUP relayed, shell dies of HUP" || no "compound HUP: $r"

r=$(run f TERM "( trap 'echo trapped' TERM; timeout 30 $(cmd f); echo rc=\$? )")
[[ $r == "ended 0|trapped rc=143 " ]] && ok "TERM trap runs after the relayed TERM ends the command (rc 143)" || no "trap TERM: $r"

r=$(run g TERM "( trap '' TERM; timeout 30 $(cmd g); echo rc=\$? )")
[[ $r == "alive 0|rc=137 " ]] && ok "trap '' TERM: the shell keeps the signal, the command runs on" || no "trap '' TERM: $r"

r=$(run h TERM "( trap 'echo trapped' TERM; timeout -k 0.3 30 /bin/sh -c 'trap \"\" TERM; echo \$\$ > h.pid; exec /bin/sleep 30'; echo rc=\$? )")
[[ $r == "ended 0|"*trapped* && $r == *rc=137* ]] && ok "-k DUR escalates after a relayed TERM the command ignores (137)" || no "-k relay: $r"

r=$("$bash" --noprofile --norc -c '( timeout -s INT 0.3 /bin/sleep 5; echo rc=$? ) & wait')
[[ $r == rc=124 ]] && ok "async timeout -s INT: the command is not left ignoring INT (124)" || no "async -s INT: $r"

r=$("$bash" --noprofile --norc -c 'timeout --preserve-status -s INT 0.3 /bin/sleep 5 & wait $!; echo rc=$?; timeout 5 /bin/sh -c "exit 3"; echo rc=$?')
[[ $r == $'rc=130\nrc=3' ]] && ok "--preserve-status and plain statuses unchanged" || no "statuses: $r"

echo "r97-a6-008: $pass passed, $fail failed"
exit $((fail > 0))
