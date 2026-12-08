#!/bin/bash
# r97-a6-008: a TERM, INT or HUP sent to the process running the timeout
# builtin reaches its command (and the command's process group), as GNU
# timeout relays it, so the command is not left running. This covers the
# builtin running in a shell's own process (`bash -c 'timeout ...'`, a
# subshell, a compound list): once the command has ended the shell gets the
# signal back with its own disposition (dies, runs its trap), `trap ''`
# keeps a signal the shell's, a relayed signal starts the -k timer, and the
# command starts with INT at its default even in an asynchronous subshell.
# Two signals arriving together are each relayed and given back, a caught
# INT still runs the shell's INT trap, a signal right after fork() is not
# lost, and a terminal ^C does not reach a background `timeout CMD &`.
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

# run NAME SIGS SCRIPT: run the command SCRIPT (which starts a command
# writing NAME.pid) in the background of a fresh non-interactive shell,
# send each of SIGS to that background process once the command runs, and print
# "alive" or "ended" for the command (killed if still alive 2s later),
# then the background process's wait status and its output.
run() {
  local name=$1 sig=$2
  {
    printf '%s\n' "$3"' > '"$name"'.out 2>&1 & p=$!'
    printf 'name=%q sig=%q\n' "$name" "$sig"
    cat <<'EOS'
for i in {1..100}; do [[ -s $name.pid ]] && break; /bin/sleep 0.05; done
/bin/sleep 0.2
for s in $sig; do kill -"$s" "$p"; done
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

# Defect 1: two signals pending together are both relayed and both given
# back to the shell (each trap runs), not collapsed into one.
r=$(run i "STOP TERM HUP CONT" "( trap 'echo T-trap' TERM; trap 'echo H-trap' HUP; timeout 30 $(cmd i); echo after rc=\$? )")
[[ $r == "ended 0|"* && $r == *T-trap* && $r == *H-trap* && $r == *"after rc=1"[24][39]* ]] && ok "TERM+HUP pending together: both relayed, both traps run" || no "TERM+HUP together: $r"

r=$(run j "TERM HUP" "( trap 'echo T-trap' TERM; trap 'echo H-trap' HUP; timeout 30 $(cmd j); echo after rc=\$? )")
[[ $r == "ended 0|"* && $r == *T-trap* && $r == *H-trap* ]] && ok "back-to-back TERM, HUP: both traps run" || no "TERM, HUP back to back: $r"

# Defect 2: the command catches INT and exits; the shell's INT trap still
# runs, as Bash runs it after a foreground wait. Untrapped, the shell goes on.
r=$(run k INT "( trap 'echo INT-trap' INT; timeout 30 /bin/sh -c 'trap \"exit 3\" INT; echo \$\$ > k.pid; while :; do /bin/sleep 0.1; done'; echo rc=\$? )")
[[ $r == "ended 0|INT-trap rc=3 " ]] && ok "INT caught by the command: the shell's INT trap runs (rc 3)" || no "INT trap, caught INT: $r"

r=$(run l INT 'exec /usr/bin/env --default-signal=INT "$B" --noprofile --norc -c '\''timeout 30 /bin/sh -c "trap \"exit 3\" INT; echo \$\$ > l.pid; while :; do /bin/sleep 0.1; done"; echo rc=$?'\''')
[[ $r == "ended 0|rc=3 " ]] && ok "INT caught by the command, no trap: the shell carries on (rc 3)" || no "untrapped, caught INT: $r"

# Defect 3: a TERM that reaches the shell right after fork(), before the
# wait loop, is relayed too. An LD_PRELOAD fork() sends it at that point.
if cc -shared -fPIC -o forkterm.so -x c - -ldl 2>/dev/null <<'EOC'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>
pid_t fork (void)
{
    static pid_t (*real) (void);
    static int done;
    if (!real)
        real = (pid_t (*) (void)) dlsym (RTLD_NEXT, "fork");
    pid_t p = real ();
    const char *mark = getenv ("R97_FORK_TERM");
    if (p > 0 && !done && mark && *mark) {
        int fd = open (mark, O_WRONLY | O_CREAT, 0600);
        done = 1;
        if (fd >= 0)
            close (fd);
        kill (getpid (), SIGTERM);
    }
    return p;
}
EOC
then
  { R97_FORK_TERM=$d/m.hit LD_PRELOAD=$d/forkterm.so "$bash" --noprofile --norc -c 'timeout 30 /bin/sh -c "echo \$\$ > m.pid; exec /bin/sleep 30"; echo rc=$?' > m.out 2>&1
    s=$?; } 2>/dev/null
  if [[ ! -e m.hit ]]; then
    echo "  SKIP  TERM right after fork (LD_PRELOAD has no effect on this bash)"
  else
    /bin/sleep 0.5
    st=ended
    [[ -s m.pid && -e /proc/$(<m.pid) ]] && st=alive
    r="$st $s|$(tr '\n' ' ' < m.out)"
    [[ $r == "ended 143|" ]] && ok "TERM between fork() and the wait: relayed, shell dies of it" || no "TERM after fork: $r"
  fi
else
  echo "  SKIP  TERM right after fork (no cc)"
fi

# Review item 4: `timeout D CMD &` without job control (INT ignored as a
# background job): a terminal ^C is not relayed, a kill -INT still is.
cat > pty.py <<'EOP'
import os, pty, sys, time
B = sys.argv[1]
script = ('timeout 30 /bin/sh -c "echo \\$\\$ > n.pid; exec /bin/sleep 30" & '
          'echo $! > nt.pid; trap "" INT; /bin/sleep 5')
pid, fd = pty.fork()
if pid == 0:
    os.execv(B, [B, '--noprofile', '--norc', '-c', script])
def alive(p):
    try:
        return open('/proc/%d/stat' % p).read().rsplit(')', 1)[1].split()[0] != 'Z'
    except OSError:
        return False
for _ in range(100):
    if all(os.path.exists(f) and os.path.getsize(f) for f in ('n.pid', 'nt.pid')):
        break
    time.sleep(0.05)
time.sleep(0.3)
c = int(open('n.pid').read()); t = int(open('nt.pid').read())
os.write(fd, b'\x03')
time.sleep(1.0)
after_tty = 'alive' if alive(c) else 'ended'
os.kill(t, 2)
for _ in range(40):
    if not alive(c):
        break
    time.sleep(0.05)
after_kill = 'alive' if alive(c) else 'ended'
for p in (c, t, pid):
    try: os.kill(p, 9)
    except OSError: pass
try:
    while os.read(fd, 4096): pass
except OSError: pass
os.waitpid(pid, 0)
print(after_tty, after_kill)
EOP
if command -v python3 >/dev/null; then
  r=$(python3 -I pty.py "$bash" 2>&1)
  [[ $r == "alive ended" ]] && ok "timeout CMD &: terminal ^C not relayed, kill -INT relayed" || no "background ^C / kill -INT: $r"
else
  echo "  SKIP  background ^C (no python3)"
fi

echo "r97-a6-008: $pass passed, $fail failed"
exit $((fail > 0))
