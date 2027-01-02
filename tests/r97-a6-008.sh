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
# lost (nor one just before it when fork() fails), and a terminal ^C does
# not reach a background `timeout CMD &`.
# Under an interactive shell with job control (timeout forked as a job of
# its own, signalling its group), timeout does not relay its own copy of a
# signal again: a ^C, its expiry and a kill to it each reach the command
# without the timeout process spinning on the CPU.
# Every command is a private process whose pid the fixture records with
# its start time; the fixture signals a pid only while that start time
# (/proc/PID/stat field 22) still matches, never a recycled pid.
set -u
bash=$(readlink -f "${1:?built bash}")
d=$(mktemp -d /tmp/r97-a6-008.XXXXXX) || exit 1
# pst PID: the start time of PID, or nothing if it has gone.
pst() {
  local s
  { s=$(<"/proc/$1/stat"); } 2>/dev/null || return 1
  s=${s##*) }
  set -- $s
  printf '%s\n' "${20}"
}
# kill_own SIG PID START: signal PID only if it is still the process
# started at START.
kill_own() {
  [[ $2 && $3 && $(pst "$2") == "$3" ]] && kill -"$1" "$2" 2>/dev/null
}
# Each NAME.own holds "PID START" of a process the fixture started.
cleanup() {
  local f p st
  for f in "$d"/*.own; do
    [[ -s $f ]] || continue
    read -r p st < "$f"
    kill_own KILL "$p" "$st"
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
export -f pst kill_own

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
# The command runs until signalled: record it while it is known to live.
c=$(<"$name.pid"); cst=$(pst "$c")
echo "$c $cst" > "$name.own"
/bin/sleep 0.2
for s in $sig; do kill -"$s" "$p" || echo "$s" >> "$name.missed"; done
for i in {1..40}; do [[ $(pst "$c") == "$cst" ]] || break; /bin/sleep 0.05; done
[[ $(pst "$c") == "$cst" ]] && st=alive || st=ended
[[ $st == alive ]] && kill_own KILL "$c" "$cst"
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
[[ $r == "ended 0|Terminated trapped rc=143 " ]] && ok "TERM trap runs after the relayed TERM ends the command (rc 143)" || no "trap TERM: $r"

r=$(run g TERM "( trap '' TERM; timeout 30 $(cmd g); echo rc=\$? )")
[[ $r == "alive 0|"*" Killed "*" rc=137 " ]] && ok "trap '' TERM: the shell keeps the signal, the command runs on" || no "trap '' TERM: $r"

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

# A command that dies on TERM can finish before the sender gets to HUP.
# Keep the command alive until timeout relays both signals in either order.
cat > receive <<'EOS'
term= hup=
trap 'term=y' TERM
trap 'hup=y' HUP
echo $$ > j.pid
while [ "$term$hup" != yy ]; do /bin/sleep 0.05; done
exit 42
EOS
r=$(run j "TERM HUP" "( trap 'echo T-trap' TERM; trap 'echo H-trap' HUP; timeout 30 /bin/sh receive; echo after rc=\$? )")
[[ ! -e j.missed && $r == "ended 0|"* && $r == *T-trap* && $r == *H-trap* && $r == *"after rc=42 "* ]] &&
  ok "back-to-back TERM, HUP: command and shell receive both" || no "TERM, HUP back to back: $r"

# Defect 2: the command catches INT and exits; the shell's INT trap still
# runs, as Bash runs it after a foreground wait. Untrapped, the shell goes on.
r=$(run k INT "( trap 'echo INT-trap' INT; timeout 30 /bin/sh -c 'trap \"exit 3\" INT; echo \$\$ > k.pid; while :; do /bin/sleep 0.1; done'; echo rc=\$? )")
[[ $r == "ended 0|INT-trap rc=3 " ]] && ok "INT caught by the command: the shell's INT trap runs (rc 3)" || no "INT trap, caught INT: $r"

r=$(run l INT 'exec /usr/bin/env --default-signal=INT "$B" --noprofile --norc -c '\''timeout 30 /bin/sh -c "trap \"exit 3\" INT; echo \$\$ > l.pid; while :; do /bin/sleep 0.1; done"; echo rc=$?'\''')
[[ $r == "ended 0|rc=3 " ]] && ok "INT caught by the command, no trap: the shell carries on (rc 3)" || no "untrapped, caught INT: $r"

# A static shell ignores LD_PRELOAD while the commands it starts may not,
# so the marker file alone does not show that the shell was hooked.
preload=
[[ $(LD_TRACE_LOADED_OBJECTS=1 "$bash" --version 2>/dev/null) == *libc.* ]] && preload=1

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
  { R97_FORK_TERM=$d/m.hit LD_PRELOAD=$d/forkterm.so "$bash" --noprofile --norc -c 'timeout 30 /bin/sh -c "echo \$\$ \$(cut -d\" \" -f22 /proc/\$\$/stat 2>/dev/null) > m.own; exec /bin/sleep 30"; echo rc=$?' > m.out 2>&1
    s=$?; } 2>/dev/null
  if [[ ! -e m.hit || -z $preload ]]; then
    echo "  SKIP  TERM right after fork (LD_PRELOAD has no effect on this bash)"
  else
    /bin/sleep 0.5
    st=ended
    [[ -s m.own ]] && read -r mp mst < m.own && [[ $mst && $(pst "$mp") == "$mst" ]] && st=alive
    r="$st $s|$(tr '\n' ' ' < m.out)"
    [[ $r == "ended 143|" ]] && ok "TERM between fork() and the wait: relayed, shell dies of it" || no "TERM after fork: $r"
  fi
else
  echo "  SKIP  TERM right after fork (no cc)"
fi

# Fix 3 item 2: a TERM that arrives just after the relay handler goes in,
# when fork() then fails, reaches the shell's own disposition on rollback
# (the relayed signals are blocked before the handler is installed). An
# LD_PRELOAD sigaction() sends it to its own process; fork() fails once.
if cc -shared -fPIC -o forkfail.so -x c - -ldl 2>/dev/null <<'EOC'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>
static int armed;
int sigaction (int sig, const struct sigaction *act, struct sigaction *old)
{
    static int (*real) (int, const struct sigaction *, struct sigaction *);
    if (!real)
        real = (int (*) (int, const struct sigaction *, struct sigaction *))
               dlsym (RTLD_NEXT, "sigaction");
    int r = real (sig, act, old);
    const char *mark = getenv ("R97_FORK_FAIL");
    if (r == 0 && sig == SIGTERM && act && (act->sa_flags & SA_SIGINFO)
        && !armed && mark && *mark) {
        int fd = open (mark, O_WRONLY | O_CREAT, 0600);
        if (fd >= 0)
            close (fd);
        armed = 1;
        kill (getpid (), SIGTERM);
    }
    return r;
}
pid_t fork (void)
{
    static pid_t (*real) (void);
    if (!real)
        real = (pid_t (*) (void)) dlsym (RTLD_NEXT, "fork");
    if (armed == 1) {
        armed = 2;
        errno = EAGAIN;
        return -1;
    }
    return real ();
}
EOC
then
  { R97_FORK_FAIL=$d/o.hit LD_PRELOAD=$d/forkfail.so "$bash" --noprofile --norc -c 'timeout 5 /bin/true; echo rc=$?' > o.out 2>&1
    s=$?; } 2>/dev/null
  if [[ ! -e o.hit ]]; then
    echo "  SKIP  TERM in the install window, fork() fails (LD_PRELOAD has no effect)"
  else
    [[ $s == 143 ]] && ok "TERM in the install window, fork() fails: the shell gets it (143)" || no "TERM in install window, fork failure: $s|$(tr '\n' ' ' < o.out)"
  fi
else
  echo "  SKIP  TERM in the install window, fork() fails (no cc)"
fi

# own.py: helpers prepended to each pty script. A pid is signalled only while
# its start time is the one recorded when the fixture knew it was its own.
cat > own.py <<'EOP'
import os
def pst(p):
    try:
        return open('/proc/%d/stat' % p).read().rsplit(')', 1)[1].split()[19]
    except (OSError, IndexError):
        return None
def alive(p, st):
    try:
        f = open('/proc/%d/stat' % p).read().rsplit(')', 1)[1].split()
    except OSError:
        return False
    return f[19] == st and f[0] != 'Z'
def kill_own(p, st, sig):
    if st is not None and pst(p) == st:
        try:
            os.kill(p, sig)
        except OSError:
            pass
def cpu(p, st):
    f = open('/proc/%d/stat' % p).read().rsplit(')', 1)[1].split()
    if f[19] != st:
        raise OSError('pid %d recycled' % p)
    return int(f[11]) + int(f[12])
def wait_file(name, tries=100):
    import time
    for _ in range(tries):
        if os.path.exists(name) and os.path.getsize(name) and \
           open(name).read().endswith('\n'):
            return True
        time.sleep(0.05)
    return False
EOP

# Review item 4: `timeout D CMD &` without job control (INT ignored as a
# background job): a terminal ^C is not relayed, a kill -INT still is.
cat own.py - > pty.py <<'EOP'
import os, pty, sys, time
B = sys.argv[1]
script = ('timeout 30 /bin/sh -c "echo \\$\\$ > n.pid; exec /bin/sleep 30" & '
          'echo $! > nt.pid; trap "" INT; /bin/sleep 5')
pid, fd = pty.fork()
if pid == 0:
    os.execv(B, [B, '--noprofile', '--norc', '-c', script])
c = t = cst = tst = None
try:
    wait_file('n.pid'); wait_file('nt.pid')
    # Both run until signalled: record them while they are known to live.
    c = int(open('n.pid').read()); t = int(open('nt.pid').read())
    cst = pst(c); tst = pst(t)
    time.sleep(0.3)
    os.write(fd, b'\x03')
    time.sleep(1.0)
    after_tty = 'alive' if alive(c, cst) else 'ended'
    kill_own(t, tst, 2)
    for _ in range(40):
        if not alive(c, cst):
            break
        time.sleep(0.05)
    after_kill = 'alive' if alive(c, cst) else 'ended'
    print(after_tty, after_kill)
finally:
    for p, st in ((c, cst), (t, tst)):
        if p:
            kill_own(p, st, 9)
    os.kill(pid, 9)   # our own child, not yet reaped
    try:
        while os.read(fd, 4096): pass
    except OSError: pass
    os.waitpid(pid, 0)
EOP
if command -v python3 >/dev/null; then
  r=$(python3 -I pty.py "$bash" 2>&1)
  [[ $r == "alive ended" ]] && ok "timeout CMD &: terminal ^C not relayed, kill -INT relayed" || no "background ^C / kill -INT: $r"
else
  echo "  SKIP  background ^C (no python3)"
fi

# Fix 3: an interactive `bash -i` with job control forks timeout as a job
# of its own, which signals its whole group (itself included). Its own copy
# of a signal must not be relayed again: that spins the timeout process and
# floods the command. Each case starts a fresh shell in a pty and prints
# the job's output lines and the timeout process's CPU ticks over 1 s
# (100 ticks = one busy core).
cat own.py - > ptyjob.py <<'EOP'
import os, pty, select, sys, time
B, case = sys.argv[1], sys.argv[2]
ids = case + '.ids'
busy = ('read u _ </proc/uptime; e=$(( ${u%.*}${u#*.} + 200 )); '
        'while read u _ </proc/uptime; [ "${u%.*}${u#*.}" -lt $e ]; do :; done')
if case == 'pa':    # one ^C; the command counts INT and runs on for 2 s
    line = ("timeout 10 /bin/sh -c 'n=0; trap \"n=\\$((n+1))\" INT; "
            "echo $$ $PPID > pa.ids; " + busy + "; echo ints=$n; exit 7'; "
            "echo rc=$?")
elif case == 'pb':  # expiry; the command ignores TERM, -k ends it
    line = ("timeout -k 3 0.5 /bin/sh -c 'trap \"\" TERM; "
            "echo $$ $PPID > pb.ids; exec /bin/sleep 10'; echo rc=$?")
else:               # kill -TERM to the job's timeout process
    line = ("timeout 10 /bin/sh -c 'n=0; trap \"n=\\$((n+1))\" TERM; "
            "echo $$ $PPID > pc.ids; " + busy + "; echo terms=$n; exit 7'; "
            "echo rc=$?")
env = {'PATH': '/bin:/usr/bin', 'PS1': '$ ', 'TERM': 'dumb',
       'HOME': os.getcwd(), 'LC_ALL': 'C'}
pid, fd = pty.fork()
if pid == 0:
    os.execve(B, [B, '--noprofile', '--norc', '-i'], env)
out = b''
def drain(until):
    global out
    while time.time() < until:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                d = os.read(fd, 4096)
            except OSError:
                return
            if not d:
                return
            out += d
c = t = cst = tst = None
ticks = '?'
try:
    drain(time.time() + 0.5)
    os.write(fd, line.encode() + b'\n')
    if not wait_file(ids):
        print('no-start'); sys.exit(0)
    # The command and its parent timeout live until the command ends.
    c, t = map(int, open(ids).read().split())
    cst = pst(c); tst = pst(t)
    t0 = time.time()
    if case == 'pa':
        drain(t0 + 0.3)
        os.write(fd, b'\x03')
        drain(t0 + 0.5)
    elif case == 'pb':
        drain(t0 + 1.0)            # expired at 0.5 s; -k fires at 3.5 s
    else:
        drain(t0 + 0.3)
        kill_own(t, tst, 15)
        drain(t0 + 0.5)
    try:
        c0 = cpu(t, tst); drain(time.time() + 1.0); ticks = cpu(t, tst) - c0
    except OSError:
        ticks = 'gone'
    drain(t0 + 6.0)
finally:
    for p, st in ((c, cst), (t, tst)):
        if p:
            kill_own(p, st, 9)
    os.kill(pid, 9)   # our own child, not yet reaped
    try:
        drain(time.time() + 0.2)
    except Exception:
        pass
    os.waitpid(pid, 0)
lines = [l.strip().replace('^C', '') for l in
         out.decode(errors='replace').replace('\r', '').split('\n')]
res = [l for l in lines if l.startswith(('ints=', 'terms=', 'rc='))]
print('ticks=%s %s' % (ticks, ' '.join(res)))
EOP
# CPU ticks the timeout process may use in 1 s without being called a spin.
spin_max=20
if command -v python3 >/dev/null && [[ -r /proc/self/stat ]]; then
  r=$(python3 -I ptyjob.py "$bash" pa 2>&1)
  [[ $r =~ ^ticks=([0-9]+)\ ints=([0-9]+)\ rc=7$ ]] && (( BASH_REMATCH[1] <= spin_max && BASH_REMATCH[2] >= 1 && BASH_REMATCH[2] <= 3 )) \
    && ok "bash -i job: one ^C reaches a command trapping INT, which finishes (rc 7)" || no "bash -i ^C to an INT-trapping command: $r"
  r=$(python3 -I ptyjob.py "$bash" pb 2>&1)
  [[ $r =~ ^ticks=([0-9]+)\ rc=137$ ]] && (( BASH_REMATCH[1] <= spin_max )) \
    && ok "bash -i job: timeout -k 3 0.5 on a TERM-ignoring command: 137, no spin" || no "bash -i -k expiry: $r"
  r=$(python3 -I ptyjob.py "$bash" pc 2>&1)
  [[ $r =~ ^ticks=([0-9]+)\ terms=([0-9]+)\ rc=7$ ]] && (( BASH_REMATCH[1] <= spin_max && BASH_REMATCH[2] >= 1 && BASH_REMATCH[2] <= 3 )) \
    && ok "bash -i job: kill -TERM to timeout reaches the command, no spin" || no "bash -i kill -TERM to timeout: $r"
else
  echo "  SKIP  interactive job-control cases (no python3 or /proc)"
fi

echo "r97-a6-008: $pass passed, $fail failed"
exit $((fail > 0))
