#!/bin/bash
# r99 cron-cli-opts: Ctrl-C at the `crontab -ri` prompt cancels it. bash's
# SIGINT handler has no SA_RESTART, so the confirmation read() sees EINTR;
# it must answer no then, not retry and take a later "y" as yes. Needs no
# TTY: an interactive `bash -i -c` reads the answer from a FIFO held open
# here, and gets SIGINT while it waits. Only a private BASHCRON_SPOOL_DIR
# under a fresh temporary directory is used, so no real spool or helper is
# touched. A control run without SIGINT shows that the same "y" removes.
# Usage: tests/r99-crontab-ri-sigint.sh BASH
set -u
# A non-interactive shell starts its background jobs with SIGINT ignored
# unless job control is on; the shells under test must get SIGINT.
set -m
bash=$(readlink -f "${1:?built bash}")
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-crontab-ri-sigint.XXXXXX") || exit 1
pid=
cleanup() {
  [[ -n $pid ]] && { kill -KILL "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; }
  exec 3>&- 2>/dev/null
  rm -rf "$d"
}
trap cleanup EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t crontab) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no crontab builtin'; exit 0
fi
export BASHCRON_SPOOL_DIR=$d/spool HISTFILE=/dev/null
user=$("$bash" --noprofile --norc -c 'id -un' 2>/dev/null) || user=$(id -un)
tab=$BASHCRON_SPOOL_DIR/tabs/$user

# install: put a fresh table in the private spool.
install() {
  printf '0 1 * * * true\n' > "$d/tab"
  "$bash" --noprofile --norc -c 'crontab "$1"' _ "$d/tab" || return 1
  [[ -s $tab ]]
}

# waiting PID: true once PID is asleep in a read of the FIFO after the prompt.
waiting() {
  local p=$1 i st wchan
  for ((i = 0; i < 200; i++)); do
    if grep -q 'crontab? (y/n)' "$d/out" 2>/dev/null; then
      st=$(awk '{print $3}' "/proc/$p/stat" 2>/dev/null)
      wchan=$(cat "/proc/$p/wchan" 2>/dev/null)
      if [[ $st == S ]] && { [[ $wchan == *pipe* || $wchan == *fifo* ]] || [[ -z $wchan || $wchan == 0 ]] && ((i > 10)); }; then
        return 0
      fi
    fi
    sleep 0.05
  done
  return 1
}

# run SIG: crontab -ri in `bash -i -c` on a FIFO; send SIG (or none) while
# it waits, then write "y". Leaves the shell's status in $rc.
run() {
  local sig=$1
  rm -f "$d/in" "$d/err" "$d/out"; mkfifo "$d/in" || return 1
  exec 3<>"$d/in"
  "$bash" --noprofile --norc -i -c 'crontab -ri <"$1"; echo "after rc=$?" >&2' _ "$d/in" >"$d/out" 2>"$d/err" &
  pid=$!
  if ! waiting "$pid"; then
    echo "  (no prompt seen: $(tr '\n' '|' <"$d/err" 2>/dev/null))"
  fi
  [[ $sig != none ]] && kill -"$sig" "$pid"
  sleep 0.2
  printf 'y\n' >&3
  local i
  for ((i = 0; i < 100; i++)); do kill -0 "$pid" 2>/dev/null || break; sleep 0.05; done
  if kill -0 "$pid" 2>/dev/null; then kill -KILL "$pid"; fi
  wait "$pid"; rc=$?; pid=
  exec 3>&-
}

install || { echo 'FAIL: cannot install a private table'; exit 1; }
run none
if [[ ! -e $tab ]]; then ok 'control: "y" with no signal removes the table'
else no "control: table kept after \"y\" (rc=$rc)"; fi

install || exit 1
run INT
if [[ -s $tab ]]; then ok 'SIGINT at the -ri prompt keeps the table despite a later "y"'
else no "SIGINT at the -ri prompt: table removed (rc=$rc)"; fi

# Non-interactive shell: SIGINT also leaves the table.
install || exit 1
rm -f "$d/in" "$d/err" "$d/out"; mkfifo "$d/in"; exec 3<>"$d/in"
"$bash" --noprofile --norc -c 'crontab -ri <"$1"' _ "$d/in" >"$d/out" 2>"$d/err" &
pid=$!
waiting "$pid" || echo "  (no prompt seen)"
kill -INT "$pid"; sleep 0.2; printf 'y\n' >&3
for ((i = 0; i < 100; i++)); do kill -0 "$pid" 2>/dev/null || break; sleep 0.05; done
kill -0 "$pid" 2>/dev/null && kill -KILL "$pid"
wait "$pid"; pid=; exec 3>&-
if [[ -s $tab ]]; then ok 'SIGINT at the -ri prompt in bash -c keeps the table'
else no 'SIGINT at the -ri prompt in bash -c: table removed'; fi

echo "r99-crontab-ri-sigint: $pass passed, $fail failed"
((fail == 0))
