# SPDX-License-Identifier: MIT
# Pipeline statuses, a parallel job batch, retries, FIFOs and signalled jobs.

# --- prelude (identical in every case; enforced by test_cases.py) ---
set -u
export LC_ALL=C TZ=UTC
unset BASH_ENV ENV CDPATH GLOBIGNORE POSIXLY_CORRECT TAR_OPTIONS XDG_CONFIG_HOME
unset MAKEFLAGS GNUMAKEFLAGS MFLAGS MAKEFILES MAKELEVEL ${!GIT_@}
umask 022
steps=0 failed=0 work=

need() { # TOOL...: declares the case's dependencies; exit 77 if any is absent
  local tool missing=0
  for tool; do
    command -v "$tool" >/dev/null 2>&1 || { echo "missing dependency: $tool" >&2; missing=1; }
  done
  ((missing == 0)) || exit 77
}

cleanup() {
  [[ -n $work ]] || return 0
  cd /
  chmod -R u+rwX -- "$work"
  rm -rf -- "$work"
}

begin() { # enter a private directory that is removed on exit
  trap cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  work=$(mktemp -d "${TMPDIR:-/tmp}/workflow.XXXXXX") || exit 1
  work=$(cd -- "$work" && pwd -P) && cd -- "$work" || exit 1
  chmod g-s . && mkdir home tmp || exit 1
  export HOME=$work/home TMPDIR=$work/tmp
}

check() { # NAME EXPECTED ACTUAL
  steps=$((steps + 1))
  if [[ $2 == "$3" ]]; then
    printf 'ok %s\n' "$1"
  else
    failed=$((failed + 1))
    printf 'not ok %s expected=%q actual=%q\n' "$1" "$2" "$3"
  fi
}

summarize() { # LABEL DIRECTORY: sorted types, modes, links and content hashes
  local path full sum
  find "$2" -mindepth 1 -name .git -prune -o -printf '%P\n' | sort |
    while IFS= read -r path; do
      full=$2/$path
      if [[ -L $full ]]; then
        printf 'fs %s link %s -> %s\n' "$1" "$path" "$(readlink -- "$full")"
      elif [[ -d $full ]]; then
        printf 'fs %s dir %s %s\n' "$1" "$(stat -c %a -- "$full")" "$path"
      else
        sum=$(sha256sum <"$full")
        printf 'fs %s file %s %s %s\n' "$1" \
          "$(stat -c 'mode=%a links=%h size=%s' -- "$full")" "${sum%% *}" "$path"
      fi
    done
}

finish() { # CASE
  printf 'result %s steps=%d failed=%d\n' "$1" "$steps" "$failed"
  exit $((failed > 0))
}
# --- end prelude ---

pipelines() {
  local statuses
  (exit 3) | (exit 0) | (exit 5)
  check pipestatus '3 0 5' "${PIPESTATUS[*]}"
  true | (exit 4) | true
  check last-command-status 0 $?
  (set -o pipefail; (exit 4) | (exit 6) | true)
  check pipefail-rightmost-failure 6 $?
  ! true | false
  check negated-pipeline 0 $?
  yes | head -n 1 >output/first.txt
  statuses="${PIPESTATUS[*]}"
  check early-reader-sigpipe '141 0' "$statuses"
  (set -e; echo before; (exit 9); echo after) >output/errexit.txt
  check errexit-status 9 $?
  check errexit-output before "$(cat output/errexit.txt)"
}

batch() { # jobs run together; results are collected in launch order
  local name code i
  local -a names=() pids=()
  while read -r name code; do
    (printf 'ran %s\n' "$name" >"output/$name.log"; exit "$code") &
    pids+=("$!") names+=("$name")
  done <<'EOF'
collect 0
compile 3
package 0
publish 7
EOF
  for i in "${!pids[@]}"; do
    wait "${pids[i]}"
    printf '%s %d\n' "${names[i]}" "$?"
  done >output/batch.txt
  check batch-statuses $'collect 0\ncompile 3\npackage 0\npublish 7' "$(cat output/batch.txt)"
  check batch-outputs $'ran collect\nran compile\nran package\nran publish' \
    "$(cat output/{collect,compile,package,publish}.log)"
}

flaky() { # succeeds on the third attempt; state survives in a file
  local count
  read -r count <output/attempts.txt
  count=$((count + 1))
  echo "$count" >output/attempts.txt
  ((count >= 3)) || return 75
}

retries() {
  local status history=
  echo 0 >output/attempts.txt
  while :; do
    flaky &
    wait "$!"
    status=$?
    history+="$status "
    ((status == 75)) || break
  done
  check retry-history '75 75 0 ' "$history"
}

background() {
  printf '10\n9\n100\n' | sort -n >output/sorted.txt &
  wait "$!"
  check background-pipeline 0 $?
  check background-output $'9\n10\n100' "$(cat output/sorted.txt)"
  true | (exit 6) &
  wait "$!"
  check background-pipeline-status 6 $?

  mkfifo numbers.fifo
  (for i in 1 2 3 4 5; do echo "$i"; done >numbers.fifo; exit 11) &
  awk '{ total += $1 } END { print total }' numbers.fifo >output/total.txt
  check fifo-consumer 0 $?
  wait "$!"
  check fifo-producer 11 $?
  check fifo-total 15 "$(cat output/total.txt)"
}

signals() {
  local pid word=
  # Contained in a substitution because bash reports such deaths with a PID.
  check signalled-job 143 \
    "$(exec 2>/dev/null; (kill -TERM "$BASHPID"; exit 0) & wait "$!"; echo $?)"

  # The FIFO handshake proves the trap is installed before the signal is sent.
  mkfifo ready.fifo hold.fifo
  exec 7<>ready.fifo 8<>hold.fifo
  (
    trap 'echo cleaned >output/worker.txt; exit 42' TERM
    echo ready >&7
    read -r -t 10 -u 8 word
    exit 1
  ) &
  pid=$!
  read -r -t 10 -u 7 word
  check worker-ready ready "$word"
  kill -TERM "$pid"
  wait "$pid"
  check worker-trap-status 42 $?
  check worker-cleanup cleaned "$(cat output/worker.txt)"
  exec 7>&- 8>&-
}

main() {
  need awk cat chmod find head mkdir mkfifo mktemp readlink rm sha256sum sort stat yes
  begin
  mkdir output || exit 1
  pipelines
  batch
  retries
  background
  signals
  check no-running-jobs '' "$(jobs -rp)"
  summarize output output
  finish jobs-pipelines
}

# The script itself arrives on stdin, so commands must not be able to read it.
main </dev/null
