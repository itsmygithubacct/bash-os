#!/usr/bin/env bash
# tests/dash-signal-report.sh [BINARY]
# r76-a3-002. As sh or dash, a non-interactive shell whose foreground child
# dies from a signal other than SIGINT or SIGPIPE prints the signal's
# description alone on stderr (Killed, Terminated, Hangup, Segmentation
# fault), once per such process in a pipeline and for a command
# substitution. The status stays 128+n. bash keeps its own report. Each child
# signals only itself. Core files are disabled. A private directory holds the
# scripts. Nothing outside it is changed.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'dash-signal-report: missing %s\n' "$BX" >&2; exit 1; }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir -p "$d/bin" "$d/work"
ln -s "$BX" "$d/bin/sh"
ln -s "$BX" "$d/bin/dash"
ln -s "$BX" "$d/bin/bash"
work=$d/work
ulimit -c 0

pass=0
failc=0
# check NAME WANT-STDOUT WANT-STDERR SHELL ARGS...
check() {
  local name="$1" want_out="$2" want_err="$3" rc
  shift 3
  ( cd "$work" && PATH="$d/bin:$PATH" "$@" >"$d/out" 2>"$d/err" )
  rc=$?
  # A core_pattern that pipes to a handler dumps core whatever ulimit -c says.
  sed -i 's/^\(Segmentation fault\) (core dumped)$/\1/' "$d/err"
  # dash prints in the order it reaps the processes; compare a pipeline's
  # lines as a set
  [[ $name == *pipeline ]] && { sort "$d/err" >"$d/err.sorted"; mv "$d/err.sorted" "$d/err"; }
  if [[ $rc == 0 ]] && printf '%s' "$want_out" | cmp -s - "$d/out" &&
     printf '%s' "$want_err" | cmp -s - "$d/err"; then
    pass=$((pass + 1))
  else
    failc=$((failc + 1))
    printf 'FAIL %s (exit %s)\n' "$name" "$rc"
    printf 'stdout:\n'; cat "$d/out"
    printf 'stderr:\n'; cat "$d/err"
  fi
}

die='sh -c '\''kill -s %s $$'\'
for name in sh dash; do
  sh_=$d/bin/$name
  for pair in KILL:Killed:137 TERM:Terminated:143 HUP:Hangup:129 \
              SEGV:'Segmentation fault':139 USR1:'User defined signal 1':138; do
    IFS=: read -r sig text rc <<<"$pair"
    # shellcheck disable=SC2059
    check "$name $sig" "rc=$rc"$'\n' "$text"$'\n' "$sh_" -c "$(printf "$die" "$sig"); echo rc=\$?"
  done
  # SIGINT and SIGPIPE stay silent
  check "$name INT" $'rc=130\n' '' "$sh_" -c "$(printf "$die" INT); echo rc=\$?"
  check "$name PIPE" $'rc=141\n' '' "$sh_" -c "$(printf "$die" PIPE); echo rc=\$?"
  # a pipeline reports each killed process; the status is the last one's
  check "$name pipeline" $'rc=129\n' $'Hangup\nTerminated\n' "$sh_" -c \
    "$(printf "$die" TERM) | $(printf "$die" HUP); echo rc=\$?"
  check "$name command substitution" $'rc=143\n' $'Terminated\n' "$sh_" -c \
    "x=\$($(printf "$die" TERM)); echo rc=\$?"
  # The shell reports a foreground child's signal on the child's stderr.
  # The following simple command and an exit trap see the shell's stderr.
  check "$name redirected signal" $'rc=143\nTerminated\n' $'after\n' "$sh_" -c \
    "$(printf "$die" TERM) 2>report; echo rc=\$?; cat report; echo after >&2"
  check "$name signal to stdout" $'Killed\nrc=137\n' '' "$sh_" -c \
    "$(printf "$die" KILL) 2>&1; echo rc=\$?"
  check "$name signal in substitution" $'rc=137\n' '' "$sh_" -c \
    "x=\$($(printf "$die" KILL) 2>/dev/null; echo \$?); echo rc=\$x"
  check "$name closed report" $'rc=143\n' $'exit\n' "$sh_" -c \
    "trap 'echo exit >&2' EXIT; $(printf "$die" TERM) 2>&-; echo rc=\$?"
  check "$name redirected pipeline" $'rc=143\n' $'Terminated\n' "$sh_" -c \
    "true | $(printf "$die" TERM) 2>/dev/null; echo rc=\$?"
  check "$name function" $'rc=137\n' $'Killed\n' "$sh_" -c \
    "f() { $(printf "$die" KILL); }; f; echo rc=\$?"
  check "$name background" $'rc=0\n' '' "$sh_" -c \
    "$(printf "$die" TERM) & sleep 0.2; echo rc=\$?"
  printf '%s\necho rc=$?\n' "$(printf "$die" TERM)" > "$work/script"
  check "$name script" $'rc=143\n' $'Terminated\n' "$sh_" script
done
# bash and bash --posix keep their own report
check 'bash -c' $'rc=143\n' "Terminated                 sh -c 'kill -s TERM \$\$'"$'\n' \
  "$d/bin/bash" -c "$(printf "$die" TERM); echo rc=\$?"
check 'bash --posix -c' $'rc=143\n' '' \
  "$d/bin/bash" --posix -c "$(printf "$die" TERM); echo rc=\$?"

printf 'dash-signal-report: %s passed, %s failed\n' "$pass" "$failc"
[[ $failc == 0 ]]
