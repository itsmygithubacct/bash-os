#!/usr/bin/env bash
# tests/exec-sigquit.sh [BINARY]
# r76-a3-006. SIGQUIT is left as an exec would leave it. As sh or dash a
# non-interactive shell does not ignore SIGQUIT itself (dash does not), so
# `sh -c 'kill -QUIT $$'` dies with status 131, and `trap - QUIT` returns it
# to the default. A builtin that a /bin shim runs in place of a program
# (BASHOS_SHIM_COMMAND=NAME=NAME; builtin NAME) drops the shell's own
# ignore, so `timeout -s QUIT` stops it. Bash keeps ignoring SIGQUIT itself,
# and a SIGQUIT ignored on entry stays ignored everywhere. Each process
# signals only itself or its own child. Core files are disabled. A private
# directory holds the links and shims. Nothing outside it is changed.
set -u
# Started with SIGQUIT ignored (in the background): once more with the default.
while read -r k v; do
  if [[ $k == SigIgn: ]] && (( 0x$v >> 2 & 1 )) && [[ ${1-} != again ]]; then
    exec env --default-signal=QUIT bash "$0" again "$@"
  fi
done < /proc/$$/status
[[ ${1-} == again ]] && shift
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'exec-sigquit: missing %s\n' "$BX" >&2; exit 1; }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir -p "$d/bin" "$d/shim"
for n in sh dash bash; do ln -s "$BX" "$d/bin/$n"; done
# Shims shaped like bashy.box's _bash_shim: run the builtin as the program.
for n in sleep cat; do
  printf '#!%s\nBASHOS_SHIM_COMMAND=%s=%s\nbuiltin %s "$@"\n' "$BX" "$n" "$n" "$n" > "$d/shim/$n"
  chmod +x "$d/shim/$n"
done
ulimit -c 0

pass=0
failc=0
# check NAME WANT-STDOUT COMMAND... (stdout plus a final rc=N line)
check() {
  local name="$1" want="$2" got
  shift 2
  got=$( cd "$d" && PATH="$d/bin" "$@" 2>/dev/null; printf 'rc=%s\n' "$?" )
  if [[ $got == "$want" ]]; then
    pass=$((pass + 1))
  else
    failc=$((failc + 1))
    printf 'FAIL %s\nwant: %q\ngot:  %q\n' "$name" "$want" "$got"
  fi
}

quit='kill -QUIT $$; echo survived'
for name in sh dash; do
  check "$name dies from SIGQUIT" 'rc=131' "$d/bin/$name" -c "$quit"
  check "$name trap - QUIT is the default" $'caught\nrc=131' "$d/bin/$name" -c \
    "trap 'echo caught' QUIT; kill -QUIT \$\$; trap - QUIT; $quit"
  check "$name keeps an ignore from entry" $'survived\nrc=0' "$d/bin/bash" -c \
    "trap '' QUIT; $d/bin/$name -c '$quit'"
  check "$name keeps trap '' QUIT" $'survived\nrc=0' "$d/bin/$name" -c "trap '' QUIT; $quit"
done
check 'bash ignores SIGQUIT itself' $'survived\nrc=0' "$d/bin/bash" -c "$quit"
check 'bash --posix ignores SIGQUIT itself' $'survived\nrc=0' "$d/bin/bash" --posix -c "$quit"

# The SigIgn bit for SIGQUIT (signal 3) of the process that read
# /proc/self/status: 1 or 0.
sigign='while read -r k v; do [[ $k == SigIgn: ]] && echo $(( 0x$v >> 2 & 1 )); done; :'
check 'shim builtin drops the shell ignore' $'0\nrc=0' "$d/bin/bash" -c \
  "$d/shim/cat /proc/self/status | { $sigign; }"
check 'shim keeps an ignore from entry' $'1\nrc=0' "$d/bin/bash" -c \
  "trap '' QUIT; $d/shim/cat /proc/self/status | { $sigign; }"
check 'plain builtin in bash keeps the ignore' $'1\nrc=0' "$d/bin/bash" -c \
  "builtin cat /proc/self/status > st; { $sigign; } < st"
check 'timeout -s QUIT stops a shim builtin' 'rc=124' "$d/bin/bash" -c \
  "timeout -k 2 -s QUIT 0.3 $d/shim/sleep 5"

# Built-in tools run by name (patches/utility-signal.patch) have the default
# too, and SIGQUIT ends the tool and not the script. The helper waits
# until the tool is there. Files, handlers and folder of the shell stay.
check 'tool by name drops the shell ignore' $'0\nrc=0' "$d/bin/bash" -c \
  "cat /proc/self/status > st; { $sigign; } < st"
check 'tool by name keeps an ignore from entry' $'1\nrc=0' "$d/bin/bash" -c \
  "trap '' QUIT; \"\$BASH\" -c 'cat /proc/self/status > st; :'; { $sigign; } < st"
check 'the shell ignores SIGQUIT again after the tool' $'survived\nrc=0' "$d/bin/bash" -c "cat < /dev/null; $quit"
mkfifo "$d/never"
at='at () { while read -r k v; do [[ $k == SigCgt: ]] && (( 0x$v >> 2 & 1 )) && return; done < /proc/$$/status; return 1; }; '
at+='state () { local k v n=; for k in /proc/$$/fd/*; do n+="${k##*/} "; done; while read -r k v; do [[ $k == Sig[IBC]* ]] && n+="$v "; done < /proc/$$/status; REPLY="$n$PWD"; }; '
for tool in 'sleep 60' 'cat never' 'head never' 'tail never' 'tail -f st' 'wc never' 'tee st < never' 'md5sum never' 'cut -c 1 never'; do
  check "SIGQUIT ends $tool, not the script" $'131\nnext\nrc=0' /usr/bin/timeout -k 2 30 "$d/bin/bash" -c \
    "exec 9<>never; echo 1 > st; $at state; was=\$REPLY; { until at; do :; done; sleep 0.2; kill -QUIT \$\$; } & $tool > tool.out; echo \$?; wait; state; [[ \$REPLY == \"\$was\" ]] && echo next || echo \"\$was, now \$REPLY\""
done
# Input that pauses after a lot was read, input without end, an output that
# nobody reads: the tool ends there, too.
i=0; while [ $i -lt 6 ]; do printf '%0999999d\n' $i; i=$((i + 1)); done > "$d/long"
i=0; while [ $i -lt 60000 ]; do echo "line $i of a file"; i=$((i + 1)); done > "$d/lines"
for tool in 'uniq never > o' 'tail -c 5 never > o' 'tail -n 3 never > o' 'head -n -5 never > o' 'head -c 1T /dev/zero > /dev/null' \
  'cut -c1-15 lines > never' 'cut -d" " -f1 lines > never' 'uniq lines > never' 'cat lines > never'; do
  check "SIGQUIT ends $tool" $'131\nnext\nrc=0' /usr/bin/timeout -k 2 30 "$d/bin/bash" -c \
    "exec 9<>never; $at { until at; do :; done; sleep 0.2; kill -QUIT \$\$; } & case '$tool' in *' never '*) \"\$BASH\" -c 'cat long lines > never' & ;; esac; $tool; echo \$?; kill \$! 2> /dev/null; echo next"
done
# Nothing is said about files that were not looked at, and what was not written
# out yet is lost, as with a program.
printf '%032d  never\n%032d  none\n' 0 0 > "$d/list"
check 'SIGQUIT ends md5sum -c' $'131\nrc=0' /usr/bin/timeout -k 2 30 "$d/bin/bash" -c \
  "exec 9<>never; $at { until at; do :; done; sleep 0.2; kill -QUIT \$\$; } & md5sum -c list 2>&1; echo \$?"
for tool in head tail; do
  check "SIGQUIT ends $tool with several files" $'131 0\nrc=0' /usr/bin/timeout -k 2 30 "$d/bin/bash" -c \
    "exec 9<>never; echo 1 > st; $at { until at; do :; done; sleep 0.2; kill -QUIT \$\$; } & $tool st never st > o; r=\$?; n=0; while read -r x; do [[ \$x == '==> st <==' ]] && n=\$((n + 1)); done < o; echo \$r \$n"
done
# A closed pipe with a trap on EXIT, for which the shell has a handler.
for tool in 'cat lines' 'cut -c 1 lines' 'head -n 50000 lines'; do
  check "a closed pipe ends $tool, not the script with a trap on EXIT" $'141\n141\nbye 0\nrc=0' /usr/bin/timeout -k 2 30 "$d/bin/bash" -c \
    "trap 'echo bye \$?' EXIT; exec 9<>never 8>never 9>&-; $tool >&8; echo \$?; trap - EXIT; $tool >&8; echo \$?; trap 'echo bye \$?' EXIT; :"
done
# So does one that has something to clean up, and nothing of it is left.
check 'SIGQUIT ends sort' $'131\nnext\nrc=0' /usr/bin/timeout -k 2 30 "$d/bin/bash" -c \
  "exec 9<>never; echo a > st; $at { until at; do :; done; sleep 0.2; kill -QUIT \$\$; } & sort never > tool.out; echo \$?; echo next"

# timeout runs its command in a group of its own, which ^\ does not reach. make
# says how it went, also where a limit gives it a process of its own.
printf 'all:\n\t@sleep 3\n' > "$d/m"
for limit in unlimited 4000000; do
  check "SIGQUIT ends make, limit $limit" $'1\nrc=0' /usr/bin/timeout -k 2 30 "$d/bin/bash" -c \
    "ulimit -v $limit; env --default-signal=QUIT setsid \"\$BASH\" -c 'make -f m; echo \$?' & sleep 0.6; kill -QUIT -- -\$!; wait \$!"
done
check 'SIGQUIT of the group leaves timeout and its command' $'124\n0\nrc=0' /usr/bin/timeout -k 2 30 "$d/bin/bash" -c \
  "env --default-signal=QUIT setsid \"\$BASH\" -c 'timeout 1 sleep 5; echo \$?; timeout 5 sleep 0.8; echo \$?' & sleep 0.5; kill -QUIT -- -\$!; sleep 0.8; kill -QUIT -- -\$!; wait \$!"

printf 'exec-sigquit: %s passed, %s failed\n' "$pass" "$failc"
[[ $failc == 0 ]]
