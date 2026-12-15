#!/usr/bin/env bash
# tests/dash-special-redir.sh [BINARY]
# r76-a3-007. As sh or dash, a failed redirection on a special built-in
# makes the non-interactive shell exit with status 2 (POSIX XCU 2.8.1), after
# the usual message. A regular built-in, a function or a utility with a failed
# redirection sets $? to 2 and the shell goes on. bash and bash --posix keep
# their own statuses. A private directory holds every path. Nothing outside
# it is changed.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'dash-special-redir: missing %s\n' "$BX" >&2; exit 1; }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir -p "$d/bin" "$d/work"
ln -s "$BX" "$d/bin/sh"
ln -s "$BX" "$d/bin/dash"
ln -s "$BX" "$d/bin/bash"
work=$d/work
miss=$work/missing/f      # its directory does not exist

pass=0
failc=0
# check NAME WANT-STATUS WANT-STDOUT STDERR-PATTERN SHELL ARGS...
check() {
  local name="$1" want_rc="$2" want_out="$3" err_pat="$4" rc
  shift 4
  ( cd "$work" && "$@" >"$d/out" 2>"$d/err" )
  rc=$?
  if [[ $rc == "$want_rc" ]] && printf '%s' "$want_out" | cmp -s - "$d/out" &&
     grep -q -- "$err_pat" "$d/err" && [[ $(wc -l <"$d/err") == 1 ]]; then
    pass=$((pass + 1))
  else
    failc=$((failc + 1))
    printf 'FAIL %s (exit %s, wanted %s)\n' "$name" "$rc" "$want_rc"
    printf 'stdout:\n'; cat "$d/out"
    printf 'stderr:\n'; cat "$d/err"
  fi
}

for name in sh dash; do
  sh_=$d/bin/$name
  create="$name: 1: cannot create $miss: Directory nonexistent"
  open="$name: 1: cannot open $miss: No such file"
  # special built-ins: the shell exits 2 and runs nothing more
  for cmd in ':' 'set' 'export' 'readonly' 'unset x' 'trap' 'times' 'shift 0' \
             '. /dev/null' 'eval :' 'x=1 :'; do
    check "$name special '$cmd' >" 2 '' "$create" "$sh_" -c "$cmd > $miss; echo continued"
  done
  check "$name exec 3<" 2 '' "$open" "$sh_" -c "exec 3< $miss; echo continued"
  check "$name exec >" 2 '' "$create" "$sh_" -c "exec > $miss; echo continued"
  check "$name break >" 2 '' "$create" "$sh_" -c "for i in 1; do break > $miss; done; echo continued"
  check "$name return > in a function" 2 '' "$create" "$sh_" -c "f() { return 3 > $miss; }; f; echo continued"
  check "$name : > in a group" 2 '' "$create" "$sh_" -c "{ : > $miss; }; echo continued"
  check "$name : < under ||" 2 '' "$open" "$sh_" -c ": < $miss || echo or; echo continued"
  printf ': > %s\necho continued\n' "$miss" > "$work/script"
  check "$name script : >" 2 '' "script: 1: cannot create" "$sh_" script
  # the shell goes on, with status 2
  check "$name regular echo >" 0 $'r=2\n' "$create" "$sh_" -c "echo x > $miss; echo r=\$?"
  check "$name utility cat <" 0 $'r=2\n' "$open" "$sh_" -c "cat < $miss; echo r=\$?"
  check "$name function >" 0 $'r=2\n' "$create" "$sh_" -c "f() { :; }; f > $miss; echo r=\$?"
  check "$name command : >" 0 $'r=2\n' "$create" "$sh_" -c "command : > $miss; echo r=\$?"
  check "$name true >" 0 $'r=2\n' "$create" "$sh_" -c "true > $miss; echo r=\$?"
  check "$name subshell ( : > )" 0 $'r=2\n' "$create" "$sh_" -c "( : > $miss ); echo r=\$?"
done
# bash keeps going after a special built-in's failed redirection with status 1;
# bash --posix exits with status 1
check 'bash : >' 0 $'r=1\n' 'No such file or directory' "$d/bin/bash" -c ": > $miss; echo r=\$?"
check 'bash echo >' 0 $'r=1\n' 'No such file or directory' "$d/bin/bash" -c "echo x > $miss; echo r=\$?"
check 'bash --posix : >' 1 '' 'No such file or directory' "$d/bin/bash" --posix -c ": > $miss; echo r=\$?"
check 'bash --posix echo >' 0 $'r=1\n' 'No such file or directory' "$d/bin/bash" --posix -c "echo x > $miss; echo r=\$?"

printf 'dash-special-redir: %s passed, %s failed\n' "$pass" "$failc"
[[ $failc == 0 ]]
