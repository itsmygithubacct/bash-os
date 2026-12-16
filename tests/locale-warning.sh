#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# tests/locale-warning.sh [BINARY]
# r134-a2-035: bash warns when LC_ALL names a locale that is not installed.
# The warning is the shell's: it is not given for `LC_ALL=xx sort FILE`,
# where sort is a builtin standing in for a program, nor by the bash script
# behind a command (the /bin shim, or a launcher that execs a program under
# /opt), nor by sh. Nothing outside a private directory changes.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'locale-warning: missing %s\n' "$BX" >&2; exit 1; }
L=xx_YY.UTF-8
unset LANG LC_ALL LC_CTYPE LC_MESSAGES LC_COLLATE LC_NUMERIC LC_TIME
if [[ -z $(LC_ALL=$L "$BX" --norc -c : 2>&1) ]]; then
  echo 'locale-warning: SKIP (the C library accepts any locale name)'
  exit 0
fi

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
printf '#!%s\nbuiltin "${0##*/}" "$@"\n' "$BX" > "$d/_bash_shim"
printf '#!%s\necho hi\n' "$BX" > "$d/script"
chmod 755 "$d/_bash_shim" "$d/script"
ln -s _bash_shim "$d/echo"
ln -s "$BX" "$d/sh"

pass=0 fail=0
# check NAME WARNINGS COMMAND...: count the warnings COMMAND prints.
check(){
  local name=$1 want=$2 got
  shift 2
  got=$("$@" 2>&1 >/dev/null </dev/null | grep -c "warning: setlocale: LC_ALL: cannot change locale ($L): No such file or directory\$")
  if [[ $got == "$want" ]]; then pass=$((pass + 1))
  else fail=$((fail + 1)); printf 'FAIL %s: %s warnings, want %s\n' "$name" "$got" "$want"; fi
}

check 'bash -c' 1 env LC_ALL=$L "$BX" -c :
check 'a script' 1 env LC_ALL=$L "$d/script"
check 'LANG alone' 0 env LANG=$L "$BX" -c :
check 'an installed locale' 0 env LC_ALL=C.UTF-8 "$BX" -c :
check 'assignment in a script' 1 "$BX" -c "LC_ALL=$L"
check 'the /bin shim' 0 env LC_ALL=$L "$d/echo" hi
check 'sh' 0 env LC_ALL=$L "$d/sh" -c :
check 'LC_ALL=xx before a utility' 0 "$BX" -c "LC_ALL=$L sort /dev/null; LC_ALL=$L date | LC_ALL=$L wc"
check 'LC_ALL=xx before a shell builtin' 1 "$BX" -c "LC_ALL=$L true"
check 'LC_ALL=xx before a function' 1 "$BX" -c "sort() { :; }; LC_ALL=$L sort"
check 'a later builtin still warns' 1 "$BX" -c "LC_ALL=$L sort /dev/null; LC_ALL=$L true"

echo "locale-warning: $pass passed, $fail failed"
[[ $fail == 0 ]]
