#!/usr/bin/env bash
# tests/utility-path-lookup.sh [BINARY]
# r77-a3-007. In bash, a builtin that stands in for a program (head, sort,
# cat, ...) follows PATH as sh does: a wrapper or stub earlier in PATH runs
# instead, in `bash -c', in a "#!" script and in a pipeline, and type,
# command -v and hash name it. PATH leading to /bin, /usr/bin, /sbin or
# /usr/sbin NAME runs the builtin in this process. Where the system links
# NAME to the image shim (_bash_shim), a PATH without NAME is "command not
# found" (127); with no image shim for NAME a bash-os shell keeps its
# builtin. Bash's own builtins, `builtin NAME', `enable -n' and functions
# are unchanged. The image layout is checked in a bwrap sandbox when bwrap
# can run; that part is skipped otherwise. Stubs only print a word. A
# private directory holds everything; nothing outside it is changed.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'utility-path-lookup: missing %s\n' "$BX" >&2; exit 1; }
kind=$("$BX" --norc -c 'PATH=; type -t head' 2>/dev/null)
[[ $kind == builtin ]] || { echo "utility-path-lookup: SKIP (head is not a builtin)"; exit 0; }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir -p "$d/stub" "$d/bin" "$d/img"
export LC_ALL=C
printf 'l1\nl2\n' > "$d/data"
for n in head sort cat echo printf test cd read; do
  printf '#!/bin/sh\necho STUB-%s\n' "$n" > "$d/stub/$n"
  chmod +x "$d/stub/$n"
done
printf '#!%s\nhead -n1 data\n' "$BX" > "$d/run.sh"
chmod +x "$d/run.sh"
ln -s "$BX" "$d/bin/sh"
SP="$d/stub:/usr/bin:/bin"

pass=0
failc=0
# check NAME WANT COMMAND... (stdout and stderr, then a final rc=N line)
check() {
  local name="$1" want="$2" got
  shift 2
  got=$( cd "$d" && "$@" 2>&1; printf 'rc=%s\n' "$?" )
  got=${got//"$d"/D}
  got=${got//"$BX"/BX}
  if [[ $got == "$want" ]]; then
    pass=$((pass + 1))
  else
    failc=$((failc + 1))
    printf 'FAIL %s\nwant: %q\ngot:  %q\n' "$name" "$want" "$got"
  fi
}

check "bash -c: stub head first in PATH" $'STUB-head\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'head -n1 data'
check "pipeline: stub cat" $'STUB-cat\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'sort data | cat'
check "#! script: stub head" $'STUB-head\nrc=0' \
  env PATH="$SP" ./run.sh
check "sh mode agrees" $'STUB-head\nrc=0' \
  env PATH="$SP" "$d/bin/sh" -c 'head -n1 data'
check "assignment PATH for one command" $'STUB-head\nl1\nrc=0' \
  env PATH=/usr/bin:/bin "$BX" --norc -c 'PATH=$1 head -n1 data; head -n1 data' bash "$d/stub"
check "PATH change drops the stub" $'STUB-head\nl1\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'head -n1 data; PATH=/usr/bin:/bin; head -n1 data'
check "type, command -v, hash name the stub" \
  $'head is D/stub/head\nfile\nD/stub/head\nD/stub/head\nSTUB-head\nhits\tcommand\n   1\tD/stub/head\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'type head; type -t head; command -v head; type -P head; head; hash'
check "type -a lists the stub first, no builtin" $'head is D/stub/head\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'type -a head | { read -r l; echo "$l"; }'
# As in bash, `type NAME' counts as a use in the hash table, `type -a' does not.
check "type counts one use of the stub" $'STUB-head\nhead is hashed (D/stub/head)\nhits\tcommand\n   2\tD/stub/head\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'head; type head; hash'
check "type -a counts no use of the stub" $'STUB-head\nhits\tcommand\n   1\tD/stub/head\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'head; type -a head >/dev/null; hash'
check "type and type -a with the builtin" $'l1\nhits\tcommand\n   2\t/usr/bin/head\nhits\tcommand\n   2\t/usr/bin/head\nrc=0' \
  env PATH=/usr/bin:/bin "$BX" --norc -c 'head -n1 data; type head >/dev/null; hash; type -a head >/dev/null; hash'
check "hash NAME hashes the stub" $'hits\tcommand\n   0\tD/stub/head\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'hash head; hash'
check "system PATH: builtin in process" $'head is a shell builtin\nl1\nrc=0' \
  env PATH=/usr/bin:/bin "$BX" --norc -c 'type head; head -n1 data'
check "command -p: builtin" $'l1\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'command -p head -n1 data'
check "builtin NAME ignores PATH" $'l1\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'builtin head -n1 data'
check "enable -n then PATH" $'STUB-head\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'enable -n head; head -n1 data'
check "function before PATH" $'FN\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'head() { echo FN; }; head -n1 data'
check "shell builtins ignore PATH" $'x\ny\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'echo x; printf "y\n"; test 1 = 1; cd .; read v < data'
check "background: stub runs" $'STUB-head\nrc=0' \
  env PATH="$SP" "$BX" --norc -c 'head -n1 data & wait'
check "no image shim, empty PATH: builtin kept" $'l1\nrc=0' \
  env PATH=/r77-none "$BX" --norc -c 'head -n1 data'
check "non-executable file in PATH: builtin kept" $'l1\nrc=0' \
  env PATH="$d" "$BX" --norc -c 'head -n1 data'

# The image: /usr/sbin/NAME links to _bash_shim (a private stand-in that
# must not run), in a sandbox whose /usr/sbin is a fresh tmpfs.
printf '#!/bin/sh\necho SHIM-RAN\n' > "$d/img/_bash_shim"
chmod +x "$d/img/_bash_shim"
img() {
  bwrap --dev-bind / / --tmpfs /usr/sbin \
    --symlink "$d/img/_bash_shim" /usr/sbin/head \
    --symlink "$d/img/_bash_shim" /usr/sbin/cat \
    --chdir "$d" -- "$@"
}
if command -v bwrap >/dev/null && img /bin/true 2>/dev/null; then
  check "image: PATH without head is 127" $'BX: line 1: head: command not found\nrc=127' \
    img env PATH=/r77-none "$BX" --norc -c 'head -n1 data'
  check "image: type, command -v, hash agree" $'BX: line 1: type: head: not found\n1 1\nBX: line 1: hash: head: not found\nrc=1' \
    img env PATH=/r77-none "$BX" --norc -c 'type head; command -v head; echo $? $(type -t head >/dev/null; echo $?); hash head'
  check "image: shim in PATH runs the builtin" $'head is a shell builtin\nl1\nhits\tcommand\n   1\t/usr/sbin/head\nrc=0' \
    img env PATH=/usr/sbin "$BX" --norc -c 'type head; head -n1 data; hash'
  check "image: stub still wins" $'STUB-head\nrc=0' \
    img env PATH="$d/stub:/usr/sbin" "$BX" --norc -c 'head -n1 data'
  check "image: sort (no image shim) kept" $'l1\nl2\nrc=0' \
    img env PATH=/r77-none "$BX" --norc -c 'sort data'
else
  echo "utility-path-lookup: image part SKIPPED (bwrap cannot run)"
fi

printf 'utility-path-lookup: %s passed, %s failed\n' "$pass" "$failc"
[[ $failc == 0 ]]
