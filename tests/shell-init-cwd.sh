#!/usr/bin/env bash
# tests/shell-init-cwd.sh [BINARY]
# r91-a3-003. A utility exec'd from a directory that was removed after cd
# (/bin/true, /bin/echo, date, env, xargs, awk) reaches the image's /bin
# shim, a "#!" bash script, and that shell's start-up getcwd failed with
# "shell-init: error retrieving current directory" on stderr, which the
# program it stands in for never prints. A shell started to run a file
# named _bash_shim (or a wrapper directly in /bash-os or /bash) now starts
# quietly; pwd run through the shim still reports the error, and a shell
# running any other script, or -c, still prints bash's start-up message.
# A private shim fixture is reached by absolute path; nothing outside a
# private directory changes.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'shell-init-cwd: missing %s\n' "$BX" >&2; exit 1; }

d=$(mktemp -d)
trap 'cd /; rm -rf "$d"' EXIT
mkdir "$d/bin"
cat > "$d/bin/_bash_shim" <<EOF
#!$BX
builtin "\${0##*/}" "\$@"
EOF
printf '#!%s\n"$@"\n' "$BX" > "$d/bin/other-script"
chmod 755 "$d/bin/_bash_shim" "$d/bin/other-script"
for n in true echo pwd; do ln -s _bash_shim "$d/bin/$n"; done
init='shell-init: error retrieving current directory: getcwd: cannot access parent directories: No such file or directory'

pass=0 fail=0
check(){
  if [[ $2 == "$3" ]]; then pass=$((pass + 1))
  else fail=$((fail + 1)); printf 'FAIL %s\nwant: %q\ngot:  %q\n' "$1" "$3" "$2"; fi
}
# run CMD...: "rc=N out=[STDOUT] err=[STDERR]" from inside a removed directory.
run(){
  local out err rc
  out=$( cd "$d" && mkdir gone && cd gone && rmdir "$d/gone" \
         && { "$@" 2>"$d/err"; echo "rc=$?"; } )
  err=$(<"$d/err")
  printf 'out=[%s] err=[%s]' "$out" "$err"
}

check 'shim true' "$(run "$d/bin/true")" $'out=[rc=0] err=[]'
check 'shim echo' "$(run "$d/bin/echo" hi)" $'out=[hi\nrc=0] err=[]'
check 'shim pwd keeps its error' "$(run "$d/bin/pwd")" \
  "out=[rc=1] err=[${init/shell-init/pwd}]"
check 'other script keeps shell-init' "$(run "$d/bin/other-script" true)" \
  "out=[rc=0] err=[$init]"
check 'bash -c keeps shell-init' "$(run "$BX" --norc -c true)" \
  "out=[rc=0] err=[$init]"
# In an existing directory the shim's shell still knows it.
check 'shim pwd in a directory' "$(cd "$d/bin" && env -u PWD "$d/bin/pwd" 2>&1)" "$d/bin"
check 'shim PWD in a directory' "$(cd "$d/bin" && env -u PWD "$d/bin/echo" x 2>&1 && "$d/bin/pwd" -L)" $'x\n'"$d/bin"

echo "shell-init-cwd: $pass passed, $fail failed"
[[ $fail == 0 ]]
