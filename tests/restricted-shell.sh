#!/usr/bin/env bash
# tests/restricted-shell.sh [BINARY]
# In a restricted shell (rbash, -r, --restricted, set -r) a program runs only
# when PATH leads to it, also one that is built into the shell. An account is
# limited so with a PATH of a few links. The builtins of bash itself stay.
# Everything lies in a private directory that is removed at the end.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'restricted-shell: missing %s\n' "$BX" >&2; exit 1; }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir "$d/bin" "$d/home"
ln -s "$BX" "$d/bash"; ln -s "$BX" "$d/rbash"
echo secret > "$d/f"
# One allowed program with the name of a builtin, and one script without "#!".
# The first reads its input to the end, so what the other side of a pipe says
# comes before its own line.
printf '#!%s\nwhile read -r; do :; done; echo "allowed: $*"\n' "$BX" > "$d/bin/head"
printf 'echo "script ${-//[!r]}"; cd / && pwd\n' > "$d/bin/plain"
printf 'cat f\necho sourced\n' > "$d/bin/lines"
printf 'echo "profile ${-//[!r]}"; PATH=%s/bin\n' "$d" > "$d/home/.bash_profile"
chmod +x "$d/bin/head" "$d/bin/plain"

pass=0 failc=0
check() { # NAME WANT GOT
  if [[ $3 == "$2" ]]; then pass=$((pass+1)); else failc=$((failc+1)); printf 'FAIL %s\n  want: %q\n  got:  %q\n' "$1" "$2" "$3"; fi
}
# Output, messages without the place, and status of a command line.
run() { ( cd "$d" && env -i PATH="$d/bin" HOME="$d/home" LC_ALL=C "$@" 2>&1 < /dev/null | /usr/bin/sed -E 's/^[^ ]*(bash|environment|lines): (line [0-9]+: )?//'; echo "rc=${PIPESTATUS[0]}" ) }
r() { run "$d/rbash" --norc -c "$1"; }
none=$'cat: command not found\nrc=127'

check 'rbash' "$none" "$(r 'cat f')"
check '-r' "$none" "$(run "$d/bash" -r -c 'cat f')"
check '--restricted' "$none" "$(run "$d/bash" --restricted -c 'cat f')"
check 'set -r' "$none" "$(run "$d/bash" -c $'set -r\ncat f')"
check 'set -r after a use' $'secret\n'"$none" "$(run "$d/bash" -c $'cat f; set -r\ncat f')"
check 'not restricted' $'secret\nrc=0' "$(run "$d/bash" -c 'cat f')"
check 'awk' $'awk: command not found\nrc=127' "$(r $'awk \'BEGIN{system("cd /tmp && pwd")}\'')"
check 'PATH leads to it' $'allowed: -1 f\nrc=0' "$(r 'head -1 f')"
check 'command' "$none" "$(r 'command cat f')"
check 'builtin' $'builtin: cat: not a shell builtin\nrc=1' "$(r 'builtin cat f')"
check 'builtin with a program in PATH' $'builtin: head: not a shell builtin\nrc=1' "$(r 'builtin head f')"
check 'a function' "$none" "$(r 'f() { cat f; }; f')"
check 'a substitution' $'cat: command not found\n[]\nrc=0' "$(r 'x=$(cat f); echo "[$x]"')"
check 'a pipeline' $'cat: command not found\nallowed: \nrc=0' "$(r 'cat f | head')"
check 'a trap' "$none" "$(r 'trap "cat f; exit 127" EXIT')"
check 'a file read with .' $'cat: command not found\nsourced\nrc=0' "$(r '. lines')"
check 'a wrapper' $'env: command not found\nrc=127' "$(r 'env sh -c "cat f"')"
check 'its other name' $'coreutils: command not found\nrc=127' "$(r 'coreutils cat f')"
check 'one of our own' $'gpu: command not found\nrc=127' "$(r 'gpu')"
check 'type' $'type: cat: not found\nfile\nbuiltin\nrc=1' "$(r 'type cat; type -t cat head cd')"
check 'hash' $'hash: cat: not found\nrc=1' "$(r 'hash cat')"
check 'enable' $'enable: cat: not a shell builtin\nrc=1' "$(r 'enable cat')"
check 'enable -f' $'enable: restricted\nrc=1' "$(r 'enable -f ./x.so x')"
check 'lists' $'head\nrc=0' "$(r 'compgen -c hea; compgen -b hea; compgen -A enabled awk; [[ $(enable) != *"enable cat"* ]]')"
check 'help' $'help: no help topics match `awk\'.  Try `help help\' or `man -k awk\' or `info awk\'.\nrc=1' "$(r 'help awk')"
check 'help for a word of the shell' $'for - Execute commands for each member in a list.\nrc=0' "$(r 'help -d for')"
check 'builtins of bash' $'a 0 0 0\nrc=0' "$(r 'printf "%s " a; test -e f; echo $? $(kill -0 $$; echo $?) $(true; echo $?)')"
check 'cd' $'cd: restricted\nrc=1' "$(r 'cd /')"
check 'PATH' $'PATH: readonly variable\nrc=1' "$(r 'PATH=/bin; cat f')"
check 'the environment' "$none" "$(run /usr/bin/env BASH_LOADABLES_PATH="$d" "$d/rbash" -c 'cat f')"
check 'a script' $'script \n/\nrc=0' "$(r 'plain')"
check 'login shell' $'profile \ncat: command not found\nrc=127' "$(run /usr/bin/env PATH=/usr/bin:/bin "$d/rbash" -l -c 'cat f')"

printf 'restricted-shell: %d passed, %d failed\n' "$pass" "$failc"
exit $((failc > 0))
