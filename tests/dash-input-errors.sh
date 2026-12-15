#!/usr/bin/env bash
# dash handles EISDIR like EOF and reports status 2 for redirected groups.
set -eu
bin=$(realpath "${1:-out/bash}")
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cd "$d"
export LC_ALL=C
for name in dash sh bash; do
    ln -s "$bin" "$name"
    if [[ $name == bash ]]; then expected=1; else expected=2; fi
    for cmd in 'while read x; do :; done' '(echo no)' '{ echo no; }' 'if true; then echo no; fi'; do
        got=$("./$name" -c "$cmd <missing; echo \$?" 2>err)
        [[ $got == "$expected" && -s err ]] || { echo "$name $cmd: got $got"; exit 1; }
    done
    got=$("./$name" -c 'x=old; read -r x <.; echo "$?:$x"' 2>err)
    if [[ $name == bash ]]; then
        [[ $got == 1:old && -s err ]]
    else
        [[ $got == 1: && ! -s err ]]
    fi
done
