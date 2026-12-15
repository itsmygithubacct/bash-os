#!/usr/bin/env bash
# Compare invalid octal diagnostics, including retained expression whitespace.
set -eu
export LC_ALL=C
bin=$(realpath "${1:-out/bash}")
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cd "$d"
ln -s "$bin" dash
for expression in 08 09 018 '1+08' '08+5' ' 08 '; do
    rc=0
    ./dash -c "echo \$(( $expression ))" >out 2>err || rc=$?
    [[ $rc == 2 && ! -s out ]]
    grep -Fq "arithmetic expression: expecting EOF: \" $expression \"" err
done
[[ $(./dash -c 'echo $((017))') == 15 ]]
