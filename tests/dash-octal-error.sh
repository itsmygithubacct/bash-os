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
for value in 08 12x xx; do
    rc=0
    ./dash -c 'printf "%d\n" "$1"' dash "$value" >out 2>err || rc=$?
    [[ $rc == 1 ]]
    case $value in
        xx) grep -Fq 'xx: expected numeric value' err ;;
        *) grep -Fq "$value: not completely converted" err ;;
    esac
    if [[ $value == 12x ]]; then [[ $(cat out) == 12 ]]; else [[ $(cat out) == 0 ]]; fi
done
[[ $(./dash -c 'echo $((9223372036854775808))') == 9223372036854775807 ]]
[[ $(./dash -c 'echo $((-9223372036854775808))') == -9223372036854775807 ]]
[[ $(./dash -c 'echo $((0xffffffffffffffff))') == 9223372036854775807 ]]
[[ $(./dash -c 'echo $((9223372036854775807+1))') == -9223372036854775808 ]]
[[ $(./dash -c 'v=-9223372036854775808; echo $((v))') == -9223372036854775808 ]]
./dash -c 'printf "%d %u %x %f\n" "" "" "" ""' >out 2>err
[[ ! -s err && $(cat out) == '0 0 0 0.000000' ]]
rc=0
./dash -c 'echo $(( 5 + $(printf "") ))' >out 2>err || rc=$?
[[ $rc == 2 && ! -s out ]]
grep -Fq 'arithmetic expression: expecting primary: " 5 +  "' err
for expression in '' ' ' '   '; do
    rc=0
    ./dash -c "echo \$(($expression))" >out 2>err || rc=$?
    [[ $rc == 2 && ! -s out ]]
    grep -Fq "arithmetic expression: expecting primary: \"$expression\"" err
done
rc=0
./dash -n -c 'case x in a b) :;; esac' >out 2>err || rc=$?
[[ $rc == 2 && ! -s out ]]
grep -Fq 'word unexpected (expecting ")")' err
