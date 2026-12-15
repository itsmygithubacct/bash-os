#!/bin/bash
# GNU env accepts =VALUE even though Bash cannot bind an empty identifier.
# Exercise the standalone command path in a fresh shell with fixture data.
set -eu
shell=${1:?path to bash-os}
for command in env printenv; do
    for value in '=x' '=' '=two words' '=='; do
        for option in '' -0; do
            result=$(/usr/bin/env -i A=1 "$value" B=2 "$shell" --noprofile --norc -c '
                unset SHLVL PWD
                BASHOS_SHIM_COMMAND=$1=$1
                builtin "$@"
            ' test "$command" ${option:+"$option"} | od -An -tx1)
            expected=$(/usr/bin/env -i A=1 "$value" B=2 "/usr/bin/$command" ${option:+"$option"} | od -An -tx1)
            [[ $result == "$expected" ]] || { echo "FAIL $command $option $value"; exit 1; }
        done
    done
done
# An empty name in the full listing is not a valid lookup operand.
rc=0
value=$(/usr/bin/env -i '=x' A=1 "$shell" --noprofile --norc -c '
    BASHOS_SHIM_COMMAND=printenv=printenv
    builtin printenv ""
') || rc=$?
[[ $rc == 1 && -z $value ]]
# Bash reassigns _ on every command. Standalone shims must preserve the
# value they received, including an explicit empty value.
for value in foo '' 'a=b'; do
    for command in env printenv; do
        text=$(/usr/bin/env -i A=1 "_=$value" B=2 "$shell" --noprofile --norc -c '
            unset SHLVL PWD
            BASHOS_SHIM_COMMAND=$1=$1
            builtin "$1"
        ' test "$command")
        [[ $text == "A=1
_=$value
B=2" ]] || exit 1
    done
    text=$(/usr/bin/env -i "_=$value" "$shell" --noprofile --norc -c '
        BASHOS_SHIM_COMMAND=printenv=printenv
        builtin printenv _
    ')
    [[ $text == "$value" ]]
done
echo PASS
