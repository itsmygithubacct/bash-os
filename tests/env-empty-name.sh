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
echo PASS
