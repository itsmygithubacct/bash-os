#!/bin/bash
# sh -c keeps the shell while its last command runs, as dash does; bash -c
# lets that command take its place. Usage: sh-last-command.sh [BASH-OS]
set -u
candidate=${1:-out/bash}
candidate=$(realpath -- "$candidate") || exit 2
passed=0 failed=0
check () {
    local want=$1 name=$2 script=$3 got
    # the script prints its own process ID and the parent of its command
    got=$(exec -a "$name" "$candidate" -c "$script")
    [[ $got == *' '* ]] && got=$([[ ${got% *} == "${got#* }" ]] && echo child || echo same)
    if [[ $got == "$want" ]]; then
        passed=$((passed + 1))
    else
        failed=$((failed + 1))
        echo "FAIL: $name -c '$script': $got, not $want"
    fi
}
parent='/bin/bash -c "echo \$0 \$PPID" $$'
check child sh "$parent"
check child sh "true; $parent"
check child sh "{ $parent; }"
check child sh "true && $parent"
check same sh "exec $parent"
check same bash "$parent"
echo "sh-last-command: $passed passed, $failed failed"
((failed == 0))
