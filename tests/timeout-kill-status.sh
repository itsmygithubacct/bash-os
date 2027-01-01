#!/usr/bin/env bash
# Only the sleep child of the noninteractive test shell may be killed.
set -eu
bin=$(realpath "${1:-out/bash}")
export LC_ALL=C
result=$("$bin" -c 'timeout -s KILL .2 sleep 3; echo "still here: $?"' 2>&1)
printf -v report '%-27s%s' Killed 'timeout -s KILL .2 sleep 3'
[[ $result == *"$report"$'\n'"still here: 137" ]]
result=$("$bin" -c 's=$(timeout -s KILL .2 sleep 3 2>/dev/null; echo $?); echo "$s"' 2>&1)
[[ $result == 137 ]]
result=$("$bin" --posix -c 'timeout -s KILL .2 sleep 3; echo $?' 2>&1)
[[ $result == 137 ]]
