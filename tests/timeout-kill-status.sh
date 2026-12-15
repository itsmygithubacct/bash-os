#!/usr/bin/env bash
# Only the sleep child of the noninteractive test shell may be killed.
set -eu
bin=$(realpath "${1:-out/bash}")
export LC_ALL=C
result=$("$bin" -c 'timeout -s KILL .2 sleep 3; echo "still here: $?"' 2>&1)
[[ $result == *Killed* && $result == *"still here: 137" ]]
