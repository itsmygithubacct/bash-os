#!/bin/bash-os
# Path entry for a shell builtin. exec and which only see files; the
# builtin still runs in this process.
name=${0##*/}
builtin "$name" "$@"
