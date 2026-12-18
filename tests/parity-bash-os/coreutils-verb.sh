#!/bin/bash-os
# Path entry for a coreutils verb that is not its own builtin. The
# implementation stays in the coreutils builtin; exec and which only see a file.
name=${0##*/}
coreutils "$name" "$@"
