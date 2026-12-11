#!/bin/bash-os
# Run the dd builtin and replace its unit text with the GNU forms.
set -u
err=$(mktemp /tmp/dd-status.XXXXXX)
trap 'rm -f "$err"' EXIT
# BASH_ENV disabled the builtin so this file could be found. Turn it
# back on for the real copy.
enable dd
builtin dd "$@" 2>"$err"
rc=$?
/usr/lib/bash-os/dd-status-fix <"$err" >&2
exit "$rc"
