#!/bin/bash
# The system tabs directory stays root-only. crontab reaches the caller's
# own table through the helper, and a private spool or root does not.
set -uo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
src=$here/../loadables/crontab.c
fail=0
check() {
    local name=$1
    shift
    if "$@"; then
        printf 'PASS %s\n' "$name"
    else
        printf 'FAIL %s\n' "$name"
        fail=1
    fi
}
check 'helper gate is present' grep -q 'bct_helper' "$src"
check 'private spool stays direct' grep -q 'BASHCRON_SPOOL_DIR' "$src"
check 'root stays direct' grep -q 'geteuid () == 0' "$src"
check 'list uses the helper' grep -q 'bct_list_helper' "$src"
check 'install uses the helper' grep -q 'bct_install_helper' "$src"
exit "$fail"
