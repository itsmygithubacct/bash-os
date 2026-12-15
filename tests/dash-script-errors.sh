#!/usr/bin/env bash
# Check script-open failures and relative exec diagnostics for the three names.
set -eu
bin=$(realpath "${1:-out/bash}")
test -x "$bin"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export LC_ALL=C
for name in sh dash bash; do ln -s "$bin" "$name"; done
export PATH="$tmp:$PATH"
printf '%s\n' 'sh ./missing.sh' > wrapper
check_status() {
    local want=$1 rc=0
    shift
    "$@" >out 2>err || rc=$?
    if [[ $rc != "$want" ]]; then
        printf '%s returned %d, expected %d\n' "$*" "$rc" "$want" >&2
        cat err >&2
        exit 1
    fi
}
for name in sh dash; do
    check_status 2 "$name" ./missing.sh
    check_status 2 "$name" -e ./missing.sh
    check_status 2 "$name" wrapper
    check_status 127 "$name" -c 'exec ./missing'
    grep -Fx "$name: 1: exec: ./missing: not found" err
done
check_status 127 bash ./missing.sh
check_status 127 bash --posix ./missing.sh
