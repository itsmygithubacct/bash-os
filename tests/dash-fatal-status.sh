#!/usr/bin/env bash
# Fatal errors in dash mode keep their own status even under errexit.
set -eu
bin=$(realpath "${1:-out/bash}")
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cd "$d"
export LC_ALL=C
touch regular
ln -s loop loop
for shell in sh dash; do
    ln -s "$bin" "$shell"
    check() {
        local rc=0
        printf '%s\n' "$2" >script
        "./$shell" script >out 2>err || rc=$?
        if [[ $rc != "$1" || -s out ]]; then
            printf '%s returned %s instead of %s for %s\n' "$shell" "$rc" "$1" "$2" >&2
            cat out err >&2
            exit 1
        fi
    }
    check 2 'set -eu; echo "$missing_value"'
    check 2 'set -e; : "${missing_value:?required}"'
    check 2 'set -e; readonly value=ok; value=no'
    check 2 'unset 1bad; echo continued'
    grep -q 'bad variable name' err
    check 4 'return 4; echo continued'
    check 1 'false; return; echo continued'
    check 127 './regular/missing'
    check 127 './loop'
    env -i PATH=/usr/bin:/bin "./$shell" -c 'env; :' >out
    if grep '^_=' out; then exit 1; fi
    env -i PATH=/usr/bin:/bin _=keep "./$shell" -c ':; env; :' >out
    grep -qx '_=keep' out
done
