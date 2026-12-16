#!/bin/bash
# Run the collected Debian system scripts through the dual Docker parity runner.
set -u
root=$(cd "$(dirname "$0")/../../.." && pwd)
ws=${PARITY_WORKSPACE:-/home/pleb/projects/fix-0.1.5/debian-script-parity}
fix=$root/tests/docker-parity/debian-system-scripts/tree
candidate=${PARITY_CANDIDATE:-bash-os:parity-bash-os-tools}
mkdir -p "$ws"
cd "$root"
fail=0
for case in "$root"/tests/docker-parity/debian-system-scripts/cases/*.sh; do
    name=$(basename "$case" .sh)
    printf '==== %s ====\n' "$name"
    if python3 scripts/docker-parity.py run --candidate "$candidate" --workspace "$ws" --fixture "$fix" --script "$case" --timeout 90; then
        printf 'PASS %s\n' "$name"
    else
        printf 'FAIL %s\n' "$name"
        fail=1
    fi
done
printf 'workspace %s\n' "$ws"
exit "$fail"
