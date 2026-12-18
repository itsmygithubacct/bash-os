#!/usr/bin/env bash
set -euo pipefail

if (( $# > 1 )) || [[ ${1:-} == --help || ${1:-} == -h ]]; then
    echo "Usage: $0 [checkout]  (defaults to this repository)"
    echo "Replaces both twin containers and clears their temporary /work files."
    exit "$(( $# > 1 ? 2 : 0 ))"
fi
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
exec "$here/test-parity.sh" --rebuild-bash-os "${1:-$here/../..}"
