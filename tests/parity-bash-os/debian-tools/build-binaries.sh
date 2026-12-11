#!/bin/sh
# Compile the dd status fixer. Usage: build-binaries.sh [BINDIR]
set -eu
tools=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
bindir=${1:-$tools/bin}
mkdir -p "$bindir"
gcc -static -Os -s -o "$bindir/dd-status-fix" "$tools/dd-status-fix.c"
"$bindir/dd-status-fix" --units
