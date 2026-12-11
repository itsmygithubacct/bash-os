#!/bin/bash
# Syntax-check every collected Debian system script with the image shell.
set -u
walk() {
    dir=$1
    for f in "$dir"/*; do
        [ -e "$f" ] || continue
        if [ -d "$f" ]; then
            walk "$f"
        elif [ -f "$f" ]; then
            printf '%s\n' "$f"
        fi
    done
}
walk /work/files | sort | while read -r f; do
    "$BASH" -n "$f"
    printf '%s %s\n' "$?" "${f#/work/files}"
done
exit 0
