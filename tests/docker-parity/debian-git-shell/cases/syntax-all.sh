#!/bin/bash
# Syntax-check the collected git shell tools and the shell hook samples.
set -u
. /work/lib.sh
for f in /work/git-exec/* /work/hooks/*; do
    [ -f "$f" ] || continue
    printf '%s\n' "$f"
done | sort | while read -r f; do
    head -c 80 "$f" | grep -q 'sh' || continue
    "$BASH" -n "$f"
    printf '%s %s\n' "$?" "${f#/work/}"
done
exit 0
