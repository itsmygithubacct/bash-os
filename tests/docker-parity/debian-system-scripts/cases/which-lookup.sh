#!/bin/bash
set -u
. /work/lib.sh
which=/work/files/usr/bin/which.debianutils
for name in cat grep sed awk gzip bash sh nosuch-tool; do
    run_script "which-$name" "$which" -a "$name" || true
done
exit 0
