#!/bin/bash
# Rotate logs in the writable work tree. No chown, no compression, no dates.
set -u
. /work/lib.sh
savelog=/work/files/usr/bin/savelog
rm -rf /work/rot
mkdir -p /work/rot
printf 'alpha\n' > /work/rot/app
run_script first "$savelog" -l -q -c 3 /work/rot/app || true
printf 'beta\n' > /work/rot/app
run_script second "$savelog" -l -q -c 3 /work/rot/app || true
: > /work/rot/empty
run_script empty "$savelog" -l -q -n -c 3 /work/rot/empty || true
list_tree /work/rot
exit 0
