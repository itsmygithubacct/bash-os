#!/bin/bash
set -u
. /work/lib.sh
run_script egrep /work/files/usr/bin/egrep alpha /work/data/words.txt || true
run_script fgrep /work/files/usr/bin/fgrep 'alpha beta' /work/data/words.txt || true
run_script rgrep /work/files/usr/bin/rgrep beta /work/data || true
exit 0
