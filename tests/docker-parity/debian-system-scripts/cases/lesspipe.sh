#!/bin/bash
set -u
. /work/lib.sh
run_script text /work/files/usr/bin/lesspipe /work/data/words.txt || true
run_script gzip /work/files/usr/bin/lesspipe /work/data/sample.gz || true
exit 0
