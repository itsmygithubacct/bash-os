#!/bin/bash
set -u
. /work/lib.sh
# Elapsed time and rate change every run. The unit text stays in the compare.
filter_stderr() {
    sed 's/copied,.*/copied, TIME s, RATE/'
}
run_script one /work/files/usr/sbin/tarcat /work/data/one.tar || true
run_script two /work/files/usr/sbin/tarcat /work/data/one.tar /work/data/one.tar || true
exit 0
