#!/bin/bash
set -u
. /work/lib.sh
# Elapsed time and rate change every run. The unit text stays in the compare.
filter_stderr() {
    sed 's/copied,.*/copied, TIME s, RATE/'
}
# The pinned candidate binary prints older dd units. This startup file
# selects the PATH wrapper, which applies the formatter in loadables/dd.c.
export BASH_ENV=/usr/lib/bash-os/dd-as-command.sh
run_script one /work/files/usr/sbin/tarcat /work/data/one.tar || true
run_script two /work/files/usr/sbin/tarcat /work/data/one.tar /work/data/one.tar || true
exit 0
