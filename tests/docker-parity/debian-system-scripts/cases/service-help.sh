#!/bin/bash
set -u
. /work/lib.sh
run_script service /work/files/usr/sbin/service --help || true
run_script invoke /work/files/usr/sbin/invoke-rc.d --help || true
exit 0
