#!/bin/bash
set -u
. /work/lib.sh
run_script ldd /work/files/usr/bin/ldd --help || true
run_script ucf /work/files/usr/bin/ucf --help || true
exit 0
