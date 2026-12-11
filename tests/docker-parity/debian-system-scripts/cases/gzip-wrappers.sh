#!/bin/bash
set -u
. /work/lib.sh
run_script zcat /work/files/usr/bin/zcat /work/data/sample.gz || true
run_script gunzip /work/files/usr/bin/gunzip -c /work/data/sample.gz || true
run_script zgrep /work/files/usr/bin/zgrep hello /work/data/sample.gz || true
run_script zdiff /work/files/usr/bin/zdiff /work/data/sample.gz /work/data/sample.gz || true
run_script zcmp /work/files/usr/bin/zcmp /work/data/sample.gz /work/data/sample.gz || true
exit 0
