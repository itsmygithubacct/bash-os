#!/bin/bash
# bzip2 and xz wrappers from the essential compression packages.
set -u
. /work/lib.sh
run_script bzgrep /work/files/usr/bin/bzgrep hello /work/data/sample.gz || true
run_script xzgrep /work/files/usr/bin/xzgrep hello /work/data/sample.gz || true
exit 0
