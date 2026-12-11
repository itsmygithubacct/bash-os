#!/bin/bash
set -u
. /work/lib.sh
helper=/work/files/usr/bin/dpkg-maintscript-helper
run_script help "$helper" help || true
run_script supports-rm "$helper" supports rm_conffile || true
run_script supports-missing "$helper" supports not-a-command || true
exit 0
