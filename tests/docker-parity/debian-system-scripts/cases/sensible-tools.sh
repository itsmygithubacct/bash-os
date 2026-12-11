#!/bin/bash
set -u
. /work/lib.sh
export PAGER=cat EDITOR=cat
run_script pager /work/files/usr/bin/sensible-pager /work/data/words.txt || true
run_script editor /work/files/usr/bin/sensible-editor /work/data/words.txt || true
exit 0
