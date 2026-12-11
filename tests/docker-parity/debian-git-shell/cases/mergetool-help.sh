#!/bin/bash
# List mergetool names. No graphical tool is installed, so none are offered.
set -u
. /work/lib.sh
git_env
new_repo /tmp/tool
cd /tmp/tool
git commit -q --allow-empty -m base
run_script help /work/git-exec/git-mergetool --tool-help || true
exit 0
