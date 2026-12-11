#!/bin/bash
# Merge two local branches that touch different files.
set -u
. /work/lib.sh
git_env
new_repo /tmp/resolve
printf 'one\n' > /tmp/resolve/f
git -C /tmp/resolve add f
git -C /tmp/resolve commit -q -m one
git -C /tmp/resolve branch side
printf 'two\n' > /tmp/resolve/g
git -C /tmp/resolve add g
git -C /tmp/resolve commit -q -m two
git -C /tmp/resolve switch -q side
printf 'three\n' > /tmp/resolve/h
git -C /tmp/resolve add h
git -C /tmp/resolve commit -q -m three
base=$(git -C /tmp/resolve merge-base master side)
cd /tmp/resolve
run_script resolve /work/git-exec/git-merge-resolve "$base" -- HEAD master || true
report_index
exit 0
