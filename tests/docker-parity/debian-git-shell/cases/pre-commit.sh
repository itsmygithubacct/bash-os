#!/bin/bash
# The sample pre-commit hook checks the staged names in a local repository.
set -u
. /work/lib.sh
git_env
new_repo /tmp/hook
printf 'ascii\n' > /tmp/hook/a
git -C /tmp/hook add a
cd /tmp/hook
run_script pre-commit /work/hooks/pre-commit.sample || true
exit 0
