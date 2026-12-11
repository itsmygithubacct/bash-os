#!/bin/bash
# Describe a local range. The url is this repository. No remote host.
set -u
. /work/lib.sh
git_env
new_repo /tmp/rq
printf 'a\n' > /tmp/rq/a
git -C /tmp/rq add a
git -C /tmp/rq commit -q -m first
printf 'b\n' > /tmp/rq/b
git -C /tmp/rq add b
git -C /tmp/rq commit -q -m second
cd /tmp/rq
run_script pull /work/git-exec/git-request-pull HEAD~1 . || true
exit 0
