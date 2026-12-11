#!/bin/bash
# The sample commit-msg hook accepts a plain message and rejects a
# duplicate Signed-off-by line.
set -u
. /work/lib.sh
git_env
printf 'hello\n' > /tmp/msg-ok
run_script ok /work/hooks/commit-msg.sample /tmp/msg-ok || true
printf 'Signed-off-by: A <a@b.c>\nSigned-off-by: A <a@b.c>\n' > /tmp/msg-dup
run_script duplicate /work/hooks/commit-msg.sample /tmp/msg-dup || true
exit 0
