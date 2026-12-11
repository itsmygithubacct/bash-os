#!/bin/bash
# Split a subdirectory of a local repository into its own commit.
set -u
. /work/lib.sh
git_env
new_repo /tmp/sub
mkdir /tmp/sub/sub
printf 'data\n' > /tmp/sub/sub/file
printf 'top\n' > /tmp/sub/top
git -C /tmp/sub add sub top
git -C /tmp/sub commit -q -m 'add prefix'
cd /tmp/sub
run_script split /work/git-exec/git-subtree split --prefix=sub || true
exit 0
