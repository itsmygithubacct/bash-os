#!/bin/bash
# One side added a file. merge-one-file records that blob in the index.
set -u
. /work/lib.sh
git_env
new_repo /tmp/one
cd /tmp/one
git commit -q --allow-empty -m base
blob=$(printf 'added\n' | git hash-object -w --stdin)
run_script ours /work/git-exec/git-merge-one-file '' "$blob" '' only-ours '' 100644 '' || true
report_index
exit 0
