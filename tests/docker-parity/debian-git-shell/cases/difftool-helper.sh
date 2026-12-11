#!/bin/bash
# Launch a stand-in diff tool through git-difftool--helper.
set -u
. /work/lib.sh
git_env
new_repo /tmp/diff
cd /tmp/diff
git commit -q --allow-empty -m base
printf 'old\n' > /tmp/oldf
printf 'new\n' > /tmp/newf
export GIT_DIFFTOOL_NO_PROMPT=1
export GIT_DIFFTOOL_EXTCMD=/work/show-diff
run_script helper /work/git-exec/git-difftool--helper \
    file /tmp/oldf aaaa 100644 /tmp/newf bbbb 100644 || true
exit 0
