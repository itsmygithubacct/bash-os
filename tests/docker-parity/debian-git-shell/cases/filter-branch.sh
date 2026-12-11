#!/bin/bash
# Rewrite one local commit message. Elapsed-time text is not compared.
set -u
. /work/lib.sh
git_env
filter_stdout() {
    sed 's/\r//g; s/ ([0-9][0-9]* seconds passed, remaining [0-9][0-9]* predicted)//g'
}
new_repo /tmp/filt
printf 'alpha\n' > /tmp/filt/a
git -C /tmp/filt add a
git -C /tmp/filt commit -q -m 'say alpha'
cd /tmp/filt
run_script rewrite /work/git-exec/git-filter-branch -f \
    --msg-filter 'sed "s/alpha/ALPHA/"' HEAD || true
printf 'LOG %s\n' "$(git log -1 --format='%s %an %ae %aI %cn %ce %cI')"
exit 0
