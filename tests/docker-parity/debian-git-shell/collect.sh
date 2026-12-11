#!/bin/bash
# Copy the Debian git shell tools and the libraries they source into
# tree/git-exec/. Does not copy the git binary or git-sh-i18n--envsubst.
set -euo pipefail
image=${1:-bash-os:parity-debian}
root=$(cd "$(dirname "$0")" && pwd)
execdir=$root/tree/git-exec
hooks=$root/tree/hooks
rm -rf "$execdir" "$hooks"
mkdir -p "$execdir" "$hooks"
docker run --rm --network none --entrypoint bash "$image" -c '
set -eu
cd /usr/lib/git-core
tar -cf - \
    git-difftool--helper \
    git-filter-branch \
    git-merge-octopus \
    git-merge-one-file \
    git-merge-resolve \
    git-mergetool \
    git-quiltimport \
    git-request-pull \
    git-subtree \
    git-sh-setup \
    git-sh-i18n \
    git-mergetool--lib \
    mergetools
' | tar -C "$execdir" -xf -
docker run --rm --network none --entrypoint bash "$image" -c '
set -eu
cd /usr/share/git-core/templates/hooks
: > /tmp/hooklist
for f in *.sample; do
    head -1 "$f" | grep -q "sh" || continue
    printf "%s\n" "$f" >> /tmp/hooklist
done
tar -cf - -T /tmp/hooklist
' | tar -C "$hooks" -xf -
cp -f "$root/git-wrapper.sh" "$execdir/git"
chmod 755 "$execdir/git" "$root/tree/show-diff" "$execdir"/git-* "$hooks"/* \
    "$root/collect.sh" "$root/run-parity.sh" "$root"/cases/*.sh 2>/dev/null || true
echo "collected $(find "$execdir" "$hooks" -type f | wc -l) files from $image"
