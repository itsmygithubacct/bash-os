#!/bin/bash
# Import one quilt patch into a local repository.
set -u
. /work/lib.sh
git_env
new_repo /tmp/quilt
cd /tmp/quilt
git commit -q --allow-empty -m base
mkdir -p patches
cp /work/data/0001-add-hello.patch patches/
cp /work/data/series patches/series
run_script import /work/git-exec/git-quiltimport \
    --patches /tmp/quilt/patches --series /tmp/quilt/patches/series || true
printf 'LOG\n'
git log --format='%s | %an | %ae | %aI'
exit 0
