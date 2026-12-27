#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# VM only. Debian Scalar may install a maintenance schedule. Delete operates
# only on a fresh disposable enlistment created by the test.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && -x ./bash &&
   $(lsblk -bdno SIZE,SERIAL /dev/sda /dev/sdb | sort) == $'536870912 SCRATCHA\n536870912 SCRATCHB' ]] || exit 77
binary=$PWD/bash
top=$(mktemp -d /srv/fixture.XXXXXXXX)
for shell in /usr/bin/bash "$binary"; do
    mkdir "$top/work"
    cd "$top/work"
    export HOME=$PWD GIT_CONFIG_NOSYSTEM=1
    git init -q -b main source
    mkdir source/sub
    echo content >source/sub/data
    echo root >source/root
    git -C source add .
    git -C source -c user.name=x -c user.email=x@example.com commit -qm initial
    git -C source config uploadpack.allowFilter true
    timeout 60 "$shell" -e -c '
        scalar clone --full-clone --no-tags --single-branch "file://$PWD/source" enlist
        test -f enlist/src/sub/data
        scalar register enlist
        test "$(scalar list)" = "$PWD/enlist/src"
        scalar run config enlist
        test "$(git -C enlist/src config index.version)" = 4
        scalar reconfigure --all
        old=$(git -C enlist/src rev-parse origin/main)
        git -C source -c user.name=x -c user.email=x@example.com commit -qm another --allow-empty
        scalar run fetch enlist
        test "$(git -C enlist/src rev-parse origin/main)" = "$old"
        test "$(git -C enlist/src rev-parse refs/prefetch/remotes/origin/main)" = "$(git -C source rev-parse HEAD)"
        scalar run commit-graph enlist
        git -C enlist/src commit-graph verify
        scalar diagnose enlist
        test -f enlist/.scalarDiagnostics/git-diagnostics-*.zip
        scalar unregister enlist
        test -z "$(scalar list)"
        scalar register enlist
        scalar delete enlist
        test ! -e enlist
        test -z "$(scalar list)"
        scalar clone --no-src "file://$PWD/source" sparse
        test -f sparse/root
        test ! -e sparse/sub/data
        scalar delete sparse
    '
    cd "$top"
    mv work "$(basename "$shell")-$RANDOM"
    echo "Scalar lifecycle passed"
done
