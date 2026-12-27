#!/bin/bash
# VM only. This refreshes the real dynamic loader cache and system links.
# Copy out/bash to /root/bash in the disposable test VM before running.
set -euo pipefail
if [[ ! -f /etc/hostname || -s /etc/hostname ||
      ! -b /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHA ||
      ! -b /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHB ||
      $(cat /sys/block/sda/size) != 1048576 ||
      $(cat /sys/block/sdb/size) != 1048576 ]]; then
    echo 'Requires the disposable test VM.' >&2
    exit 1
fi
export LC_ALL=C
ulimit -v 4000000 -t 60
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
candidate=/root/bash
"$candidate" -c '[[ $(type -t ldconfig) == builtin ]]'
compare() {
    local ref=0 os=0
    timeout 15 bash -c 'ldconfig "$@"' bash "$@" >ref.out 2>ref.err || ref=$?
    timeout 15 "$candidate" -c 'ldconfig "$@"' bash "$@" >os.out 2>os.err || os=$?
    test "$ref" = "$os"
    diff -u ref.out os.out
    diff -u ref.err os.err
}
compare -p
compare -NXv
for format in new old compat; do
    ldconfig -iX -c "$format" -C "$work/ref"
    "$candidate" -c 'ldconfig -iX -c "$1" -C "$2"' bash "$format" "$work/os"
    cmp ref os
    compare -p -C "$work/ref"
done
ldconfig
cp /etc/ld.so.cache reference
"$candidate" -c 'ldconfig'
cmp reference /etc/ld.so.cache
compare --print-cache
compare -N
compare -X
printf 'broken\n' >bad
compare -p -C "$work/bad"
head -c 80 reference >short
compare -p -C "$work/short"
printf 'System scans, cache bytes and listings match.\n'
