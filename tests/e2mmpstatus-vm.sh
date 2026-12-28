#!/bin/bash
# Disposable test VM ONLY. Formats the second scratch disk with MMP.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname ]] || exit 77
for disk in sda sdb; do
    [[ -b /dev/$disk && $(cat /sys/block/$disk/size) == 1048576 ]] || exit 77
done
[[ -x /root/bash && -b /dev/vda && $(cat /sys/block/vda/size) == 16777216 ]] || exit 77
export LC_ALL=C TZ=UTC
mke2fs -q -t ext4 -O mmp /dev/sdb
e2fsck -fn /dev/sdb
for opt in '' '-i'; do
    e2mmpstatus $opt /dev/sdb > /root/ref
    /root/bash -c 'e2mmpstatus $1 /dev/sdb' test "$opt" > /root/ours
    diff -u /root/ref /root/ours
done
