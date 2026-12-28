#!/bin/bash
# Disposable test VM only. Rebuild the installed conversion module cache.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && -b /dev/sda && -b /dev/sdb &&
   $(< /sys/block/sda/size) == 1048576 && $(< /sys/block/sdb/size) == 1048576 &&
   -b /dev/vda && $(< /sys/block/vda/size) == 16777216 ]] || exit 77
ulimit -v 4000000 -t 60
export LC_ALL=C
work=$(mktemp -d)
cd "$work"
cache=/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache
timeout 60 /usr/sbin/iconvconfig
mv "$cache" expected
timeout 60 /root/bash -c 'iconvconfig'
cmp expected "$cache"
