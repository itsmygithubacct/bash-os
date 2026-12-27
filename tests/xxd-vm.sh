#!/bin/bash
# Disposable test VM only. Exercise output errors using the VM's full device.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && $(hostname) == localhost && -x /root/bash &&
   -b /dev/sda && -b /dev/sdb && -b /dev/vda &&
   $(cat /sys/block/sda/size) == 1048576 &&
   $(cat /sys/block/sdb/size) == 1048576 &&
   $(findmnt -no SOURCE /) == /dev/vda1 ]] || exit 77
export LC_ALL=C
ulimit -v 4000000 -t 60
check='
exec 2>&1
for options in "" "-p" "-i" "-b" "-e" "-r" "-r -p" "-r -b"; do
    printf "0: 01000001" | xxd $options - /dev/full
    echo "$options named $?"
    printf "0: 01000001" | xxd $options >/dev/full
    echo "$options redirected $?"
    printf abc | xxd $options - .
    echo "$options directory $?"
    xxd $options .
    echo "$options read $?"
done'
reference=$(timeout 10 /bin/bash -c "$check")
candidate=$(timeout 10 /root/bash -c "$check")
diff -u <(printf '%s\n' "$reference") <(printf '%s\n' "$candidate")
