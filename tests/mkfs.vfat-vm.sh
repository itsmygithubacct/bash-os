#!/bin/bash
# Disposable test VM only. Overwrites both 512 MiB scratch disks.
set -eu -o pipefail
[[ -f /etc/hostname && ! -s /etc/hostname && -x ./bash ]] || exit 77
[[ $(realpath /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCH[AB] | sort) == $'/dev/sda\n/dev/sdb' &&
   $(< /sys/class/block/sda/size) == 1048576 && $(< /sys/class/block/sdb/size) == 1048576 ]] || exit 77
export LC_ALL=C TZ=UTC
compare () {
    mkfs.vfat --invariant -n TEST -v "$@" /dev/sda >ref
    ./bash -c 'PATH=; mkfs.vfat --invariant -n TEST -v "$@" /dev/sdb' bash "$@" >candidate
    diff -u ref <(sed s/sdb/sda/ candidate)
    cmp -n 4194304 /dev/sda /dev/sdb
    fsck.fat -n /dev/sdb
    ./bash -c 'PATH=; fsck.fat -n /dev/sda; fatlabel /dev/sdb'
}
compare
compare -I -F16
compare -I --mbr=no
compare -I -F32 -g32/63 -s4
compare -I -S4096
compare -I --mbr=no
mount /dev/sdb /mnt
trap 'umount /mnt' EXIT
if ./bash -c 'PATH=; mkfs.vfat /dev/sdb'; then exit 1; fi
umount /mnt
trap - EXIT
echo ',128M,0c' | sfdisk --wipe always /dev/sdb >/dev/null
if ./bash -c 'PATH=; mkfs.vfat /dev/sdb'; then exit 1; fi
./bash -c 'PATH=; mkfs.vfat --invariant -n PART /dev/sdb1'
fsck.fat -n /dev/sdb1
