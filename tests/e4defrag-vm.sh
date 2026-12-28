#!/bin/bash
# Disposable test VM ONLY. This formats the first scratch disk.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname ]] || exit 77
for disk in sda sdb; do
    [[ -b /dev/$disk && $(cat /sys/block/$disk/size) == 1048576 ]] || exit 77
done
[[ -x /root/bash && -b /dev/vda && $(cat /sys/block/vda/size) == 16777216 ]] || exit 77
export LC_ALL=C
work=$(mktemp -d)
trap 'cd /; if mountpoint -q "$work"; then umount "$work"; fi; rmdir "$work"' EXIT
mkfs.ext4 -q /dev/sda
# Place an allocated block directly after the first block of file.
printf 'sample\n' > /root/sample
debugfs -w -R 'write /root/sample /file' /dev/sda
e2fsck -fn /dev/sda
debugfs -w -R 'write /root/sample /gap' /dev/sda
e2fsck -fn /dev/sda
mount /dev/sda "$work"
cd "$work"
dd if=/dev/zero of=file bs=4096 seek=1 count=1 status=none
sync
cksum file > /root/before
e4defrag -c file > /root/ref
grep -q '2/1' /root/ref
/root/bash -c 'e4defrag -c file' > /root/ours
diff -u /root/ref /root/ours
/root/bash -c 'e4defrag -v file'
cksum file | cmp /root/before -
e4defrag -cv file > /root/ref
grep -q "1/1" /root/ref
/root/bash -c 'e4defrag -cv file' > /root/ours
diff -u /root/ref /root/ours
mkdir sub
(cd sub && /root/bash -c 'mklost+found')
[[ $(stat -c '%a %s' sub/lost+found) == '700 49152' ]]
cd /
umount "$work"
e2fsck -fn /dev/sda
