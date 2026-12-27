#!/bin/bash
# Only in the disposable test VM. Overwrites both SATA scratch disks.
set -euo pipefail
export LC_ALL=C
[[ -f /etc/hostname && ! -s /etc/hostname ]] || exit 77
for drive in a b; do
    [[ -b /dev/sd$drive && $(cat /sys/block/sd$drive/size) == 1048576 ]] || exit 77
    [[ $(lsblk -dn -o SERIAL "/dev/sd$drive") == SCRATCH${drive^^} ]] || exit 77
done
[[ -x ./bash ]] || exit 77
./bash -c '[[ $(type -t sgdisk) == builtin && $(type -t gdisk) == builtin ]]'
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
run_suite() {
    local tool=$1 disk=$2
    local id=11111111-2222-3333-4444-55555555555
    "$tool" -c 'sgdisk -o -U "$1" -n1:0:+16M -t1:ef00 -c1:EFI -u1:"$2" -n2:0:+32M -c2:root -u2:"$3" "$4"' _ "${id}1" "${id}2" "${id}3" "$disk"
    "$tool" -c 'sgdisk -p -O -D -f -F -E -i1 -v "$1"' _ "$disk"
    "$tool" -c 'gdisk -l "$1"' _ "$disk"
    printf 'c\n2\ndata\nw\ny\n' | "$tool" -c 'gdisk "$1"' _ "$disk"
    "$tool" -c 'sgdisk -A2:set:60 -A2:show -i2 "$1"' _ "$disk"
    /usr/sbin/sgdisk -v -i2 "$disk"
    /usr/sbin/sfdisk -d "$disk"
}
run_suite /bin/bash /dev/sda >"$work/ref" 2>&1
run_suite ./bash /dev/sdb >"$work/os" 2>&1
sed 's|/dev/sdb|/dev/sda|g' "$work/os" >"$work/normalized"
diff -u "$work/ref" "$work/normalized"
cmp -n $((34 * 512)) /dev/sda /dev/sdb
cmp -i $((512 * 1024 * 1024 - 33 * 512)) /dev/sda /dev/sdb
./bash -c 'sgdisk -Z /dev/sdb'
/usr/sbin/sgdisk -Z /dev/sda
cmp -n $((34 * 512)) /dev/sda /dev/sdb
echo "GPT scratch disk checks passed"
