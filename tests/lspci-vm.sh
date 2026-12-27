#!/bin/bash
# Only for the disposable Debian test VM. Run with vm sh < tests/lspci-vm.sh.
# These cases read PCI configuration registers on the live virtual hardware.
set -eu
if [[ ! -f /etc/hostname || -s /etc/hostname ||
      ! -b /dev/sda || ! -b /dev/sdb ||
      ! /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHA -ef /dev/sda ||
      ! /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHB -ef /dev/sdb ||
      $(< /sys/class/block/sda/size) != 1048576 ||
      $(< /sys/class/block/sdb/size) != 1048576 ]]; then
    echo "Requires the disposable PCI test VM" >&2
    exit 1
fi
export LC_ALL=C
test -x ./bash
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
compare() {
    printf 'lspci %s\n' "$*"
    timeout 15 /usr/bin/lspci "$@" >"$work/ref" 2>"$work/referr"
    timeout 15 ./bash --norc --noprofile -c 'PATH=; lspci "$@"' _ "$@" >"$work/os" 2>"$work/oserr"
    diff -u "$work/ref" "$work/os"
    diff -u "$work/referr" "$work/oserr"
}
compare
for opt in -n -nn -D -m -mm -mnn -vmm -vm -vmmk -k -nnk -t -tv -tvnn -P -PP -x -b -bn -v -vv -vvv -bvv -vnn -xxx -xxxx; do
    compare "$opt"
done
compare -A linux-proc
compare -A linux-sysfs
compare -s 0:0
compare -s .1
compare -d ::02xx
compare -d 8086:
