#!/bin/bash
# VM only. Run with vm sh < tests/lsusb-vm.sh after copying out/bash.
set -u
[[ -f /etc/hostname && ! -s /etc/hostname ]] || exit 125
for disk in sda sdb; do
    [[ -b /dev/$disk && $(< /sys/block/$disk/size) == 1048576 ]] || exit 125
done
[[ /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHA -ef /dev/sda &&
   /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHB -ef /dev/sdb ]] || exit 125
export LC_ALL=C
ulimit -v 4000000 -t 60
work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
cases=0 failed=0
compare() {
    local ref=0 os=0
    ((cases++))
    timeout 10 lsusb "$@" </dev/null >"$work/ref" 2>"$work/err" || ref=$?
    timeout 10 ./bash -c 'PATH=; lsusb "$@"' bash "$@" </dev/null >"$work/os" 2>"$work/oserr" || os=$?
    if [[ $ref != "$os" || $ref -ge 124 ]] || ! cmp -s "$work/ref" "$work/os" || ! cmp -s "$work/err" "$work/oserr"; then
        echo "FAIL lsusb $* (Debian $ref, builtin $os)"
        ((failed++))
    fi
}
# Wake the HID devices first so both reads see the same suspend flags.
timeout 10 lsusb -v >/dev/null 2>&1 || exit 1
compare
compare --
for opt in -v -vv -vvv -t -tv -tvv -tvvv --tree --verbose --tr --verb; do
    compare "$opt"
done
for arg in '' 1 2 3 0 99 : 1: 2: :1 :2 1:2 001:003 1:99 x 2x 1:2:3 -1; do
    compare -s "$arg"
done
for arg in : 1d6b: :0002 :0003 1D6B:0002 0627: ffff:ffff x:y 0x1d6b:2; do
    compare -d "$arg"
done
compare -s 1: -s :2
compare -s 1:2 -s :
compare -v -s 99
compare -v -d 0627:
compare --tree --verbose --verbose
compare -s 9999999999999999999999999999
compare -d 1d6b: -d :0003
compare -s1 -d1d6b:
compare -s99 -t
compare -t -d ffff:ffff
compare -t -D /missing
compare -D /dev/bus/usb/001/002 -s 99
compare -D /dev/bus/usb/001/002 -D /missing
compare -D /missing
compare -D /dev/null
for node in /dev/bus/usb/*/*; do
    compare -D "$node"
    compare -vD "$node"
done
echo "$cases comparisons, $failed differences"
((failed == 0))
