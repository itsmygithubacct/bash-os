#!/bin/bash
# VM only. Overwrites BOTH scratch disks and checks them with Debian parted.
set -euo pipefail
export LC_ALL=C
[[ -f /etc/hostname && ! -s /etc/hostname ]] || exit 77
for disk in sda sdb; do
    suffix=${disk:2}
    [[ -b /dev/$disk && $(cat "/sys/block/$disk/size") = 1048576 &&
       /dev/$disk -ef /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCH${suffix^^} ]] || exit 77
done
[[ -x ./bash && $(./bash -c 'type -t parted') = builtin ]] || exit 77
ours() { ./bash -c 'PATH=; parted "$@"' bash "$@"; }
compare() {
    local ref actual
    ref=$(parted -sm "$1" unit s print free)
    actual=$(ours -sm "$1" unit s print free)
    diff -u <(echo "$ref") <(echo "$actual")
}
ours -s /dev/sda mklabel gpt mkpart boot fat32 1MiB 32MiB set 1 esp on \
    mkpart data ext4 32MiB 80% set 2 lvm on disk_set pmbr_boot on
compare /dev/sda
parted -s /dev/sda name 2 volume
ours -s /dev/sda resizepart 2 100% align-check opt 1
compare /dev/sda
[[ $(cat /sys/block/sda/sda2/start) = 65536 ]]
ours -s /dev/sdb mklabel msdos mkpart primary 1MiB 32MiB set 1 boot on \
    mkpart extended 32MiB 100% mkpart logical 33MiB 80MiB mkpart logical 81MiB 100%
compare /dev/sdb
ours -s /dev/sdb rm 5 type 5 0x8e
compare /dev/sdb
[[ $(cat /sys/block/sdb/sdb5/start) = 165888 ]]
parted -s /dev/sdb mklabel gpt mkpart root 1MiB 100%
compare /dev/sdb
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for label in gpt msdos amiga bsd dvh mac pc98 sun atari loop; do
    img=$work/$label
    truncate -s 64M "$img"
    ours -s "$img" mklabel "$label"
    case $label in
        gpt|amiga|mac|pc98) args=(data) ;;
        msdos|dvh|atari) args=(primary) ;;
        *) args=() ;;
    esac
    if [[ $label != loop ]]; then
        ours -s "$img" mkpart "${args[@]}" ext4 4MiB 16MiB
    fi
    compare "$img"
    echo "$label passed"
done

# Compare the two readers on the same UUIDs and check that an unsuccessful
# resize leaves the on-disk table untouched.
img=$work/gpt
parted -sj "$img" unit s print free >"$work/ref"
ours -sj "$img" unit s print free >"$work/ours"
diff -u "$work/ref" "$work/ours"
if ours -s "$img" resizepart 1 8MiB 2>"$work/error"; then exit 1; fi
grep -q 'Shrinking a partition' "$work/error"
parted -sj "$img" unit s print free >"$work/after"
diff -u "$work/ref" "$work/after"
truncate -s 96M "$img"
ours -sf "$img" print >"$work/info" 2>"$work/warn"
grep -q 'Fixing, due to --fix' "$work/warn"
parted -sm "$img" unit s print free >"$work/ref" 2>"$work/warn"
[[ ! -s $work/warn ]]
grep -q '196574s:' "$work/ref"

for option in -l -ml -jl; do
    parted -s "$option" >"$work/ref"
    ours -s "$option" >"$work/ours"
    diff -u "$work/ref" "$work/ours"
done
printf 'unit s\nprint free\nquit\n' | parted >"$work/ref"
printf 'unit s\nprint free\nquit\n' | ours >"$work/ours"
diff -u "$work/ref" "$work/ours"
