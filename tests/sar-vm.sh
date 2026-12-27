#!/bin/bash
# Run only in the disposable test VM. Writes sysstat archives and collects
# device counters. Copy this script and out/bash with vm put, then run it.
set -eu
if [[ ! -f /etc/hostname || -s /etc/hostname || $(hostname) != localhost ||
      ! -b /dev/sda || ! -b /dev/sdb ||
      $(cat /sys/block/sda/size) != 1048576 ||
      $(cat /sys/block/sdb/size) != 1048576 ||
      ! /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHA -ef /dev/sda ||
      ! /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHB -ef /dev/sdb ]]; then
    echo "Requires the disposable test VM" >&2
    exit 1
fi
export LC_ALL=C TZ=UTC S_TIME_FORMAT=ISO S_COLORS=never
ulimit -v 4000000 -t 60
binary=$PWD/bash
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
ours() {
    timeout 14 "$binary" -c 'PATH=; [[ $(type -t sar) == builtin ]] && sar "$@"' sar "$@"
}
compare() {
    timeout 14 /usr/bin/sar "$@" >expected
    ours "$@" >actual
    diff -u expected actual
}
timeout 14 /usr/bin/sar -o debian 1 2 >/dev/null
ours -o builtin 1 2 >/dev/null
for file in debian builtin; do
    sadf -H "$file" | grep -q 'A_CPU'
    compare -f "$file"
    compare -f "$file" -u ALL -P ALL
    compare -f "$file" -r ALL -S -H -q ALL
    compare -f "$file" -BbwWv -I SUM
    compare -f "$file" -n DEV,EDEV --iface=lo -p
    compare -f "$file" -d --dev=sda,sdb -x
    compare -f "$file" -u -P 0 --dec=1 1 1
    compare -f "$file" -u -P 0 1 2
    compare -f "$file" -i 2 -w
done
/usr/libexec/sysstat/sadc -C checkpoint debian
/usr/libexec/sysstat/sadc debian
ours -o debian 1 1 >/dev/null
timeout 14 /usr/bin/sar -o builtin 1 1 >/dev/null
compare -f debian -C -u -w
compare -f builtin -u -P ALL
for size in 0 5 76 420 2200; do
    head -c "$size" debian >partial
    ref=0
    result=0
    timeout 5 /usr/bin/sar -f partial >expected 2>err_ref || ref=$?
    ours -f partial >actual 2>err_os || result=$?
    [[ $ref == "$result" && ( $ref == 2 || $ref == 3 ) ]]
    diff -u err_ref err_os
    diff -u expected actual
done
echo "sar archive checks passed"
