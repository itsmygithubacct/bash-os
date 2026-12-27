#!/bin/bash
# VM only. This comparison sends raw TCP probes to loopback.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname &&
   -b /dev/sda && -b /dev/sdb &&
   /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHA -ef /dev/sda &&
   /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHB -ef /dev/sdb &&
   $(cat /sys/block/sda/size) == 1048576 &&
   $(cat /sys/block/sdb/size) == 1048576 ]] || exit 1
export LC_ALL=C
ulimit -v 4000000 -t 60
compare() {
    local shell status
    for shell in /bin/bash ./bash; do
        status=0
        timeout 10 "$shell" -c 'tcptraceroute "$@"' _ "$@" >"$work/out" 2>"$work/err" || status=$?
        {
            echo "$status"
            cat "$work/err"
            sed -E 's/[0-9]+\.[0-9]+ ms/TIME ms/g' "$work/out"
        } >"$work/$([[ $shell == ./bash ]] && echo builtin || echo debian)"
    done
    diff -u "$work/debian" "$work/builtin"
}
work=$(mktemp -d ./tcp.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
compare -nq1 127.0.0.1
compare -nq1 ::1
compare -nq1 -S 127.0.0.1 22
compare -nq1 -A 127.0.0.1 22
compare -nq1 -E 127.0.0.1 22
compare -nq1 -SAE 127.0.0.1 22
compare -nq1 -p 43123 -l 100 127.0.0.1 1
compare -nq1 -i lo -s 127.0.0.1 127.0.0.1 ssh
