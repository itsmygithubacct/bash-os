#!/bin/bash
# VM only. Compare netstat with private proc files in a temporary chroot.
set -eu
export LC_ALL=C
[[ -f /etc/hostname && ! -s /etc/hostname &&
   $(lsblk -dn -o SERIAL /dev/sda) == SCRATCHA &&
   $(lsblk -dn -o SERIAL /dev/sdb) == SCRATCHB &&
   $(cat /sys/block/sda/size) == 1048576 &&
   $(cat /sys/block/sdb/size) == 1048576 ]] || exit 77
ulimit -v 4000000 -t 60
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir -p "$dir/proc/net"
cp "${1:-./bash}" "$dir/bash"
cp --parents /usr/bin/netstat $(ldd /usr/bin/netstat "$dir/bash" | grep -oE '/[^ ]+' | grep -v ':$' | sort -u) "$dir"
compare_stats() {
    timeout 5 chroot "$dir" /usr/bin/netstat "$@" >"$dir/expected"
    timeout 5 chroot "$dir" /bash -c 'netstat "$@"' bash "$@" >"$dir/actual"
    diff -u "$dir/expected" "$dir/actual"
}
cd "$dir/proc/net"
printf 'Ip: InReceives OutNoRoutes\nIp:  0   7\nTcp: CurrEstab InSegs\nTcp: 0  1\n' >snmp
printf 'TcpExt: TCPHPHits TCPTimeouts\nTcpExt: 0  3\n' >netstat
compare_stats -s
for file in snmp netstat; do
    awk 'NR%2==0 {for(i=2;i<=NF;i++) $i=i-1} {print}' "/proc/net/$file" >"$file"
done
for options in -s -st -su -sw; do compare_stats "$options"; done
awk '{$2=NR; print}' /proc/net/snmp6 >snmp6
compare_stats -s6
