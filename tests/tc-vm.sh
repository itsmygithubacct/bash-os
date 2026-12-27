#!/bin/bash
# VM ONLY. Run with Bash after copying out/bash to /root/bash in the test VM.
set -eu
# The SATA devices can be discovered in either order.
disk_a=/dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHA
disk_b=/dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHB
[[ -f /etc/hostname && ! -s /etc/hostname &&
   -b /dev/sda && -b /dev/sdb && -b /dev/vda &&
   (( /dev/sda -ef $disk_a && /dev/sdb -ef $disk_b ) ||
    ( /dev/sda -ef $disk_b && /dev/sdb -ef $disk_a )) &&
   $(< /sys/block/sda/size) == 1048576 && $(< /sys/block/sdb/size) == 1048576 ]] ||
    { echo 'Requires the disposable test VM' >&2; exit 1; }
ulimit -v 4000000 -t 60
export LC_ALL=C
[[ $(/root/bash -c 'type -t tc') == builtin ]]
work=$(mktemp -d)
dev=tctest$$
ip link add "$dev" type dummy
trap 'ip link del "$dev"; rm -rf "$work"' EXIT
cd "$work"
printf abc > short
tested=0 failed=0
run() {
    local rc=0
    timeout 5 "$@" </dev/null 2>&1 || rc=$?
    echo "= $rc"
}
compare() {
    tested=$((tested+1))
    if ! diff -u ref os; then
        echo "Failed $*"
        failed=$((failed+1))
    fi
}
check() {
    run /usr/sbin/tc "$@" >ref
    run /root/bash -c 'tc "$@"' tc "$@" >os
    compare "$@"
}
# Apply each change to the same device from the same initial state. Compare
# Debian's interpretation of the resulting kernel state as well as our own.
change() {
    local obj=$1
    shift
    run /usr/sbin/tc "$obj" "$@" >ref
    /usr/sbin/tc -j "$obj" show dev "$dev" >>ref
    /usr/sbin/tc "$obj" del dev "$dev" root 2>/dev/null || :
    run /root/bash -c 'tc "$@"' tc "$obj" "$@" >os
    /usr/sbin/tc -j "$obj" show dev "$dev" >>os
    compare "$obj" "$@"
    check "$obj" show dev "$dev"
    check -j -p "$obj" ls dev "$dev"
    check -s -d "$obj" show dev "$dev"
    check -j -s "$obj" show dev "$dev"
    /usr/sbin/tc "$obj" del dev "$dev" root 2>/dev/null || :
}
for opts in '' -s -d -j '-j -p' '-j -s' -o '-s -o' -raw -details -statistics -iec -graph -Numeric -brief -echo -color=never; do
    check $opts qdisc show dev lo
done
check qdisc
check -json q
check -color=always q
check -s q show dev enp0s6
check q show dev lo root
check q show dev lo handle 1:
check q show dev lo ingress
check q show dev lo invisible
check q show dev missing0
check q del dev missing0 root
check q add dev missing0 root netem delay 5ms
check q add dev "$dev" root netem delay oops
check q add dev "$dev" root netem loss 110%
check q add dev "$dev" root bogus
check class show
check -j class show dev "$dev"
check filter show
check -j filter show dev "$dev" ingress
check monitor file /dev/null
check monitor file short
# Little-endian rtnetlink records for a noqueue qdisc on the loopback device.
printf '30000000240000000000000000000000000000000100000000000000ffffffff020000000c0001006e6f717565756500' | xxd -r -p >event
check monitor file event
check -r monitor file event
check -j monitor file event
for len in 00000000 08000000 10000000 ffffffff 40000000; do
    printf '%s240000000000000000000000' "$len" | xxd -r -p >bad
    check monitor file bad
done
for spec in 'pfifo limit 80' 'bfifo limit 8kb' 'prio bands 3' 'htb default 10' \
    'netem delay 5ms seed 123' 'netem delay 10ms 2ms 25% loss 1% duplicate 2% corrupt 0.5% reorder 5% seed 42' \
    'netem delay 5ms 1ms distribution normal seed 42' 'netem loss 10% ecn seed 3' \
    'netem delay 5ms loss 1% rate 5mbit seed 2' 'sfq perturb 10' 'fq_codel' 'fq_codel limit 128 target 10ms noecn' 'codel' \
    'fq' 'fq limit 500 flow_limit 40 buckets 512 quantum 1400 maxrate 2mbit' \
    'cake' 'cake bandwidth 10mbit diffserv4 nat wash ack-filter rtt 50ms' \
    'cake bandwidth 10mbit besteffort flows overhead 22 mpu 64' \
    'tbf rate 1mbit burst 16kb latency 50ms'; do
    change qdisc add dev "$dev" root handle 1: $spec
done
ours() { timeout 5 /root/bash -c 'tc "$@"' tc "$@"; }
ours q add dev "$dev" root handle 1: htb default 10
ours class add dev "$dev" parent 1: classid 1:10 htb rate 10mbit ceil 20mbit
ours q add dev "$dev" parent 1:10 handle 10: netem delay 5ms seed 42
ours q add dev "$dev" clsact
for obj in class qdisc; do
    for opts in '' '-j' '-s' '-d' '-j -s' '-j -d' '-o'; do check $opts "$obj" show dev "$dev"; done
done
check -g class show dev "$dev"
check -g -s class show dev "$dev"
check class show dev "$dev" qdisc 1:
check class show dev "$dev" classid 1:10
check -r class show dev "$dev"
check q show dev "$dev" root
check q show dev "$dev" handle 10:
check q show dev "$dev" parent 1:10
check q show dev "$dev" clsact
ours f add dev "$dev" ingress protocol ip pref 10 matchall action drop
ours f add dev "$dev" egress protocol ip pref 20 flower ip_proto tcp dst_port 80 action pass
ours f add dev "$dev" parent 1: protocol ip pref 1 u32 match ip dst 192.0.2.0/24 flowid 1:10
ours f add dev "$dev" parent 1: protocol all pref 2 handle 3 fw flowid 1:10
for hook in ingress egress 'parent 1:'; do
    for opts in '' '-j' '-j -p' '-N' '-r'; do check $opts filter show dev "$dev" $hook; done
    check chain show dev "$dev" $hook
    check -j chain show dev "$dev" $hook
done
check f show dev "$dev" ingress protocol ip pref 10
check -br f show dev "$dev" ingress
check f get dev "$dev" ingress protocol ip pref 10 handle 1 matchall
check -j f get dev "$dev" ingress protocol ip pref 10 handle 1 matchall
check f show dev "$dev" pref 1 prio 2
check f show dev "$dev" protocol ip protocol arp
check f show dev "$dev" dev "$dev"
check f show dev "$dev" chain invalid
check f show block 42
ours f add dev "$dev" ingress protocol all pref 11 matchall action mirred egress redirect dev lo
check f show dev "$dev" ingress
check -j f show dev "$dev" ingress
ours f add dev "$dev" ingress protocol ipv6 pref 12 flower src_ip 2001:db8::/64 dst_ip 2001:db8::1 ip_proto udp dst_port 80 action pass
ours f add dev "$dev" ingress protocol ip pref 13 u32 match ip protocol 6 0xff match ip dport 22 0xffff action drop
ours f add dev "$dev" ingress protocol ip pref 14 u32 match u32 0 0 action drop
for opts in '' -p -r -j '-j -p' '-j -r'; do check $opts f show dev "$dev" ingress; done
ours filter del dev "$dev" ingress
ours q del dev "$dev" clsact
ours class add dev "$dev" parent 1:10 classid 1:11 htb rate 2mbit
ours class add dev "$dev" parent 1:10 classid 1:12 htb rate 3mbit
check -g class show dev "$dev"
check -s -g class show dev "$dev"
check -d class show dev "$dev"
ours q del dev "$dev" root
check q show dev "$dev"
ours q add dev "$dev" ingress_block 42 clsact
ours f add block 42 protocol ip pref 10 matchall action pass
check f show block 42
check -j f show block 42
check chain show block 42
check q show dev "$dev"
ours q del dev "$dev" clsact
ours q add dev "$dev" root handle 1: drr
ours class add dev "$dev" parent 1: classid 1:1 drr quantum 1500
check -s class show dev "$dev"
check -j -s class show dev "$dev"
ours q del dev "$dev" root
timeout 2 /usr/sbin/tc monitor >ref & refpid=$!
timeout 2 /root/bash -c 'tc monitor' >os & ospid=$!
sleep .3
ours q add dev "$dev" root handle 1: netem delay 5ms seed 42
ours q change dev "$dev" root netem delay 8ms seed 43
ours q del dev "$dev" root
wait "$refpid" || [[ $? == 124 ]]
wait "$ospid" || [[ $? == 124 ]]
grep -q "dev $dev " ref
compare monitor
echo "$tested comparisons, $failed failed"
((failed == 0))
