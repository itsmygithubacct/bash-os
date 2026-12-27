#!/bin/bash
# Only for the disposable Debian test VM. Copy this and out/bash with vm put.
# Run as root with "bash ip-vm.sh". All changes live in a fresh VM network namespace.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname ]] || exit 77
for d in a b; do
    [[ -b /dev/sd$d && $(< /sys/block/sd$d/size) == 1048576 ]] || exit 77
    [[ -b /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCH${d^^} ]] || exit 77
done
ulimit -v 4000000 -t 60
[[ ${1-} == --inside ]] || exec timeout 90 unshare -nm bash "$0" --inside
[[ $(./bash -c 'type -t ip') == builtin ]] || exit 1
ours() { ./bash -c 'PATH=; ip "$@"' ip "$@"; }
tmp=$(mktemp -d ./ip-check.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
count=0
compare() {
    local ref=0 got=0
    ip "$@" >"$tmp/a" 2>"$tmp/e" || ref=$?
    ours "$@" >"$tmp/b" 2>"$tmp/f" || got=$?
    if [[ $ref != "$got" ]] || ! diff -u "$tmp/a" "$tmp/b" || ! diff -u "$tmp/e" "$tmp/f"; then
        echo "ip $* failed ($ref vs $got)" >&2
        exit 1
    fi
    count=$((count+1))
}
for module in tun fou fou6 ila mpls_router; do modprobe "$module"; done
mount -t sysfs sysfs /sys
ip link set lo up
seed() {
python3 - <<'PY'
import socket
with socket.create_server(('127.0.0.1',0)) as server:
    with socket.create_connection(server.getsockname()) as client:
        sock,_=server.accept()
        with sock:
            client.sendall(b'test')
            assert sock.recv(4)==b'test'
PY
}
seed
ip tcpmetrics | grep -q '^127.0.0.1 age '
for opts in '' -j -s; do
    ip $opts tcpmetrics >"$tmp/a"
    ours $opts tcpmetrics >"$tmp/b"
    sed -Ei 's/(age"?[ :])[0-9.]+/\1TIME/g' "$tmp/a" "$tmp/b"
    diff -u "$tmp/a" "$tmp/b"
    count=$((count+1))
done
ours tcpmetrics delete 127.0.0.1
[[ -z $(ip tcpmetrics) ]]
seed
ours tcpmetrics flush 127.0.0.0/8
[[ -z $(ip tcpmetrics) ]]
ours tap add dev tapdemo mode tap
ours tap add dev tundemo mode tun pi
ip tap show | grep -q "tapdemo: tap persist"
echo 512 >/proc/sys/net/mpls/platform_labels
ours -M route add 51 as to 88/89 via inet 192.0.2.1 dev lo
ours -M route add 52 nexthop as 121 via inet 192.0.2.1 dev lo nexthop as 122 via inet 192.0.2.2 dev lo
ip -M route get 51 | grep -q 'as to 88/89'
ours fou add port 5555 ipproto 4
ours -6 fou add port 5556 gue
ip fou show | grep -q 'port 5556 gue'
ours ila add loc_match 2001:db8:1:2 loc 2001:db8:3:4 dev lo csum-mode neutral-map ident-type luid
ours ila add loc_match 2001:db8:2:3 loc 2001:db8:4:5
ip ila list | grep -q '2001:db8:3:4'
ip link add test0 type dummy
ip link add test1 type dummy
ip link add brtest type bridge
ip link set test0 master brtest
ours addrlabel add prefix 2001:db8:abcd::/64 label 101 dev lo
ip addrlabel | grep -q 'dev lo label 101'
ours ntable change name arp_cache dev lo queue 79
ip ntable show name arp_cache dev lo | grep -q 'queue 79 '
ours mptcp limits set subflows 3 add_addr_accepted 2
ours mptcp endpoint add 192.0.2.1 dev lo id 23 subflow backup
ours mptcp endpoint change id 23 nobackup
ip mptcp endpoint | grep -q 'id 23 subflow dev lo'
ours stats set dev lo l3_stats on
ip stats show dev lo group offload | grep -q 'l3_stats on'
ours mrule add priority 101 table 123
ip mrule | grep -q 'lookup 123'
ours xfrm policy add dir out src 192.0.2.1 dst 192.0.2.2 action block
ours xfrm state add src 192.0.2.1 dst 192.0.2.2 proto esp spi 111 mode tunnel enc 'cbc(aes)' 0x000102030405060708090a0b0c0d0e0f
ours link add link test1 name mac0 type macsec port 1 encrypt on
ours macsec add mac0 rx sci 1122334455660002 on
ours macsec add mac0 tx sa 0 pn 1 on key 01 000102030405060708090a0b0c0d0e0f
ours l2tp add tunnel tunnel_id 11 peer_tunnel_id 12 local 127.0.0.1 remote 127.0.0.2 encap udp udp_sport 5123 udp_dport 5124
ours l2tp add session tunnel_id 11 session_id 33 peer_session_id 34 cookie 01020304 seq both
ours ioam namespace add 55 data 4 wide 22
ours ioam schema add 56 test
ours ioam namespace set 55 schema 56
ours sr tunsrc set 2001:db8::1
for cmd in 'addrlabel' 'ntable show dev lo' 'mptcp endpoint' 'mptcp limits' 'stats show dev lo' \
    'stats show dev brtest' 'stats show dev test0' 'mrule' 'mroute' 'xfrm policy' 'xfrm state list nokeys' \
    'xfrm policy count' 'xfrm state count' 'macsec show mac0' 'l2tp show tunnel' 'l2tp show session' \
    'ioam namespace show' 'ioam schema show' 'sr tunsrc show' 'sr hmac show' 'tcpmetrics show 192.0.2.0/24' \
    'tap show' 'fou show' 'ila list' '-M route' '-M route get 51' 'xfrm policy getdefault' '-B neigh'; do
    for opts in '' -j '-j -p' -o -br -d -s; do
        compare $opts $cmd
    done
done
printf '%s\n' addrlabel 'mptcp limits' 'xfrm policy count' 'mrule' 'sr tunsrc show' >"$tmp/batch"
compare -j -batch "$tmp/batch"
ours tap del dev tapdemo mode tap
ours tap del dev tundemo mode tun pi
ours -M route del 51
ours -M route del 52
ours fou del port 5555
ours -6 fou del port 5556
ours ila del loc_match 2001:db8:1:2 dev lo
ours ila del loc_match 2001:db8:2:3
ours addrlabel del prefix 2001:db8:abcd::/64 label 101 dev lo
ours mrule del priority 101 table 123
ours mptcp endpoint delete id 23
ours stats set dev lo l3_stats off
ours ioam namespace del 55
ours ioam schema del 56
ours l2tp del session tunnel_id 11 session_id 33
ours l2tp del tunnel tunnel_id 11
ours macsec set mac0 tx sa 0 off
ours macsec del mac0 tx sa 0
ours macsec del mac0 rx sci 1122334455660002
ours xfrm policy delete dir out src 192.0.2.1 dst 192.0.2.2
ours xfrm state delete dst 192.0.2.2 proto esp spi 111
echo "$count VM comparisons passed"
