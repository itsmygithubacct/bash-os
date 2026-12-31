#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""ifconfig, route, arp, netstat, nstat, rtacct, lnstat, rtstat, ctstat and bridge.

Every scenario runs twice, with Debian's programs and with bash-os, each time
as root of a private user, network and mount namespace with virtual devices of
its own. Compared are the output, the messages and the statuses, and after each
command what it changed in the kernel.

usage: net-tools-smoke.py [BASH_OS_BINARY]   (needs unprivileged user namespaces)
NET_REFERENCE names a folder with Debian's programs that are not installed.
"""
import difflib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SEARCH = os.environ.get("NET_REFERENCE", "/nonexistent") + ":/usr/sbin:/usr/bin:/sbin:/bin"

INNER = r"""
stop () { echo "net-tools-smoke: $1"; exit 98; }
mount --make-rprivate / || stop "no private mounts"
mount -t tmpfs t /mnt || stop "no /mnt"; mkdir /mnt/{bin,etc,tmp}
cp -a /etc/{passwd,group,protocols,services,nsswitch.conf,iproute2} /mnt/etc/ 2> /dev/null
printf '127.0.0.1 localhost\n10.1.0.2 gw\n10.1.0.50 fifty.lab fifty\n2001:db8::2 six\n' > /mnt/etc/hosts
printf 'labnet 10.55.0.0\nloopnet 127\n' > /mnt/etc/networks; echo 'gw 02:11:22:33:44:55' > /mnt/etc/ethers; echo 'hosts: files' > /mnt/etc/nsswitch.conf
for n in $1; do
  if [ "$2" = ref ]; then p=$(PATH=$4 command -v $n) || stop "no $n"; cp -L "$p" /mnt/bin/$n
  else printf '#!/bin/bash\nPATH=/usr/sbin:/usr/bin exec /mnt/bash --norc --noprofile -c '"'"'"$0" "$@"'"'"' %s "$@"\n' $n > /mnt/bin/$n; chmod +x /mnt/bin/$n; fi
done
cp "$3" /mnt/bash; cp "$5" /mnt/script
mount --bind /mnt/etc /etc && mount --bind /mnt/tmp /tmp && mount -t sysfs s /sys || stop "no mounts"
cd /tmp; export HOME=/tmp PATH=/mnt/bin:/usr/sbin:/usr/bin
for i in all default; do echo 1 > /proc/sys/net/ipv6/conf/$i/addr_gen_mode; echo 0 > /proc/sys/net/ipv6/conf/$i/accept_dad; echo 0 > /proc/sys/net/ipv6/conf/$i/router_solicitations; done 2> /dev/null
link () { ip link add $1 address 02:00:00:00:00:$2 type "${@:3}"; }
ip link set lo up || stop "no loopback device"
link eth0 01 veth peer name peer0 && ip link set peer0 address 02:00:00:00:00:02 && link dum0 03 dummy && link longinterface01 05 dummy || stop "no virtual devices"
dump () { ip -d a | grep -v 'valid_lft\|bridge'; ip r show table all; ip -6 r show table all; ip n | sort; ip n show proxy | sort; }
chg () { dump > new; diff old new | grep '^[<>]' | sort; mv new old; }
t () { echo "## $*"; timeout -s KILL 20 "$@" > o 2> e < /dev/null; echo "status $?"; cat o; sed 's/^/2: /' e; chg; } 2> /dev/null
f () { ip addr add 10.1.0.1/24 brd + dev eth0; ip addr add 10.1.0.7/16 dev eth0 label eth0:1; ip addr add 10.1.0.2/24 dev peer0; ip addr add 192.168.77.1/22 brd + dev dum0
  ip -6 addr add 2001:db8::1/64 dev eth0 nodad; for i in eth0 peer0 dum0; do ip link set $i up; done
  ip route add default via 10.1.0.2; ip route add 10.55.0.0/16 via 10.1.0.2 metric 7 mtu 1400; ip route add 10.66.1.1 dev dum0; ip route add unreachable 10.77.0.0/16; ip route add 10.79.0.0/16 dev eth0 window 3000 rtt 200ms
  ip -6 route add 2001:db8:5::/48 via 2001:db8::2; ip -6 route add unreachable 2001:db8:6::/48
  ip neigh add 10.1.0.50 lladdr 02:aa:bb:cc:dd:ee dev eth0; ip neigh add proxy 10.1.0.60 dev eth0; ip neigh add 192.168.77.9 lladdr 02:aa:bb:cc:dd:01 dev dum0; } 2> /dev/null
b () { link br1 10 bridge vlan_filtering 1 mcast_snooping 1; for i in 1 2; do link p$i 1$i veth peer name q$i; ip link set p$i master br1; ip link set q$i address 02:00:00:00:00:2$i; done; link vx0 20 vxlan id 100 dstport 4789 dev dum0 local 192.168.77.1 nolearning
  for i in br1 p1 p2 q1 q2 vx0; do ip link set $i up; done
  # The kernel brings the ports up a moment later.
  for i in {1..100}; do [ $(bridge0 link show | grep 'p[12]@' | grep -c 'state forwarding') = 2 ] && break; sleep 0.1; done; dump () { bridge0 -d link; bridge0 -d fdb show br br1 | grep -v 33:33 | sort; bridge0 fdb show dev vx0 | sort; bridge0 -d vlan; bridge0 vlan tunnelshow; bridge0 -d mdb | grep -v ff02 | sort; } 2> /dev/null; }
bridge0 () { /usr/sbin/bridge "$@"; }
f; dump > old
. /mnt/script
"""

SCENARIOS = {
    "ifconfig": ("ifconfig", """
for a in '' -a -s '-s -a' -v eth0 '-s eth0' nosuch '-a eth0' eth0:1 eth0:9 longinterface01 -V -x --bogus 'eth0 inet' 'eth0 bogus' 'dum0 down' 'dum0 up' 'dum0 10.5.0.1' 'dum0 172.20.1.1' \\
 'dum0 192.168.9.4 netmask 255.255.0.0' 'dum0 10.5.0.2/28' 'dum0 10.5.0.2/x' 'dum0 netmask 255.255.255.0' 'dum0 netmask 255.0.255.0' 'dum0 netmask bogus' 'dum0 netmask' 'dum0 broadcast 10.5.0.99' 'dum0 broadcast' \\
 'dum0 -broadcast' 'dum0 mtu 1400' 'dum0 mtu' 'longinterface01 mtu x' 'longinterface01 mtu 10' 'dum0 txqueuelen 55' 'dum0 -arp' 'dum0 arp' 'dum0 promisc' 'dum0 -promisc' 'dum0 allmulti' dum0 'dum0 -allmulti' 'dum0 -multicast' 'dum0 multicast' \\
 'dum0 pointopoint 10.5.0.9' dum0 'dum0 -pointopoint' 'dum0 hw ether 02:00:00:00:00:99' 'dum0 hw ether 02:00:00:00:00' 'dum0 hw ether xx:00:00:00:00:00' 'dum0 hw ether' 'dum0 hw' 'dum0 hw bogus 1' \\
 'dum0 add 2001:db8:9::1/64' 'dum0 add 2001:db8:9::1/64' 'dum0 add 2001:db8:9::3/129' 'dum0 add 10.99.0.1' 'dum0 add' 'dum0 del 2001:db8:9::1/64' 'dum0 del 2001:db8:9::1/64' 'dum0 del 10.99.0.1' 'dum0:7 10.6.0.1' \\
 dum0:7 'dum0:7 down' 'dum0 gw/24' 'longinterface01 name short0' 'short0 10.7.0.1 netmask 255.255.255.0 mtu 900 up' short0 -a; do t ifconfig $a; done"""),
    "route": ("route", """
for a in '' -n -e -ee '-n -ee' -F -C -v -6 '-6 -n' '-A inet6 -n -ee' '-A bogus' '-A ipx' -V -x --bogus bogus '-n eth0' flush add del 'change x' '-NN' --extend '--symbolic -n'; do t route $a; done
for a in '-net 10.200.0.0 netmask 255.255.0.0 gw 10.1.0.2' '-net 10.201.0.0/16 gw gw' '-net 10.202.0.0 netmask 255.255.0.0 dev dum0' '-net 10.204.0.0 dum0' '-net 172.30.0.0 dum0' '-host 10.205.1.1 dum0' \\
 '10.205.1.3 gw 10.1.0.2' 10.205.1.4 '-net 10.208.1.1 netmask 255.255.0.0 dum0' '-net 10.209.0.0 netmask 255.0.255.0 dum0' '-host 10.210.0.1 netmask 255.255.255.0 dum0' '-net 10.211.0.0/33 dum0' '-net 10.211.0.0 netmask 16 dum0' \\
 '-net 10.200.0.0/16 gw 10.1.0.2' '-net 10.212.0.0/16 gw 10.99.9.9' '-net 10.214.0.0/16 metric 9 dum0' '-net 10.215.0.0/16 mss 1200 window 900 irtt 300 dum0' '-net 10.216.0.0/16 reject' 'default gw 10.1.0.2 metric 3' \\
 'default dum0 metric 8' default '-net 10.70.0.0/16 mss 64 dum0' '-net 10.73.0.0/16 mss x dum0' '-net 10.76.0.0/16 window' 'nosuch.invalid dum0' '-net labnet dum0' '10.9.9.9 dev nosuch'; do t route add $a; done
t route; t route -n -ee
for a in '-net 10.200.0.0 netmask 255.255.0.0' '-net 10.201.0.0/16 gw 10.1.0.2' '-host 10.205.1.1' 10.205.1.1 default 'default gw 10.1.0.2 metric 3' '-net 10.216.0.0/16 reject' '-net 10.202.0.0' nosuch.invalid; do t route del $a; done
for a in 'add 2001:db8:20::/48 gw 2001:db8::2' 'add 2001:db8:21::/48 dum0' 'add 2001:db8:22::1 dev dum0 metric 5' 'add default gw 2001:db8::2' 'add 2001:db8:20::/48 gw 2001:db8::2' 'add x dum0' 'add 2001:db8:23::/200 dum0' \\
 'add 2001:db8:23::/48' 'del 2001:db8:20::/48' 'del 2001:db8:20::/48' 'del default' 'add 2001:db8:24::/48 bogus' 'add'; do t route -A inet6 $a; done; t route -6 -n"""),
    "arp": ("arp", """
for a in '' -n -a -an -e -v -vn '-i eth0' '-i nosuch' '-i lo' '-a -i lo' 10.1.0.50 '-a gw' fifty 10.1.0.99 '-a 10.1.0.99' '-n 10.1.0.60' nosuch.invalid '-H ether -n' '-H arcnet' '-H bogus' '-A inet -n' '-A bogus' -V -x --bogus -s -d '-f nosuchfile' \\
 '-s 10.1.0.80 02:01:01:01:01:01' '-s 10.1.0.80 02:01:01:01:01:02' '-i peer0 -s 10.1.0.81 02:01:01:01:01:01' '-s 10.1.0.82 02:01:01:01:01:01 temp' '-s 10.1.0.83 02:01:01:01:01:01 pub' '-i eth0 -Ds 10.1.0.86 peer0 pub' \\
 '-Ds 10.1.0.87 peer0' '-Ds 10.1.0.85 peer0 pub' '--symbolic -n' '-Ds 10.1.0.88 nosuch pub' '-s 10.1.0.90' '-s 10.1.0.90 bogus' '-s 10.250.250.1 02:01:01:01:01:01' '-s 10.1.0.91 02:01:01:01:01:01 bogus' '-s 10.1.0.95 02:01:01:01:01:01 dev eth0' \\
 '-s nosuch.invalid 02:01:01:01:01:01' -n '-d 10.1.0.80' '-d 10.1.0.80' '-d 10.1.0.83 pub' '-i eth0 -d 10.1.0.86 pub' '-d 10.1.0.50' '-d' '-d 10.250.250.1' -f -n; do t arp $a; done
printf '# entries\\n10.1.0.110 02:01:01:01:01:10\\n\\n10.1.0.111 bogus\\n10.1.0.112\\n10.1.0.113 02:01:01:01:01:13 pub\\n  \\n' > list; t arp -f list; t arp -vf list; t arp -n"""),
    "netstat": ("netstat", """
chg () { :; }; printf 'smtp 25/tcp mail\\nntp 123/udp\\n' > /etc/services
cat > hold.py <<'END'
import socket, sys, time
keep, port = [], int(sys.argv[1])
def s(family, kind, address, backlog=0):
    x = socket.socket(family, kind); x.bind(address); keep.append(x)
    if backlog: x.listen(backlog)
    return x
four, six, unix, stream, dgram = socket.AF_INET, socket.AF_INET6, socket.AF_UNIX, socket.SOCK_STREAM, socket.SOCK_DGRAM
s(four, stream, ("127.0.0.1", port), 5); s(six, stream, ("::", port + 1), 5); s(four, dgram, ("0.0.0.0", port + 2))
s(six, dgram, ("::1", port + 3)).connect(("::1", 9))
c = socket.socket(); c.bind(("127.0.0.1", port + 4)); c.connect(("127.0.0.1", port)); keep += [c, keep[0].accept()[0]]; c.send(b"hello")
c = socket.socket(); c.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1); c.bind(("127.0.0.1", port + 5)); c.connect(("127.0.0.1", port)); keep += [c, socket.socket(four, socket.SOCK_RAW, 1)]
s(unix, stream, "\\0abstract%d" % port, 3); s(unix, dgram, "socket%d" % port); keep.append(socket.socketpair(unix, socket.SOCK_SEQPACKET))
open("ready%d" % port, "w"); time.sleep(100)
END
python3 hold.py 7000 & (exec -a '/x/a very long name (of) a program' python3 hold.py 7100) & (exec -a 'sshd: listener' python3 hold.py 7200) & (exec -a gw python3 hold.py 25) &
for i in 1 2 3 4 5 6 7 8 9; do [ -e ready7000 -a -e ready7100 -a -e ready7200 -a -e ready25 ] && break; sleep 0.5; done
set -f
for a in '' -a -l -n -an -ln -t -u -w -x -tan -uan -wan -xa -xl -tl -ul -4 -6 -4an -6an -46an -tuln -tulpn -anp -xanp -ane -anee -xane -xanee -ano -anoo -anope -tuW -tanW -tapW -ta '-tan --numeric-hosts' --numeric-ports '-ta --numeric-hosts' '-ta --numeric-ports' '-ta --numeric-users -e' \\
 '--tcp --all --numeric' '--udp --listening' '--raw -a' '--unix --all' '--listening --programs --numeric' '--extend -tan' '--timers -tan' '--inet -an' '--inet6 -an' '-A inet -an' '-A inet6 -an' '-A unix -a' '-A inet,inet6 -an' '-A bogus' '-A' '--protocol=inet -an' '--wide -tan' '--symbolic -t' \\
 -r -rn -re -ree -rnee -rv -r6 -r6n '--route -n' '-r -F' '-r -C' '-A inet6 -rn' -i -in -ia -ie -iee '--interfaces' '--interfaces=eth0' '--interfaces=nosuch' '-ieth0' -g -gn -g4n -g6n '--groups' -M -Mn '-S -an' '-U -an' \\
 --bogus -z '-t bogus' '--tcp=x' '--num' '-c --bogus' '-X -an' '-Z -t' '-tan -v' '-uav' '-xav' '--ax25' '--ipx' '--netrom'; do t netstat $a; done
for a in -s -st -su -sw -s6 '--statistics --udp'; do t netstat $a > stat; # There is IcmpMsg only after some packet.
 grep '^##\\|^status\\|^[A-Z].*:$' stat | grep -v IcmpMsg; done
timeout 2.5 netstat -tanc > stream 2>&1; grep -c '^Active' stream | sed 's/[234]/some/'"""),
    "nstat": ("nstat", """
export NSTAT_HISTORY=/tmp/h PROC_NET_SNMP=/tmp/snmp PROC_NET_SNMP6=/tmp/snmp6 PROC_NET_NETSTAT=/tmp/netstat; umask 022
printf 'TcpExt: SyncookiesSent TW PAWSOld\\nTcpExt: 0 17 0\\nIpExt: InNoRoutes InOctets\\nIpExt: 0 1234567890\\n' > netstat; printf 'Ip6InReceives  \\t77\\nIp6InHdrErrors  \\t0\\nUdp6InDatagrams \\t9\\n' > snmp6
printf 'Ip: Forwarding InReceives InHdrErrors\\nIp: 1 5555 0\\nTcp: MaxConn ActiveOpens\\nTcp: -1 50\\nUdp: InDatagrams NoPorts\\nUdp: 1000 0\\n' > snmp
chg () { [ -f h ] && sed 's/^/h: /; s/^h: #[0-9]*\\.[0-9]*/h: #N/' h; }
bump () { sed -i 's/ 5555 / 5655 /; s/^Udp: 1000 /Udp: 3500 /' snmp; sed -i 's/77$/80/' snmp6; sed -i 's/ 17 0/ 20 0/' netstat; }
t nstat; t nstat; bump; t nstat; for a in -z -a -az -s -as -r -n -rn -j -aj -ajp '-t 5' '-t x' '-d x' -V -x --bogus '-a Udp*' '-a ip*' '-a IpInReceives' '-aj nosuch' '-az *Err?rs' '--zeros --ignore Tcp*' '--json --pretty --ignore Udp*'; do set -f; t nstat $a; set +f; done
for w in '#kernel\\nIpInReceives 5000 0.5\\n' 'garbage\\n' 'IpInReceives 5000\\n' 'IpInReceives x y\\n' 'IpInReceives 9999 0.0\\n' 'Other 5 0\\nIpInReceives 5000 0\\n' ''; do printf "$w" > h; t nstat; done
rm h; ln -s nowhere h; t nstat; rm h; mkdir h; t nstat; rmdir h; NSTAT_HISTORY=/nosuch/x t nstat; printf 'Ip: A B\\n' > snmp; t nstat -a; PROC_NET_SNMP=/nosuch t nstat -a"""),
    "lnstat": ("lnstat", """
mount -t tmpfs t /proc; mkdir -p /proc/net/stat
printf 'entries  allocs destroys\\n0000000a 00000001 00000002\\n0000000a 00000003 00000004\\n' > /proc/net/stat/arp_cache
printf 'entries in_hit averyverylongcolumnname x\\n00000005 000000ff 00000001 ffffffff\\n00000005 00000001 00000001 ffffffff\\n' > /proc/net/stat/rt_cache
for a in "-d" "-c 1" "-c 1 -f arp_cache" "-c 1 -f rt_cache -f arp_cache" "-c 1 -f nosuch" "-d -f nosuch" "-d -f rt_cache" "-c 1 -f arp_cache -f nosuch" "-c 1 -f arp_cache -s 0" "-c 1 -f arp_cache -s 5" "-c 1 -f arp_cache -s x" "-c 0 -f arp_cache" "-c x -f arp_cache" "-c 1 -i x -f arp_cache" "-c 1 -k entries" "-c 1 -k arp_cache:entries,rt_cache:in_hit,arp_cache:destroys" "-c 1 -k nosuch" "-c 1 -k entries,nosuch" "-c 1 -k nosuch:entries" "-c 1 -k arp_cache:nosuch" "-c 1 -k ''" "-c 1 -k ,entries" "-c 1 -k entries,,allocs" "-c 1 -k entries -k allocs" "-c 1 -k entries,entries" "-c 1 -f rt_cache -k entries,allocs" "-c 1 -f rt_cache -k arp_cache:allocs" "-c 1 -f rt_cache -k entries -w 4" "-c 1 -f rt_cache -w 4,5,6,20" "-c 1 -f rt_cache -w 4,5" "-c 1 -f rt_cache -w 0" "-c 1 -f rt_cache -w 1" "-c 1 -f rt_cache -w 2,,12" "-c 1 -f rt_cache -w x" "-c 1 -f rt_cache -w 30" "-c 1 -f rt_cache -w ''" "--dump --file arp_cache" "--count 1 --file=arp_cache --subject 0 --width 5" "--count 1 --keys entries --interval 1" "-c 1 -f uneven" "-c 1 -f headonly" "-c 1 -f one" "-c 1 -f small" "-c 1 -f /proc/net/stat/small" "-c 1 -f ../stat/small" "-c 1 -f ''" "--bogus" "-x" "-c" "-c 1 operand" "-c 1 -f small operand" "-c 1 -s -f small" "-c -1 -i 1 -f small" "-f small" "-c 1 -k 'entries allocs'" "-c 1 -k rt_cache:x -w 3" "-c 1 -k averyverylongcolumnname -w 3" "-c 1 -k x,averyverylongcolumnname -w 3" "-c 1 -i -1 -k allocs" "-c 0x1 -k allocs" "-c 1 -f rt_cache -w 1,2,3,4,5,6,7" "-c 1 -w 1,2,3,4,5,6,7,8" "-c 1 -f arp" "-c 1 -f arp_cache,rt_cache" "-c 1 -f arp_cache -f arp_cache" "-c 1 -s 1 -k allocs" "-c 1 -s 3 -k allocs" "-c 1 -s -1 -k allocs" "-c 1 -w 21 -k allocs" "-c 1 -w 20 -k allocs" "-c 1 -w '3 4' -k allocs,destroys" "-dc 1" "-d -k entries" "-d -k nosuch" "-dV" "--key allocs --count=1" "-c 010 -k allocs" "-c 1 -w 5, -k entries,allocs" "-c 1 -w , -k entries,allocs" "-c 1 -w 5,x -k entries,allocs,destroys" "-c 1 -f odd" "-c 1 -i 1x -k allocs" "-c 1 -s 0x1 -k allocs" "-c 1x -k allocs" '-c 2 -i 1 -f arp_cache' '-j -c 1 -f arp_cache'; do eval "t lnstat $a"; done"""),
    "rtstat": ("rtstat", """
mount -t tmpfs t /proc; mkdir -p /proc/net/stat
printf 'entries  allocs destroys\\n0000000a 00000001 00000002\\n0000000a 00000003 00000004\\n' > /proc/net/stat/arp_cache
printf 'entries in_hit averyverylongcolumnname x\\n00000005 000000ff 00000001 ffffffff\\n00000005 00000001 00000001 ffffffff\\n' > /proc/net/stat/rt_cache
for a in "-c 1" "-c 1 -k entries" "-c 1 -f arp_cache" "-c 1 -f nosuch" "-d" "-c 1 -k in_hit -w 9" "-c 1 -s 0" "-c 1 -k nosuch" "-j -c 1" "-c 1 -k ''" "-c 1 -f arp_cache -k allocs"; do eval "t rtstat $a"; done"""),
    "ctstat": ("ctstat", """
mount -t tmpfs t /proc; mkdir -p /proc/net/stat
printf 'entries  allocs destroys\\n0000000a 00000001 00000002\\n0000000a 00000003 00000004\\n' > /proc/net/stat/arp_cache
printf 'entries in_hit averyverylongcolumnname x\\n00000005 000000ff 00000001 ffffffff\\n00000005 00000001 00000001 ffffffff\\n' > /proc/net/stat/ip_conntrack
for a in "-c 1" "-c 1 -k entries" "-c 1 -f arp_cache" "-c 1 -f nosuch" "-d" "-c 1 -k in_hit -w 9" "-c 1 -s 0" "-c 1 -k nosuch" "-j -c 1" "-c 1 -k ''" "-c 1 -f arp_cache -k allocs"; do eval "t ctstat $a"; done"""),
    "rtacct": ("rtacct", """
mount -t tmpfs t /proc; mkdir -p /proc/net; echo 1000.5 9 > /proc/uptime; export RTACCT_HISTORY=/tmp/h
mk () { python3 - "$@" <<'END'
import struct, sys
r = {}
for a in sys.argv[1:]:
    k, v = a.split('='); r[int(k)] = [int(x) for x in v.split(',')]
open('/proc/net/rt_acct', 'wb').write(b''.join(struct.pack('=4I', *r.get(i, [0] * 4)) for i in range(256)))
END
}
chg () { [ -f h ] && { stat -c 'h: %s %a' h; tail -c +4097 h | cksum; }; }
mk 0=100,2,300,4 1=1,2,3,4 5=5000,60,7000000,8000 200=4000000000,1,2,3; t rtacct; t rtacct; mk 0=1100,12,1300,14 5=6000,70,8000000,9000 200=4000000001,1,2,3
for a in -s "" -a -n -r "-a 5" "-a 0 5 200" "-a 5 0" "-a local" "-a unknown" "-a 256" "-a x" "-a 0x5" "-a ''" "-z 7" "-a cosmos" -d "-d x" "-t x" "-t 0" "-d 0" "-t 5 5" "-rn" "-as 1" --bogus "-n --x" "-- 5" "5 -a"; do eval "t rtacct $a"; done
printf '5 five\\n0x6 averylongrealmname\\n7 7seven\\n300 big\\n1 one\\n' > r; mount --bind r /usr/share/iproute2/rt_realms
mk 0=1,1,1,1 5=1,1,1,1 6=1,2,3,4 7=1,1,1,1 9=1048575,1048576,1048577,1073741823 10=1073741824,1073741825,1024,2047; t rtacct -a; t rtacct -a five 0 6 7seven; t rtacct -a big; t rtacct -a 05; t rtacct -a 5x
for a in "" -a "-a 5" 5 -n -an "-n 5" -ra "-z 5" "-az 5 6" "-r 5" "-as 5" "-s 0 6"; do
  rm -f h; mk 0=9,9,9,9 5=7,7,7,7 6=4,0,0,0 200=4,4,4,4; t rtacct -n; mk 0=10,9,8,9 6=0,1,0,0 7=1,1,1,1; t rtacct $a; t rtacct; done
rm -f h; ln -s nowhere h; t rtacct; rm h; mkdir h; t rtacct; rmdir h; RTACCT_HISTORY=/nosuch/x t rtacct; rm -f /proc/net/rt_acct; t rtacct -a; : > /proc/net/rt_acct; t rtacct -a"""),
    "bridge": ("bridge", """
b; dump > old
for o in '' -d -s '-d -s' -j '-j -d' '-j -p' -o -c; do for a in link 'link show dev p1' 'vlan' 'vlan show dev p2' 'vlan show vid 1' 'vlan tunnelshow' 'vlan global show dev br1' 'fdb show dev vx0' 'fdb show brport p1' vni mst; do
 [ "$o" = -s -o "$o" = '-d -s' ] && case $a in link*|fdb*|*global*) continue;; esac; t bridge $o $a; done; done
for a in -V -x bogus 'link show dev nosuch' 'link bogus' 'fdb show state x' 'fdb show dynamic x' 'vlan show vid x' 'vlan show vid 4096' 'mdb show dev nosuch' 'vlan show dev p1 dev'; do t bridge $a; done
for a in 'cost 5' 'cost x' 'cost' 'priority 10' 'priority 99' 'state blocking' 'state forwarding' 'state x' 'guard on' 'guard x' 'hairpin on' 'learning off' 'flood off' 'mcast_router 2' 'mcast_flood off' 'neigh_suppress on' 'vlan_tunnel on' \\
 'isolated on' 'locked on' 'hwmode x' 'backup_port p2' 'nobackup_port' 'mcast_max_groups x' 'cost 3 cost 4' 'bogus'; do t bridge link set dev p1 $a; done; t bridge link set cost 5; t bridge link set dev dum0 cost 5
for a in 'add vid 10 dev p1' 'add vid 20-22 dev p1' 'add vid 40 dev p2 pvid untagged' 'add vid 10 dev br1 self' 'add vid x dev p1' 'add vid 5-3 dev p1' 'add vid 4096 dev p1' 'add vid 5' 'add dev p1' 'add vid 5 dev nosuch' 'add vid 50 dev p1 tunnel_info id 500' \\
 'del vid 21 dev p1' 'del vid 99 dev p1' 'set vid 10 dev p1 state blocking' 'set vid 10 dev p1 state x' 'set vid 99 dev p1 state 1' 'global set vid 10 dev br1 mcast_querier 1' 'global set vid 10 dev br1 bogus 1'; do t bridge vlan $a; done
M=02:aa:00:00:00
for a in "add $M:01 dev p1 master static vlan 1" "add $M:01 dev p1 master static vlan 1" "add $M:02 dev p2 master dynamic" "add $M:03 dev p2 self permanent" "append 00:00:00:00:00:00 dev vx0 dst 10.1.0.9" "append 00:00:00:00:00:00 dev vx0 dst 10.1.0.8 port 99 vni 5 via eth0" \\
 "add $M:04 dev vx0 dst x" "add $M:0x dev p1" "add $M dev p1" "add $M:05" "add dev p1" "add $M:05 dev nosuch" "replace $M:01 dev p2 master static vlan 1" "get $M:01 br br1 vlan 1" "get $M:99 br br1 vlan 1" "del $M:01 dev p2 master vlan 1" "del $M:01 dev p2 master vlan 1" \\
 "flush dev br1 brport p2" "flush dev br1 bogus" "flush"; do t bridge fdb $a; done
for a in 'add dev br1 port p1 grp 239.1.1.1 vid 10 permanent' 'add dev br1 port p1 grp 239.1.1.1 vid 10 permanent' 'add dev br1 port p2 grp 239.1.1.2 temp' 'add dev br1 port p1 grp ff1e::1 permanent' 'add dev br1 port p1 grp 239.1.1.3 vid 10 src 10.1.1.1 permanent' \\
 'add dev br1 port p1 grp 239.1.1.4 vid 10 filter_mode include source_list 10.1.1.1,10.1.1.2 permanent' 'add dev br1 port p1 grp 239.1.1.5 vid 10 source_list 10.1.1.1,x' 'add dev br1 port p1 grp x' 'add dev br1 port p1 grp 10.1.1.1' 'add dev br1 grp 239.1.1.1' \\
 'add dev br1 port p1 grp 239.1.1.6 vid 10 proto x' 'add dev br1 port p1 grp 239.1.1.6 vid 10 filter_mode x' 'add dev br1 port p1 grp 239.1.1.6 vid 4096' 'get dev br1 grp 239.1.1.1 vid 10' 'get dev br1 grp 239.1.1.9 vid 10' \\
 'del dev br1 port p1 grp 239.1.1.1 vid 10' 'del dev br1 port p1 grp 239.1.1.1 vid 10' 'flush dev br1 vid 10' 'flush'; do t bridge mdb $a; done
printf 'link set dev p1 cost 7\\n# note\\n\\nlink set dev p2 cost x\\nlink set dev p2 cost 9\\n' > batch; t bridge -b batch; t bridge -force -b batch; t bridge -b nosuch"""),
}


def run(folder, side, name):
    command = SCENARIOS[name][0]
    result = subprocess.run(
        ["timeout", "-k", "2", "240", "unshare", "--map-root-user", "-mnpiu", "--fork", "--mount-proc", "--kill-child",
         "/bin/bash", "-c", INNER, "inner", command, side, str(folder / "bash"), SEARCH, str(folder / f"script-{name}")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "TZ": "UTC"})
    text = result.stdout.decode("utf-8", "replace").replace("2: /mnt/bin/", "2: ")
    # Help is in other words here; addresses of tunnels are random, and packets come on their own.
    text = re.sub(r"(?m)^2: Usage:.*\n(?:2: .*\n)*", "2: USAGE\n", re.sub(r"(?m)^Usage:.*\n(?:(?!## |2: |[<>] ).*\n)*", "USAGE\n", text))
    text = re.sub(r"(?m)^2:     .*\n", "", text)
    for what, by in ((r"(?m)^(        [RT]X (?:packets|errors)) .*", r"\1 N"), (r"(?m)^(\S+ +\d+) +\d+ +\d+ +\d+ +\d+ +\d+ +\d+ +\d+ +\d+ ([A-Z]+)$", r"\1 N \2"),
                     (r"\d+ bytes \d+ packets", "N"), (r'"([rt]x_\w+)": ?\d+', r'"\1":N'), (r"(?<=used )\d+/\d+", "N"), (r"mcast_startup_query_interval \d+", ""),
                     (r"(?<=unspec )[-0-9A-F]+", "A")):
        text = re.sub(what, by, text)
    if name in ("lnstat", "rtstat", "ctstat"):
        # Debian's help begins with the version, and is no more than that after -V.
        text = re.sub(r"(?m)^2: \w+ Version [\d.]+\n2: Copyright.*\n(?:2: .*\n)*", "2: USAGE\n", text)
        text = re.sub(r"(?m)^(## .* -d?V\n(?:.*\n)*?2: )(?:USAGE|\w+ Version [\d.]+)$", r"\1VERSION", text)
    if name == "netstat":
        text = re.sub(r"(?m)^2: usage:.*\n(?:2: .*\n)*", "2: USAGE\n", text)
        text = re.sub(r"(?m)^usage:.*\n(?:(?!## |2: ).*\n)*", "USAGE\n", text)
        # How often a local IPv6 route was used depends on packets of the kernel.
        text = re.sub(r"(?m)^(\S+/\d+ .*\S) +\d+ +\d+ (\w+)$", r"\1 N \2", text)
        # Inodes, process numbers and running timers differ; so does the width that they leave.
        for what, by in ((r"(?m)^((?:tcp|udp|raw|unix).*?) \d{6,}(?= )", r"\1 INODE"), (r" \d+/(\S[^\n]*?) *(?=\n|  |off|on|keep)", r" PID/\1 "), (r"(?<=keepalive \()[\d.]+", "N")):
            text = re.sub(what, by, text)
    if name in ("arp", "netstat"):
        # The kernel shows its tables in an order that changes from boot to boot, or between namespaces.
        text = "\n## ".join("\n".join([part.split("\n")[0], *sorted(part.split("\n")[1:])]) for part in text.split("\n## "))
    return text


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()
    names = [name for name in SCENARIOS if shutil.which(SCENARIOS[name][0], path=SEARCH)]
    for name in SCENARIOS:
        # Without this a command that the shell lacks would be Debian's on both sides.
        kind = subprocess.run([binary, "--norc", "--noprofile", "-c", 'type -t "$0"', SCENARIOS[name][0]], capture_output=True, text=True).stdout
        if kind.strip() != "builtin":
            print(f"FAIL {SCENARIOS[name][0]} is no builtin of {binary}")
            return 1
        if name not in names:
            print(f"SKIP {name}: the program to compare with is not installed")
    failed = 0
    with tempfile.TemporaryDirectory(prefix="net-tools-", dir="/var/tmp") as scratch:
        folder = Path(scratch)
        shutil.copy(binary, folder / "bash")
        for name in names:
            (folder / f"script-{name}").write_text(SCENARIOS[name][1] + "\n")
        jobs = [(side, name) for name in names for side in ("ref", "new")]
        with ThreadPoolExecutor(4) as pool:
            results = dict(zip(jobs, pool.map(lambda job: run(folder, *job), jobs)))
        for name in names:
            want, have = results["ref", name], results["new", name]
            if "status 0" not in want and ("unshare:" in want or "net-tools-smoke:" in want):
                print(f"SKIP {name}: {want.strip().splitlines()[-1]}")
                continue
            good = want == have and want.count("\nstatus ") > 9
            # Those of lnstat end with 1 in any case; the others must also have done something.
            good = good and (name in ("lnstat", "rtstat", "ctstat") or want.count("status 0") > 9)
            failed += not good
            print("ok" if good else "FAIL", name, f"({want.count(chr(10) + 'status ')} commands)")
            if not good:
                print("\n".join(difflib.unified_diff(want.split("\n"), have.split("\n"), "Debian", "bash-os", "", "", 2)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
