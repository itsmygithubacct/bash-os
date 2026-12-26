# SPDX-License-Identifier: MIT
# Connection files made and changed by `nmcli --offline`: prints what each
# command line gives and its exit status. offline.sh compares that with
# offline.expected, recorded from NetworkManager 1.52.1.
export LC_ALL=C
U=11111111-2222-3333-4444-555555555555
C="[connection]\nid=a\nuuid=$U\n"

tell() {
  local out
  out=$(nmcli --offline "$@" 2>/dev/null); set -- $?
  while [ -n "$out" ] && read -r line; do
    case $line in '') ;; uuid=$U) echo "$line" ;; uuid=*) echo uuid= ;; *) printf '%s\n' "$line" ;; esac
  done <<<"$out"
  echo "status $1"
}
# FILE WORD...: the file with the changes
change() { local file=$1; shift; echo "=== '$*' <- '$file'"; printf "$file" | tell connection modify "$@"; }
add() { echo "=== add '$*'"; tell connection add "$@" </dev/null; }
r() { change "$C$1" connection.id x; }
t() { change "$2" connection.id x; }
m() { local more=$1; shift; change "$C$more" "$@"; }
a() { add type "$@"; }


# The format of the file
H="${C}type=ethernet\n"
t comment "# c\n$H\n#d\n[ethernet]\n ; x\nmtu=5\n"
t spaces "$H[ethernet]\n  mtu = 5  \n"
t dupkey "$H[ethernet]\nmtu=5\nmtu=6\n"
t dupgroup "$H[ethernet]\nmtu=5\n[connection]\nzone=z\n"
t unknownkey "$H[ethernet]\nfoo=5\n[nosuch]\na=b\n"
t nmgroup "$H[.nmmeta]\nnm-generated=true\n[user]\nfoo.bar=5\nx=1\n"
t nogroup "id=a\n$H"
t badline "$H[ethernet]\njunk\n"
t emptykey "$H[ethernet]\n=5\n"
t badgroup "$H[ethernet\nmtu=5\n"
t oldname "$H[802-3-ethernet]\nmtu=7\n"
t bothnames "$H[802-3-ethernet]\nmtu=7\n[ethernet]\nmtu=8\n"
t oldtype "[connection]\nid=a\nuuid=$U\ntype=802-3-ethernet\n"
t nouuid "[connection]\nid=a\ntype=ethernet\n"
t noid "[connection]\nuuid=$U\ntype=ethernet\n"
t notype "[connection]\nid=a\nuuid=$U\n"
t noconn "[ethernet]\nmtu=5\n"
t empty ""
t locale "[connection]\nid=a\nid[de]=b\nuuid=$U\ntype=ethernet\n"
t crlf "[connection]\r\nid=a\r\nuuid=$U\r\ntype=ethernet\r\n"
t badutf "$H""zone=\377x\n"
t ipold "$H[ipv4]\nmethod=manual\naddresses1=10.0.0.2;24;10.0.0.1;\naddress2=10.1.1.1/8,10.2.2.2\ndns=1.1.1.1;\nroutes1=10.5.0.0/16,10.0.0.9,3\nroute2=1.2.3.0/24\nroute2_options=mtu=1400,table=5\n"
t ip6 "$H[ipv6]\nmethod=manual\naddress1=2001:db8::1/64,fe80::1\naddresses2=2001:db8::2/64\ndns=2606:4700::1111;\ndns-search=a.b;c;\nroute1=2001::/16,fe80::2\n"
t gaps "$H[ipv4]\nmethod=manual\naddress7=10.0.0.2/24\naddress3=10.0.0.3\naddress=10.0.0.4/30\n"
t rules "$H[ipv4]\nmethod=auto\nrouting-rule1=priority 5 from 10.0.0.0/8 table 7\nrouting-rule2=priority 6 to 1.2.3.4 table 8 iif eth0\n"
t bond "[connection]\nid=a\nuuid=$U\ntype=bond\ninterface-name=b0\n[bond]\nmiimon=100\nmode=active-backup\nprimary=eth0\nzz=1\n"
t bond2 "[connection]\nid=a\nuuid=$U\ntype=bond\ninterface-name=b0\n[bond]\nmode=4\nlacp_rate=1\n"
t vpn "[connection]\nid=a\nuuid=$U\ntype=vpn\n[vpn]\nservice-type=org.x\nb=1\na=x y\\\\sz\n[vpn-secrets]\npw=s;t\n"
t wg "[connection]\nid=a\nuuid=$U\ntype=wireguard\ninterface-name=w0\n[wireguard]\nprivate-key=aPb0ZR0XTcGvxZgtUpFNEu7GQtEQvXZ5bTcUwJ8UZ2M=\nlisten-port=5\n[wireguard-peer.xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=]\nendpoint=1.2.3.4:55\nallowed-ips=10.0.0.0/8;fe80::/64;\npersistent-keepalive=25\n"
t wifipsk "[connection]\nid=a\nuuid=$U\ntype=wifi\n[wifi]\nssid=a\\\\;b\nseen-bssids=00:11:22:33:44:55;\n[wifi-security]\nkey-mgmt=wpa-psk\npsk= lead\n"
t wifinum "[connection]\nid=a\nuuid=$U\ntype=wifi\n[wifi]\nssid=97;98;\nmac-address=170;187;204;221;238;255;\n"
t eapcert "$H[802-1x]\neap=tls;\nidentity=u\nca-cert=/etc/hosts\nclient-cert=/etc/rel.pem\nprivate-key=/k.p12\nprivate-key-password=x\n"
t eapblob "$H[802-1x]\neap=tls;\nidentity=u\nca-cert=data:;base64,AAEC\nclient-cert=pkcs11:a=b\nprivate-key=pkcs11:c\n"
t perms "[connection]\nid=a\nuuid=$U\ntype=ethernet\npermissions=user:bob:;user:al:;\ntimestamp=1700000000\nread-only=true\n"


# The order of the sections
D="${C}interface-name=a0\n"
IP="[proxy]\n[ipv6]\nmethod=auto\n[ipv4]\nmethod=auto\n[user]\na.b=c\n[tc]\nqdisc.root=fq_codel\n[match]\ndriver=e;\n[link]\ntx-queue-length=5\n[hostname]\npriority=5\n[ethtool]\nring-rx=5\n"
X="[802-1x]\neap=peap;\nidentity=u\nphase2-auth=mschapv2\n"
t eth "${D}type=ethernet\n$IP$X[sriov]\ntotal-vfs=3\n[dcb]\napp-fcoe-flags=1\n[ethernet]\nmtu=5\n"
t wifi "${D}type=wifi\n$IP$X[wifi-security]\nkey-mgmt=wpa-eap\n[wifi]\nssid=a\n"
t bridge "${D}type=bridge\n$IP[bridge]\n[ethernet]\n"
t bond "${D}type=bond\n$IP[bond]\nmode=balance-rr\n[ethernet]\n"
t vlan "${D}type=vlan\n$IP[vlan]\nid=5\nparent=e0\n[ethernet]\n"
t pppoe "${D}type=pppoe\n$IP$X[ppp]\n[pppoe]\nusername=u\n[ethernet]\n"
t gsm "${D}type=gsm\n$IP[ppp]\n[serial]\n[gsm]\napn=a\n"
t cdma "${D}type=cdma\n$IP[ppp]\n[serial]\n[cdma]\nnumber=1\n"
t bt "${D}type=bluetooth\n$IP[ppp]\n[serial]\n[gsm]\napn=a\n[bluetooth]\ntype=dun\nbdaddr=00:11:22:33:44:55\n"
t btnap "${D}type=bluetooth\n$IP[bridge]\n[bluetooth]\ntype=nap\n"
t macsec "${D}type=macsec\n$IP$X[macsec]\nmode=1\nparent=e0\n[ethernet]\n"
for k in team tun veth vxlan ipvlan macvlan dummy ip-tunnel; do
 case $k in tun) v='mode=1\n';; veth) v='peer=v1\n';; vxlan) v='id=5\nremote=10.0.0.2\n';; ipvlan|macvlan) v='mode=1\nparent=e0\n';; ip-tunnel) v='mode=1\nremote=10.0.0.2\n';; *) v=;; esac
 t $k "${D}type=$k\n$IP[$k]\n$v[ethernet]\n"; done
t ib "${D}type=infiniband\n$IP[sriov]\n[infiniband]\ntransport-mode=datagram\n"
for p in bond bridge team vrf ovs-port; do t port-$p "${D}type=ethernet\ncontroller=c0\nport-type=$p\n[${p/ovs-port/ovs-interface}${p/#*/}]\n[$p-port]\n[match]\ndriver=e;\n[link]\ntx-queue-length=5\n[ethtool]\nring-rx=5\n[ethernet]\n"; done
t dpdk "${D}type=ovs-interface\ncontroller=op0\nport-type=ovs-port\n$IP[ovs-dpdk]\ndevargs=x\n[ovs-interface]\ntype=dpdk\n[ethernet]\n"
t wrong "${D}type=ethernet\n[wifi]\nssid=a\n[vlan]\nid=5\n[gsm]\napn=a\n[bond]\n[wireguard]\n[vpn]\nservice-type=x\n[generic]\n"


# Values in a file
I="type=ethernet\n[ipv4]\nmethod=auto\n"
for a in 'address1=10.0.0.1\n' 'address1=10.0.0.1/33\n' 'address1=10.0.0.1/24,10.0.0.9,x\n' 'address1=10.0.0.1/24;10.0.0.9\n' 'address1=10.0.0.1/8\naddress2=10.0.0.1/24\n' 'address1=foo\n' 'address1=10.0.0.1/24,bad\n' 'addresses=10.0.0.1/24;10.0.0.2/8;\n' 'address01=10.0.0.1/8\n' 'address1=10.0.0.1/8\naddress1_options=x\n' 'address0=10.0.0.5/8\naddress1=10.0.0.6/8\naddress10=10.0.0.7/8\naddress9=10.0.0.8/8\n' 'gateway=10.0.0.1\naddress1=10.0.0.3/8,10.0.0.9\n' 'address1=10.0.0.3/8\naddress2=10.0.0.4/8,10.0.0.9\n' 'address1=10.0.0.3/8,0.0.0.0\n' \
 'route1=10.0.0.1\n' 'route1=10.0.0.0/8,,5\n' 'route1=10.0.0.0/8,0.0.0.0,5\n' 'route1=10.0.0.0/8,5\n' 'route1=10.0.0.0/8,1.1.1.1,x\n' 'route1=10.0.0.0/8;1.1.1.1;6;\n' 'route1=10.0.0.0/8\nroute1_options=foo=1,mtu=x,onlink=1\n' 'route1=1.0.0.0/8\nroute1_options=type=local,scope=5,tos=7,window=100,initcwnd=1,initrwnd=2,quickack=true,rto_min=5,advmss=6,src=1.2.3.4,table=254,weight=3\n' 'route1=0.0.0.0/0,1.1.1.1\n' 'routes=1.0.0.0/8;2.0.0.0/8;\n' 'route2=1.0.0.0/8\nroute1=2.0.0.0/8\n' 'route1=1.0.0.0/8\nroute2=1.0.0.0/8\n' 'route1=1.0.0.0/8,1.1.1.1,4294967295\n' \
 'routing-rule1=foo\n' 'routing-rule1=from 1.1.1.1 priority 7 lookup main\n' 'routing-rule1=priority 5 from 0.0.0.0/0 table 254\n' 'routing-rule2=priority 5 not from 1.1.1.0/24 to 2.2.2.2 tos 0x10 fwmark 5 ipproto 6 sport 1-2 dport 3 uidrange 1-5 iif a oif b table 9 suppress_prefixlength 0\n' 'routing-rule1=priority 5 type blackhole\n' 'routing-rule1=priority 9 fwmark 0x1/0x1 table 5\n' 'routing-rule1=priority 9 from all to all table 5 l3mdev\n' \
 'dns=1.1.1.1;foo;\n' 'dns=1.1.1.1;1.1.1.1;\n' 'dns=1.1.1.1#a.b;tls://1.2.3.4#x;https://a;udp://1.1.1.1:53;1.1.1.1:55;\n' 'dns-search=a;;b;~x;\n' 'dns-options=ndots:2;foo;rotate;ndots:3;\n' 'may-fail=false\nignore-auto-dns=true\nnever-default=1\n' 'dhcp-iaid=mac\n'; do r "$I$a"; done
J="type=ethernet\n[ipv6]\nmethod=auto\n"
for a in 'address1=FE80::0001/64\n' 'address1=2001:db8::1\n' 'address1=2001:db8::1/64,2001:db8::2\n' 'address1=1.1.1.1/8\n' 'route1=2001::1/16,::,5\n' 'dns=2606:4700::1111;FE80::1%%eth0;fe80:0::2;\n' 'token=::5\naddr-gen-mode=0\n' 'ip6-privacy=5\n' 'addr-gen-mode=3\n'; do r "$J$a"; done
r "type=ethernet\n[user]\nfoo.bar=5\nmy.x-y=a;b\n"; r "type=ethernet\n[ethernet-s390-options]\nlayer2=1\nzz=1\n[ethernet]\ns390-subchannels=0.0.1;0.0.2;0.0.3;\n"
r "type=ethernet\n[tc]\nqdisc.root=fq_codel\nqdisc.foo=x\nqdisc.1:=handle 2: sfq\ntfilter.ffff:=matchall\n[sriov]\ntotal-vfs=2\nvf.0=\nvf.1=mac=00:11:22:33:44:55 spoof-check=true min-tx-rate=5 max-tx-rate=6 vlans=1.2.ad;3\nvf.x=1\n"
r "type=ethernet\n[proxy]\nmethod=1\npac-url=http://a/b\nbrowser-only=true\n"
r "type=team\ninterface-name=t\n[team]\nconfig={ \"runner\": {\"name\": \"lacp\"} }\n"
r "type=wireguard\ninterface-name=w0\n[wireguard-peer.bad]\nendpoint=1.1.1.1:5\n[wireguard-peer.xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=]\nendpoint=foo\nallowed-ips=1.1.1.1;x;\npreshared-key=aPb0ZR0XTcGvxZgtUpFNEu7GQtEQvXZ5bTcUwJ8UZ2M=\npreshared-key-flags=0\n"


# Data center bridging and permissions
r '[dcb]\npriority-flow-control=1;0;1;0;1;0;1;0;\npriority-flow-control-flags=1\n'; r '[dcb]\npriority-flow-control=1;0;1;0;1;0;1;0;\n'; r '[dcb]\npriority-group-flags=1\npriority-group-bandwidth=100;0;0;0;0;0;0;0;\npriority-group-id=1;2;3;4;5;6;7;15;\npriority-traffic-class=1;2;3;4;5;6;7;0;\n'; r '[dcb]\npriority-group-id=1;2;3;4;5;6;7;9;\n'; r '[dcb]\npriority-traffic-class=1,2,3,4,5,6,7,8\n'
r 'permissions=user:bob\n'; r 'permissions=user:bob:x;\n';r 'permissions=bob;\n'


# Changes
E="type=ethernet\n[ipv4]\nmethod=auto\n[ipv6]\nmethod=auto\n"
M="type=ethernet\n[ipv4]\nmethod=manual\naddress1=10.0.0.2/24\ndns=1.1.1.1;8.8.8.8;\nroute1=1.0.0.0/8,10.0.0.1\n[ipv6]\nmethod=auto\n"
m "$M" ipv4.gateway 10.0.0.1; m "$M" +ipv4.addresses 10.0.0.3; m "$M" -ipv4.dns 1.1.1.1; m "$M" -ipv4.dns 0; m "$M" -ipv4.dns 9.9.9.9
m "$M" +ipv4.routes "2.0.0.0/8 10.0.0.9 5 mtu=1400 table=7 onlink=true src=10.0.0.2"; m "$M" ipv4.routes "2.0.0.0/8 type=blackhole"; m "$M" ipv4.routes "2.0.0.1/8 lock-mtu=true cwnd=5"
m "$M" ipv4.addresses ''; m "$M" ipv4.method auto; m "$M" ipv4.method disabled; m "$M" ipv4.method shared; m "$M" ipv4.gateway ''
m "$E" ipv4.routing-rules "priority 5 from 10.0.0.0/8 table 7, priority 6 to 1.1.1.1 fwmark 0x5/0xff table 9 not iif eth0 oif x ipproto tcp sport 5-9 dport 80 suppress_prefixlength 3"
m "$E" ipv6.addresses "2001:db8::1/64" ipv6.method manual ipv6.gateway fe80::1 ipv6.routes "2002::/16 fe80::3 9"
m "$E" tc.qdiscs "root fq_codel limit 100, parent 1:2 handle 5: sfq" tc.tfilters "parent ffff: matchall action simple sdata hi"
m "$E" sriov.total-vfs 4 sriov.vfs "0 mac=00:11:22:33:44:55 trust=true, 1 vlans=5.3.q;6"
m "$E" bridge.stp no
m "$E" 802-1x.eap tls 802-1x.identity u 802-1x.ca-cert /etc/hosts 802-1x.client-cert file:///etc/hosts
m "$E" 802-3-ethernet.s390-options "layer2=1" ethernet.speed 100 ethernet.duplex full
m "$E" connection.permissions "user:bob,al" connection.zone "a;b c" connection.secondaries $U
m "$E" remove ipv4; m "$E" remove ethernet; m "$E" match.path 'a,b\,c d'; m "$E" ethtool.ring-rx 5 ethtool.fec-mode "auto,rs"
W="type=wifi\n[wifi]\nssid=abc\n[ipv4]\nmethod=auto\n[ipv6]\nmethod=auto\n"
for s in 'a;b' ' lead' 'tr ' 'a\b' 'é' '1;2;' '12' $'a\tb'; do m "$W" wifi.ssid "$s"; done
m "$W" wifi-sec.key-mgmt wpa-psk wifi-sec.psk 'x;y=z\ q ' wifi-sec.proto rsn wifi-sec.pairwise ccmp,tkip wifi-sec.group ccmp wifi.band a wifi.channel 36 wifi.mode ap wifi.powersave 2 wifi.wake-on-wlan magic,tcp
m "$W" wifi-sec.key-mgmt none wifi-sec.wep-key0 1234567890
B="type=bond\ninterface-name=b0\n[bond]\nmode=802.3ad\nmiimon=100\n"
m "$B" +bond.options updelay=200; m "$B" -bond.options miimon; m "$B" bond.options mode=active-backup,primary=eth0; m "$B" bond.options foo=1; m "$B" bond.options "mode=balance-rr,lacp_rate=1"
m "type=vpn\n[vpn]\nservice-type=org.x\nk=v\n" +vpn.data "a = b c, d=e" vpn.secrets "p=q;r" vpn.user-name bob vpn.persistent yes
m "type=bridge\ninterface-name=b0\n" bridge.vlans "5 pvid untagged, 7-9" bridge.vlan-protocol 802.1ad bridge.group-address 01:80:C2:00:00:05
m "type=vlan\ninterface-name=v0\n[vlan]\nid=5\nparent=e0\n" vlan.flags 0 vlan.ingress-priority-map 1:2,3:4 vlan.egress-priority-map 0:7
m "type=wireguard\ninterface-name=w0\n" wireguard.private-key aPb0ZR0XTcGvxZgtUpFNEu7GQtEQvXZ5bTcUwJ8UZ2M= wireguard.listen-port 5 wireguard.fwmark 9


# A new connection of each type
a 6lowpan ifname 6l0 6lowpan.parent eth0
a olpc-mesh ifname m0 ssid abc
a wifi ssid abc
a ethernet
a adsl username u protocol pppoa encapsulation vcmux
a bluetooth bdaddr 00:11:22:33:44:55 bt-type panu
a bluetooth bdaddr 00:11:22:33:44:55 bt-type dun-gsm apn a.b
a bond ifname bond0
a bridge ifname br0
a cdma ifname '*'
a dummy ifname d0
a generic ifname g0
a gsm ifname '*' apn a.b
a hsr ifname h0 hsr.port1 eth0 hsr.port2 eth1
a infiniband ifname ib0
a ip-tunnel ifname t0 mode gre remote 10.0.0.2
a ipvlan ifname i0 dev eth0 mode l2
a loopback ifname lo
a macsec ifname ms0 dev eth0 mode psk cak 00112233445566778899aabbccddeeff ckn 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
a macvlan ifname mv0 dev eth0 mode bridge
a ovs-bridge ifname ob0
a ovs-interface ifname oi0 master op0
a ovs-port ifname op0 master ob0
a pppoe ifname p0 username u
a team ifname tm0
a tun ifname tn0 mode tap
a veth ifname v0 peer v1
a vlan ifname vl0 dev eth0 id 5
a vpn vpn-type openvpn
a vrf ifname vr0 table 5
a vxlan ifname vx0 id 5 remote 10.0.0.2
a wifi-p2p ifname wp0 peer 00:11:22:33:44:55
a wimax ifname wm0 nsp abc
a wireguard ifname wg0
a wpan ifname wn0
a ethernet ifname e0 master bond0 slave-type bond
a ethernet ifname e0 master br0 slave-type bridge
a ethernet ifname e0 master tm0 slave-type team
a ethernet ifname e0 master op0 slave-type ovs-port
a bond-slave ifname e0 master bond0
a wifi ssid abc wifi-sec.key-mgmt wpa-eap 802-1x.eap peap 802-1x.identity u 802-1x.phase2-auth mschapv2 802-1x.password p


# The command line
E="${C}type=ethernet\ninterface-name=a0\n"
for words in '' type 'type foo' 'type v' 'type vl' 'type vlan dev e' 'type vlan dev e id 5 -- connection.zone b' 'type e ifname * con-name n' 'type bond' 'type bond type ethernet' \
  'type bond ifname b mode 1 miimon 5 primary e' 'type bridge ifname b mac 00:11:22:33:44:55' 'type bluetooth addr 00:11:22:33:44:55 bt-type dun' 'type bluetooth addr 00:11:22:33:44:55 bt-type x' \
  'type ethernet ip4 10.0.0.1/8 ip4 10.0.0.2/8 gw4 10.0.0.9 ip6 fe80::1/64' 'type ethernet ipv4.method auto ip4 10.0.0.1/8' 'type ethernet controller ifname/c port-type vrf ifname a' \
  'type ethernet controller c port-type ovs-port ifname a' 'type ethernet controller c port-type bridge priority 5' 'type ethernet controller c port-type bridge path-cost 5' 'ifname a type ethernet save no' \
  'type wifi ssid x mode ap wifi.band bg wifi-s.key-m wpa-psk wifi-sec.psk abcdefgh' 'type ethernet remove ipv4' 'type ethernet connection.type wifi' 'type vpn vpn-type openvpn user u vpn.data a=b'; do
  set -f; add $words; set +f
done
for words in 'eth.mtu 5' 'ethe.mt 5' 'c.id' 'ip4 10.0.0.1/8' 'ipv4.meth disabled' 'ip.method auto' 'remove 802-1x' 'remove connection' 'remove wifi' 'remove' 'type bond' 'wifi.ssid a' 'foo.bar 1' 'foo 1' '-- con-name x' \
  '+ipv4.dns 1.1.1.1 +ipv4.dns 2.2.2.2 -ipv4.dns 0' 'connection.port-type bond connection.controller c' 'controller c port-type team team-port.prio 5' 'user.data a.b=1'; do change "$E" $words; done
