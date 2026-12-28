#!/usr/bin/env bash
# links.sh: our NetworkManager service makes the links that connections ask for, gives them ports, and takes them away.
# Everything happens in a private user, mount and network namespace with a D-Bus of its own.
set -u
cd "$(dirname "$0")/../.." || exit 1
if [[ ${1:-} != inside ]]; then
  D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
  cp loadables/_mbedtls/sha256.h "$D/_mbedtls_sha256.h"
  printf '#include "nm-service.h"\nint main (void) { return nm_service ("unix:path=/run/bus"); }\n' >"$D/main.c"
  F=(loadables/_nm/nm-{active,apply,auto,lease,shared,notes,make,point,default,wifi,agent,dns,bus,link,object,net,service,allow,radio,external,store,settings,dict,variant,conn,keyfile,check,bond,tc,team,rules,set,line}.c loadables/_mbedtls/sha256.c "$D/main.c")
  build() { printf '%s\n' "${F[@]}" | xargs -P 8 -I{} sh -c 'cc=$1 d=$2 f=$3; shift 3; exec $cc -std=gnu11 -g -O1 -Iloadables/_nm -I"$d" "$@" -c "$f" -o "$d/$(basename "$f").o"' sh "${CC:-cc}" "$D" {} "$@" && "${CC:-cc}" "$@" "$D"/*.o -o "$D/service"; }
  build -fsanitize=address,undefined -fno-sanitize-recover=all 2>/dev/null || build || exit 1
  timeout -k 5 300 unshare -Urnmpf --kill-child bash "$0" inside "$D"
  exit
fi
D=$2 bad=0 C=/etc/NetworkManager/system-connections N=org.freedesktop.NetworkManager P=/org/freedesktop/NetworkManager
is() { if [[ $2 == "$3" ]]; then echo "ok   $1"; else bad=1; printf 'FAIL %s\n  is     %s\n  wanted %s\n' "$1" "$2" "$3"; fi; }
has() { if [[ $2 == *$3* ]]; then echo "ok   $1"; else bad=1; printf 'FAIL %s\n  is     %s\n  without %s\n' "$1" "$2" "$3"; fi; }
for x in /etc /run /var/lib; do mount -t tmpfs none $x || exit 1; done
mount -t proc proc /proc; mount -t sysfs sys /sys || exit 1
mkdir -p $C /etc/NetworkManager/conf.d; printf '[main]\nno-auto-default=*\n' >/etc/NetworkManager/conf.d/t.conf
echo 0123456789abcdef0123456789abcdef >/etc/machine-id; echo root:x:0:0::/:/bin/sh >/etc/passwd
cat >/run/bus.conf <<'X'
<busconfig><listen>unix:path=/run/bus</listen><policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/><allow user="*"/></policy></busconfig>
X
ip link set lo up; ip link add base type dummy; ip link set base up
# A stand-in for wpa_supplicant, in front of the one there may be.
mount -t tmpfs none /usr/local/sbin && cp tests/nmcli/supplicant.py /usr/local/sbin/wpa_supplicant && chmod 755 /usr/local/sbin/wpa_supplicant || exit 1
[[ ! -e /usr/sbin/wpa_supplicant ]] || mount --bind /usr/local/sbin/wpa_supplicant /usr/sbin/wpa_supplicant || exit 1
n=0
# file NAME TYPE LINK [LINE...]: a connection; LINE after "-" goes to [connection]
file() {
  local name=$1 type=$2 link=$3 more=(); shift 3
  while [[ ${1:-} == -* ]]; do more+=("${1#-}"); shift; done
  { printf '[connection]\nid=%s\nuuid=%08d-1111-4111-8111-111111111111\ntype=%s\ninterface-name=%s\n' "$name" $((++n)) "$type" "$link"
    printf '%s\n' "${more[@]}" "$@"; [[ $* == *'[ipv4]'* || ${more[*]} == *controller* ]] || printf '[ipv4]\nmethod=disabled\n[ipv6]\nmethod=disabled\n'; } >"$C/$name.nmconnection"
  chmod 600 "$C/$name.nmconnection"
}
KEY=$(head -c 32 /dev/zero | tr '\0' A | base64)
# Kernels do not have every kind: only those that can be made by hand are asked for.
can() { local rc; ip link add try "${on[@]}" type "$@" 2>/dev/null; rc=$?; ip link del try 2>/dev/null; [[ $rc = 0 ]] || echo "skip $1: the kernel has none"; return $rc; }
have=" " on=()
want() { can "${@:2}" && have+="$1 "; }
want bridge bridge; want bond bond; want veth veth peer name try1; on=(link base); want vlan vlan id 9; want macvlan macvlan; on=()
want vxlan vxlan id 9 dstport 4789; want vrf vrf table 77; want gre gre remote 10.0.0.9; want wireguard wireguard
file dummy dummy du0 '[ipv4]' method=manual address1=10.1.0.2/24 '[ipv6]' method=disabled
file late dummy du1 -autoconnect=false
[[ $have == *' bridge '* ]] && file bridge bridge br0 '[bridge]' stp=false priority=4096 '[ipv4]' method=manual address1=10.2.0.1/24 '[ipv6]' method=disabled && file port dummy po0 -controller=br0 -port-type=bridge '[bridge-port]' priority=7 path-cost=55
[[ $have == *' bond '* ]] && file bond bond bo0 '[bond]' mode=active-backup
[[ $have == *' veth '* ]] && file veth veth ve0 '[veth]' peer=ve1
[[ $have == *' vlan '* ]] && file vlan vlan vl0 '[vlan]' id=5 parent=base
[[ $have == *' macvlan '* ]] && file macvlan macvlan mv0 '[macvlan]' mode=2 parent=base
[[ $have == *' vxlan '* ]] && file vxlan vxlan vx0 '[vxlan]' id=7 remote=10.0.0.9
[[ $have == *' vrf '* ]] && file vrf vrf vr0 '[vrf]' table=900
[[ $have == *' gre '* ]] && file gre ip-tunnel gr0 '[ip-tunnel]' mode=2 remote=10.0.0.9 local=10.0.0.8 input-key=5
[[ $have == *' wireguard '* ]] && file wireguard wireguard wg0 '[wireguard]' "private-key=$KEY" mtu=1300 "[wireguard-peer.$KEY]" 'endpoint=10.0.0.9:51820' 'allowed-ips=10.3.0.0/24;'
[[ $have == *' veth '* ]] && ip link add lan0 type veth peer name lan1 && ip link set lan1 up &&
  login() { file "$1" ethernet lan0 -autoconnect=false '[802-1x]' 'eap=peap;' identity=joe phase2-auth=mschapv2 "${@:2}" '[ipv4]' method=manual address1=10.4.0.1/24 '[ipv6]' method=disabled; } &&
  login inside 'password=open sesame' "ca-cert=data:;base64,$(printf 'a certificate' | base64)" && login unknown
dbus-daemon --config-file=/run/bus.conf --nofork --nopidfile 2>/run/bus.log &
for _ in {1..100}; do [[ -S /run/bus ]] && break; sleep .05; done
"$D/service" 2>/run/service.log & S=$!
b() { timeout 10 busctl --address=unix:path=/run/bus "$@" 2>&1; }
get() { b get-property $N "$1" "$2" "$3" | cut -d' ' -f2-; }
# device NAME: the path of its object; one call for a link that is there, all have to be looked at for a planned one
device() { local p; p=$(b call $N $P $N GetDeviceByIpIface s "$1") && { p=${p#*\"}; echo "${p%\"*}"; return; }; for p in $(get $P $N AllDevices | tr -d '"' | cut -d' ' -f2-); do [[ $(get "$p" $N.Device Interface) == "\"$1\"" ]] && { echo "$p"; return; }; done; }
state() { local p; p=$(device "$1"); [[ -z $p ]] || get "$p" $N.Device State; }          # nothing when there is no such device
until_() { local want=$1 i; shift; for i in {1..150}; do [[ $("$@") == "$want" ]] && return; sleep .1; done; }
until_ 100 state du0
link() { ip -d -o link show dev "$1" 2>&1; }
is 'a dummy link with its address' "$(ip -o -4 addr show dev du0 | grep -o '10.1.0.2/24')" 10.1.0.2/24
is 'one that is not to go up by itself is only planned' "$(ip link show dev du1 2>&1; state du1; get "$(device du1)" $N.Device Real)" $'Device "du1" does not exist.\n10\nfalse'
for x in $have; do case $x in
bridge) until_ 100 state br0; has bridge "$(link br0)" 'stp_state 0 priority 4096'; has 'its port' "$(link po0)" 'master br0'; has 'priority and cost of the port' "$(link po0)" 'priority 7 cost 55'; is 'the port has no addresses' "$(ip -o addr show dev po0)" ''; is 'the bridge does' "$(ip -o -4 addr show dev br0 | grep -o 10.2.0.1/24)" 10.2.0.1/24;;
bond) has bond "$(link bo0)" 'bond mode active-backup miimon 100';;
veth) has veth "$(link ve0)" 've0@ve1';;
vlan) has VLAN "$(link vl0)" 'vlan protocol 802.1Q id 5';;
macvlan) has macvlan "$(link mv0)" 'macvlan mode bridge';;
vxlan) has VXLAN "$(link vx0)" 'vxlan id 7 remote 10.0.0.9';;
vrf) has VRF "$(link vr0)" 'vrf table 900';;
gre) has 'a tunnel' "$(link gr0)" 'gre remote 10.0.0.9 local 10.0.0.8'; has 'its key' "$(link gr0)" 'ikey 0.0.0.5';;
wireguard) has WireGuard "$(link wg0)" 'mtu 1300';;
esac; done
connection() { local p; for p in $(b call $N $P/Settings $N.Settings ListConnections | tr -d '"' | cut -d' ' -f3-); do [[ $(get "$p" $N.Settings.Connection Filename) == *"/$1.nmconnection\"" ]] && { echo "$p"; return; }; done; }
b call $N $P $N ActivateConnection ooo "$(connection late)" / / >/dev/null; until_ 100 state du1
has 'made when asked for' "$(link du1)" ' dummy '
b call $N "$(device du1)" $N.Device Disconnect >/dev/null; until_ 10 state du1
is 'and gone when not needed any more' "$(ip link show dev du1 2>&1)" 'Device "du1" does not exist.'
ip link del du0; sleep .5; until_ 100 state du0
is 'one that somebody deleted is made again' "$(ip -o -4 addr show dev du0 | grep -o '10.1.0.2/24')" 10.1.0.2/24
if [[ -x out/bash-nmcli ]]; then
  client() { DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/bus timeout 12 out/bash-nmcli --noprofile --norc -c 'builtin nmcli "$@"' nmcli "$@"; }
  client connection migrate --plugin keyfile dummy >/dev/null
  is 'migrate a profile with the client' "$? $(state du0)" '0 100'
  client connection migrate --plugin missing dummy >/dev/null 2>&1
  is 'an unknown storage plugin leaves it in place' "$? $(state du0)" '1 100'
  client device checkpoint du0 -- /bin/true <<< Yes >/dev/null
  is 'commit a checkpoint' "$? $(get $P $N Checkpoints)" '0 0'
  client device checkpoint -t 1 du0 -- /bin/sleep 2 <<< Yes >/dev/null 2>&1
  is 'the command outlived its checkpoint' "$? $(get $P $N Checkpoints)" '1 0'
  client device checkpoint -t 1 du0 -- /bin/true </dev/null >/dev/null
  is 'EOF does not commit' "$?" 1
  until_ 0 get "$P" "$N" Checkpoints
  is 'the service removes it after the timeout' "$(get $P $N Checkpoints)" 0
fi
point() { b call $N $P $N "$@" | cut -d'"' -f2; }
K=$(point CheckpointCreate aouu 0 0 2)
b call $N $P $N CheckpointCreate aouu 0 0 0 | grep -q 'already' ; is 'a second checkpoint for the same devices' $? 0
b call $N "$(connection dummy)" $N.Settings.Connection Delete >/dev/null; until_ '' state du0
file extra dummy du2; b call $N $P/Settings $N.Settings LoadConnections as 1 $C/extra.nmconnection >/dev/null; until_ 100 state du2
b call $N $P $N CheckpointRollback o "$K" >/dev/null; until_ 100 state du0; until_ '' state du2
is 'going back: what was deleted is there' "$(ip -o -4 addr show dev du0 | grep -o '10.1.0.2/24'; ls $C/dummy.nmconnection)" $'10.1.0.2/24\n'$C/dummy.nmconnection
is 'and what is new has gone' "$(ip link show dev du2 2>&1; ls $C | grep extra)" 'Device "du2" does not exist.'
K=$(point CheckpointCreate aouu 0 1 0); b call $N "$(device du0)" $N.Device Disconnect >/dev/null; until_ 10 state du0; until_ 100 state du0
is 'by itself after its time' "$(state du0) $(get $P $N Checkpoints)" '100 0'
if [[ $have == *' veth '* ]]; then
  up() { b call $N $P $N ActivateConnection ooo "$(connection "$1")" / / >/dev/null; }
  up inside; until_ 100 state lan0
  is 'a cable with a login' "$(state lan0) $(ip -o -4 addr show dev lan0 | grep -o 10.4.0.1/24)" '100 10.4.0.1/24'
  is 'what the supplicant was told' "$(grep -v '^start' /run/supplicant.log | LC_ALL=C sort)" $'ca_cert holds a certificate mode 600\neap PEAP\neapol_flags 0\nfragment_size 1266\nidentity joe\nkey_mgmt IEEE8021X\npassword open sesame\nphase2 "auth=MSCHAPV2"'
  up unknown; until_ 30 state lan0
  is 'nobody knows the password' "$(get "$(device lan0)" $N.Device StateReason) $(ls -A /run/NetworkManager/wpa)" '30 0 '
  is 'each supplicant has ended' "$(grep -c '^end' /run/supplicant.log)" "$(grep -c '^start' /run/supplicant.log)"
fi
b call $N $P $N Enable b false >/dev/null; until_ 10 state du0; sleep .3
is 'without networking none is left' "$(ip -o link | grep -c ' \(du\|br\|po\|bo\|ve\|vl\|mv\|vx\|vr\|wg\)[0-9]')" 0
has 'what is not ours stays' "$(link base)" UP
b call $N $P $N Enable b true >/dev/null; until_ 100 state du0
has 'and then they are back' "$(link du0)" ' dummy '
kill $S; wait $S; is 'its end' $? 0
is 'nothing to say' "$(cat /run/service.log)" ''
exit $bad
