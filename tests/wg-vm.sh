#!/bin/bash
# VM only. Copy this file and out/bash with vm put, then run with Debian Bash.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname ]] || exit 77
for serial in A B; do
    disk=$(readlink -f "/dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCH$serial") || exit 77
    [[ $disk == /dev/sd[ab] && -b $disk && $(cat "/sys/block/${disk##*/}/size") == 1048576 ]] || exit 77
done
ulimit -v 4000000 -t 60
umask 077
export LC_ALL=C WG_ENDPOINT_RESOLUTION_RETRIES=0
candidate=$PWD/bash
[[ -x $candidate ]] || exit 77
work=$(mktemp -d)
cd "$work"
for link in wgtest wgother wgquick; do
    if ip link show dev "$link" &>/dev/null; then exit 77; fi
done
cleanup() {
    for link in wgtest wgother wgquick; do ip link del "$link" 2>/dev/null || :; done
    rm -rf "$work"
}
trap cleanup EXIT
cases=0
check() {
    local side status
    for side in ref os; do
        status=0
        if [[ $side == ref ]]; then
            timeout 10 "$@" >ref.out 2>ref.err || status=$?
        else
            timeout 10 "$candidate" -c '"$@"' bash "$@" >os.out 2>os.err || status=$?
        fi
        echo "$status" >"$side.status"
    done
    for stream in out err status; do
        cmp -s "ref.$stream" "os.$stream" || {
            echo "mismatch in $stream at case $((cases+1)) ($1 ${2-})" >&2
            exit 1
        }
    done
    (( ++cases ))
}
check wg
check wg show interfaces
ip link add wgtest type wireguard
ip link add wgother type wireguard
wg genkey >secret
wg genpsk >shared
peer=$(wg genkey | wg pubkey)
other=$(wg genkey | wg pubkey)
cat >base <<END
[Interface]
ListenPort = 32345
PrivateKey = $(cat secret)
FwMark = 0xff
[Peer]
PublicKey = $peer
PresharedKey = $(cat shared)
AllowedIPs = 192.0.2.0/24, 2001:db8::/32
Endpoint = [::1]:32346
PersistentKeepalive = 61
[Peer]
PublicKey = $other
END
# Restore the same starting point and use Debian to read back both writes.
mutation() {
    local side
    for side in ref os; do
        wg setconf wgtest base
        if [[ $side == ref ]]; then timeout 10 wg "$@"
        else timeout 10 "$candidate" -c 'wg "$@"' bash "$@"; fi
        wg show wgtest dump >"$side.state"
    done
    cmp -s ref.state os.state || { echo "state mismatch for $1" >&2; exit 1; }
    (( ++cases ))
}
printf '[Peer]\nPublicKey=%s\nAllowedIPs=::1\n' "$peer" >change
for verb in addconf syncconf setconf; do mutation "$verb" wgtest change; done
mutation set wgtest private-key /dev/null fwmark off listen-port 0 peer "$peer" preshared-key /dev/null persistent-keepalive off allowed-ips '' peer "$other" remove
mutation set wgtest private-key secret fwmark 123 listen-port 32345 peer "$peer" preshared-key shared endpoint 127.0.0.1:32346 allowed-ips ::1,192.0.2.1 persistent-keepalive 122
wg setconf wgtest /dev/null
"$candidate" -c 'wg setconf wgtest base'
check wg
check wg show
check wg show interfaces
for link in wgtest wgother all; do
    check wg show "$link"
    for field in public-key private-key listen-port fwmark peers preshared-keys endpoints allowed-ips latest-handshakes transfer persistent-keepalive dump invalid; do
        check wg show "$link" "$field"
    done
done
check wg showconf wgtest
check wg showconf wgother
WG_COLOR_MODE=always WG_HIDE_KEYS=never check wg show wgtest
WG_COLOR_MODE=never check wg show all
for link in lo wgmissing; do
    check wg show "$link"
    check wg showconf "$link"
    check wg set "$link" fwmark off
done
check wg set wgmissingtoolong0 fwmark off
printf '%045d' 0 >broken
check wg set wgmissing private-key broken
WG_ENDPOINT_RESOLUTION_RETRIES=bad check wg set wgmissing peer "$peer" endpoint 127.0.0.1:32346
for verb in set setconf addconf syncconf; do
    check wg "$verb"
    check wg "$verb" -h
    check wg "$verb" wgmissing missing
done
for text in '[Peer]' 'bad text' '[Interface]\nAddress=::1' '[Interface]\nPrivateKey=bad' '[Peer]\nEndpoint=[::1' '[Peer]\nAllowedIPs=192.0.2.1/33'; do
    printf '%b\n' "$text" >broken
    check wg setconf wgmissing broken
done
# Compare a multipart reply and split writes for a single large peer.
printf '[Peer]\nPublicKey=%s\n' "$peer" >large
for ((i=0; i<1800; i++)); do printf 'AllowedIPs = 2001:db8::%x/128\n' "$i"; done >>large
mutation setconf wgtest large
check wg show wgtest dump
check wg showconf wgtest
# Exchange a keepalive over VM loopback. Compare the timestamp and counters
# independently of how many seconds have elapsed by the time the test runs.
wg genkey >second
wg setconf wgtest /dev/null
wg set wgtest private-key secret listen-port 32345
wg set wgother private-key second listen-port 32346
left=$(wg show wgtest public-key)
right=$(wg show wgother public-key)
wg set wgother peer "$left" endpoint 127.0.0.1:32345
ip link set wgother up
ip link set wgtest up
"$candidate" -c 'wg set wgtest peer "$1" endpoint 127.0.0.1:32346 persistent-keepalive 60' bash "$right"
for ((i=0; i<50; i++)); do
    read -r key stamp < <(wg show wgtest latest-handshakes)
    if (( stamp )); then break; fi
    sleep .1
done
[[ $key == "$right" && $stamp -gt 0 ]]
check wg show wgtest latest-handshakes
check wg show wgtest transfer
check wg show wgtest dump
ip link del wgtest
ip link del wgother
for table in off 123 auto default; do
    routes=192.0.2.0/24,198.51.100.0/24,2001:db8::/64
    options="Table = $table"
    if [[ $table == default ]]; then routes=0.0.0.0/0,::/0; options='DNS = 192.0.2.2, example.com'; fi
    cat >original <<END
[Interface]
ListenPort=32345
Address=192.0.2.1/24, 2001:db8::1/64
$options
PreUp=echo pre-%i
PostUp=echo post-%i
PreDown=echo before-%i
PostDown=echo after-%i
[Peer]
PublicKey=$peer
AllowedIPs=$routes
END
    if [[ $table != default ]]; then sed -i '/^ListenPort/a MTU=1320\nSaveConfig=true' original; fi
    for side in ref os; do
        cp original wgquick.conf
        if [[ $side == ref ]]; then cmd=(wg-quick)
        else cmd=("$candidate" -c 'wg-quick "$@"' bash); fi
        (
            set -e
            timeout 10 "${cmd[@]}" up ./wgquick.conf
            wg show wgquick dump
            ip -o route show table all dev wgquick
            if [[ $table != default ]]; then timeout 10 "${cmd[@]}" save ./wgquick.conf; fi
            timeout 10 "${cmd[@]}" down ./wgquick.conf
            cat wgquick.conf
        ) >"$side.out" 2>"$side.err"
        if ip link show wgquick &>/dev/null; then exit 1; fi
    done
    diff -u ref.err os.err
    diff -u ref.out os.out
    (( ++cases ))
done
echo "$cases VM comparisons passed"
