#!/bin/bash
# VM only. Run with vm sh < tests/ethtool-vm.sh after vm put out/bash.
# Uses the disposable guest's network interfaces, including setting changes.
set -u
[[ -f /etc/hostname && ! -s /etc/hostname &&
   -b /dev/sda && -b /dev/sdb &&
   $(< /sys/block/sda/size) == 1048576 &&
   $(< /sys/block/sdb/size) == 1048576 &&
   -e /sys/class/net/enp0s2 && -e /sys/class/net/enp0s6 ]] || exit 77
ulimit -v 4000000 -t 60
export LC_ALL=C
work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
count=0 failures=0
check() {
    local ref ours
    ((count++))
    timeout 15 /usr/sbin/ethtool "$@" >"$work/ref" 2>"$work/referr" </dev/null
    ref=$?
    timeout 15 /root/bash -c 'PATH=; ethtool "$@"' _ "$@" >"$work/os" 2>"$work/oserr" </dev/null
    ours=$?
    if [[ ${1-} == -S && $# == 2 ]]; then
        # The management connection can increment the counters between samples.
        sed -Ei 's/(: )[0-9]+$/\1N/' "$work/ref" "$work/os"
    fi
    if [[ $ref != "$ours" ]] || ! cmp -s "$work/ref" "$work/os" || ! cmp -s "$work/referr" "$work/oserr"; then
        echo "FAIL $* ($ref/$ours)"
        diff -u "$work/ref" "$work/os" | head -15
        diff -u "$work/referr" "$work/oserr" | head -12
        ((failures++))
    fi
}
for dev in lo enp0s2 enp0s6 missing0; do
    check "$dev"
    check -j "$dev"
    for opt in -i -P -k -a -c -g -l -T -x -S -n --show-eee --show-priv-flags --show-fec --show-module --show-tunnels --show-mm --show-phys --show-pse --get-plca-cfg --get-plca-status --phy-statistics -m -w; do
        check "$opt" "$dev"
    done
    for opt in -a -g -c -k -x --show-module --show-eee --show-fec; do check --json "$opt" "$dev"; done
    check --disable-netlink "$dev"
    for opt in -a -g -c -l -T -P -k; do check --disable-netlink "$opt" "$dev"; done
    check -S "$dev" --all-groups
    check -n "$dev" rx-flow-hash tcp4
    check -e "$dev" offset 0 length 13
done
for opt in -s -A -C -G -L -K -r -t -p -X -N -E -W --reset --set-eee --set-fec --set-priv-flags --get-tunable --set-tunable --get-phy-tunable --set-phy-tunable --set-module --set-mm --set-pse --set-plca-cfg --cable-test --cable-test-tdr --get-hwtimestamp-cfg --set-hwtimestamp-cfg --flash-module-firmware; do
    check "$opt" lo
done
for opt in -i -a -k -s -K -G -A -L -C -P -S -x -e -g -l -T -n -r -t -d; do
    check "$opt" lo extra
done
check '*'
check -j '*'
for opt in -g -k -a -c -l -T -P -i -S --show-priv-flags --show-module --show-eee --show-tunnels --show-fec; do
    check "$opt" '*'
done
for opt in -g -k -a -c --show-module --show-eee --show-fec; do check -j "$opt" '*'; done
check -d lo
check -T lo index 1
check -a lo --src aggregate
check -S lo --groups foo
check -j -S lo --all-groups
check -j -S missing0 --groups eth-phy
check -s enp0s6 msglvl 7
check -s enp0s6 wol d
check -s enp0s6 wol g
check -A enp0s6 rx on tx on autoneg on
check -G enp0s6 rx 256 tx 256
check -C enp0s6 rx-usecs 3
check -L enp0s2 combined 1
check -K lo gro off
check -K lo gro on
check -d enp0s2
check -e enp0s6 raw on offset 5 length 18
check -I -a enp0s6
check -j -I -a enp0s6
check --json --statistics enp0s6 --groups eth-mac rmon
check -s lo speed bad
check -s lo duplex full
check -s lo autoneg yes
check -s lo speed 10 speed 100
check -s lo msglvl 3
check -s lo wol g
check -s lo wol z
check -s lo advertise 0x1
check -s lo port tp
check -s lo speed
check -K lo bogus on
check -K lo gro on
check -K lo rx off
check -K missing0 gro on
check -K lo rx bad
check -G lo rx -1
check -G enp0s6 rx 99999
check -L enp0s2 combined 2
check -A lo rx on
check -C lo rx-usecs 2
check --set-eee lo eee on
check --set-fec lo encoding rs
check --set-module lo power-mode-policy auto
check --set-plca-cfg lo enable on
check --set-pse lo podl-pse-admin-control enable
check --set-mm lo tx-enabled on
check --set-priv-flags enp0s6 bogus on
check --get-phy-tunable lo downshift
check --get-tunable lo rx-copybreak
check --reset lo all
check -X lo equal 1
check -X enp0s2 equal 1
check -N lo rx-flow-hash tcp4 sd
check -Q lo -c
check -Q enp0s2 -c
check -Q enp0s2 queue_mask 1 -c
check -Q enp0s2 -C rx-usecs 0
check --phy 1 --show-pse lo
check --phy 1 --get-plca-cfg lo
check --flash-module-firmware lo file missing
check --flash-module-firmware lo pass 1
check --flash-module-firmware missing0 pass 0
check --flash-module-firmware lo pass 1 pass 2
check --flash-module-firmware lo pass 1 pass
check --flash-module-firmware lo file missing file
check --flash-module-firmware lo pass 1 file
check --flash-module-firmware lo pass 1 other
check -f lo missing
check --disable-netlink -A enp0s6 rx on tx on
check --disable-netlink -G enp0s6 rx 256
check --disable-netlink -L enp0s2 combined 1
check --disable-netlink -C enp0s6 rx-usecs 3
check --disable-netlink -K lo gro on
check --disable-netlink -K lo rx off
check --disable-netlink -s lo speed 100 duplex full
check --disable-netlink -s lo wol g
check --disable-netlink -s lo msglvl 1
for opt in -K -A -G -L -C --show-eee --show-fec --show-phys --show-priv-flags --show-module; do
    check --disable-netlink "$opt" lo
done
check --driver enp0s2
check --show-offload enp0s6
check --show-features lo
check --show-ring enp0s2
check --show-pause enp0s6
check --show-time-stamping enp0s6
check --show-permaddr enp0s6
check --show-channels enp0s2
check --show-coalesce enp0s2
check --show-ntuple lo
check --show-rxfh-indir enp0s2
check --change lo autoneg off
check --offload lo gro on
check --set-channels enp0s2 combined 1
check --set-ring enp0s6 rx 256
check --pause enp0s6 autoneg on
check --coalesce enp0s6 rx-usecs 3
check --eeprom-dump enp0s6 offset 2 length 4
check --register-dump lo
check --module-info enp0s6
check --debug 1 lo
check -I lo
check -j -j lo
check ''
check abcdefghijklmnop
check -i abcdefghijklmnop
check -i -h
check lo extra
check -P enp0s6 extra
check --disable-netlink lo extra
check --json -S lo
check --json -i enp0s2
check --json --disable-netlink lo
check --phy 1 lo
check -W lo 1
check -n lo rule 1
check -m lo raw on
check -m lo hex on
check -E lo magic 0 offset 0 value 1
check -t lo online
# An unprivileged query cannot read the wake-on-LAN settings. Check both
# the information still available to the caller and the error stream.
chmod 711 "$work" || exit 1
install -m 755 /root/bash "$work/bash" || exit 1
cd / || exit 1
for dev in lo enp0s2 enp0s6 missing0; do
    for opt in '' -i -k -T -P -g -l -c -a -n -x -m -e -d --show-priv-flags --show-fec --show-eee --show-module --show-tunnels --phy-statistics; do
        ((count++))
        timeout 15 runuser -u nobody -- /usr/sbin/ethtool $opt "$dev" >"$work/ref" 2>"$work/referr" </dev/null
        ref=$?
        timeout 15 runuser -u nobody -- "$work/bash" -c 'PATH=; ethtool "$@"' _ $opt "$dev" >"$work/os" 2>"$work/oserr" </dev/null
        ours=$?
        if [[ $ref != "$ours" ]] || ! cmp -s "$work/ref" "$work/os" || ! cmp -s "$work/referr" "$work/oserr"; then
            echo "FAIL unprivileged $opt $dev ($ref/$ours)"
            diff -u "$work/ref" "$work/os" | head -12
            diff -u "$work/referr" "$work/oserr" | head -12
            ((failures++))
        fi
    done
done
# Test a successful change from a known initial state, reading back through
# the other program. Keep management traffic on the virtio card unaffected.
check_state() {
    local ref ours
    ((count++))
    /usr/sbin/ethtool -s enp0s6 msglvl 7 || exit 1
    /usr/sbin/ethtool -s enp0s6 msglvl 3 || exit 1
    ref=$(/root/bash -c 'PATH=; ethtool enp0s6') || exit 1
    /usr/sbin/ethtool -s enp0s6 msglvl 7 || exit 1
    /root/bash -c 'PATH=; ethtool -s enp0s6 msglvl 3' || exit 1
    ours=$(/usr/sbin/ethtool enp0s6) || exit 1
    /usr/sbin/ethtool -s enp0s6 msglvl 7 || exit 1
    if [[ $ref != "$ours" || $ours != *'0x00000003 (3)'* ]]; then
        echo "FAIL message level readback"
        ((failures++))
    fi
}
check_state
# Exercise terminal output and a pipeline with a reader that closes early.
((count++))
timeout 15 script -qec '/usr/sbin/ethtool -i enp0s6' /dev/null </dev/null >"$work/ref"
timeout 15 script -qec "/root/bash -c 'PATH=; ethtool -i enp0s6'" /dev/null </dev/null >"$work/os"
if ! cmp -s "$work/ref" "$work/os" || [[ ! -s $work/os ]]; then
    echo "FAIL terminal"
    ((failures++))
fi
((count++))
if ! timeout 15 /root/bash -c 'PATH=; for ((i=0;i<20;i++)); do ethtool -j -k lo | read -r line; done; ethtool --version' |
     grep -qx 'ethtool version 6.14.2'; then
    echo "FAIL pipeline survival"
    ((failures++))
fi
echo "$count comparisons, $failures differences"
exit "$((failures != 0))"
