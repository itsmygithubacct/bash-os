#!/bin/bash
# VM only. Run with /root/bash installed by vm put and Debian iputils-arping.
set -eu
export LC_ALL=C
[[ -f /etc/hostname && ! -s /etc/hostname ]] || exit 77
for serial in A B; do
    disk=$(readlink -f "/dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCH$serial") || exit 77
    [[ $disk == /dev/sd[ab] && -b $disk &&
       $(cat "/sys/block/${disk##*/}/size") == 1048576 ]] || exit 77
done
ulimit -v 4000000 -t 60
left=arping-l-$$
right=arping-r-$$
work=$(mktemp -d)
trap 'ip netns del "$left" || :; ip netns del "$right" || :; rm -rf "$work"' EXIT
ip netns add "$left"
ip netns add "$right"
ip -n "$left" link add a0 type veth peer name b0 netns "$right"
ip -n "$left" link set lo up
ip -n "$left" addr add 192.0.2.1/24 dev a0
ip -n "$right" addr add 192.0.2.2/24 dev b0
ip -n "$right" link set b0 up
target=192.0.2.2
cases=0 failures=0
check () {
    cases=$((cases+1))
    for mode in ref os; do
        cmd=(arping)
        if [[ $mode == os ]]; then
            cmd=(/root/bash -c 'PATH=; arping "$@"' arping)
        fi
        rc=0
        ip netns exec "$left" timeout 5 "${cmd[@]}" "$@" </dev/null >"$work/o" 2>"$work/e" || rc=$?
        {
            echo "status $rc"
            sed -E 's/[0-9]+\.[0-9]+ms/TIME/g' "$work/o"
            echo stderr
            # Help descriptions are independently worded. Compare the
            # synopsis and the documented switches common to both.
            if grep -qx 'Options:' "$work/e"; then
                sed '/^Options:$/q' "$work/e"
                sed -nE 's/^  (-[AbcDfIiqsUVw]) .*/\1/p' "$work/e" | sort
            else
                cat "$work/e"
            fi
        } >"$work/$mode"
    done
    if ! diff -u "$work/ref" "$work/os" || [[ $rc == 124 ]]; then
        echo "failed $*"
        failures=$((failures+1))
    fi
}
check -I a0 -c1 "$target"
check -DI a0 -c1 "$target"
ip -n "$left" link set a0 up
check -I lo -c1 127.0.0.1
check -I missing "$target"
check -qI lo "$target"
check -D 127.0.0.1
check -c1 203.0.113.1
check -I a0 -c1 255.255.255.255
check -I a0 -c1 203.0.113.1
check -I a0 -f -s 0.0.0.0 "$target"
check -I a0 -f -c1 -i0 "$target"
check -I a0 -w1 -i0 192.0.2.3
check -I a0 -c1 "$target" extra
check -I a0 ::1
check -I a0 -s bad "$target"
check -I a0 -s 192.0.2.3 -c1 "$target"
check -c1 "$target"
check -I a0 -c2 -i 1 "$target"
check -bc2 -i 1 "$target"
check -fc3 "$target"
check -qc1 "$target"
check -Dc1 "$target"
check -Dc1 192.0.2.3
check -c1 192.0.2.3
check -w1 -c2 "$target"
check -w1 -c1 "$target"
check -U -c1 192.0.2.1 -I a0
check -A -c1 192.0.2.1 -I a0
check -I a0 -U -c1 "$target"
check -D -U -c1 -I a0 "$target"
check -I a0 -c1 -s 192.0.2.1 "$target"
# Compare the actual frames, including the target hardware address inside
# ARP and the switch to a unicast Ethernet destination after the reply.
mac=$(ip netns exec "$left" cat /sys/class/net/a0/address)
for mode in ref os; do
    cmd=(arping)
    if [[ $mode == os ]]; then
        cmd=(/root/bash -c 'PATH=; arping "$@"' arping)
    fi
    : >"$work/log"
    ip netns exec "$right" timeout 8 tcpdump -t -nn -XX -i b0 -c4 \
        "arp and ether src $mac" >"$work/$mode" 2>"$work/log" &
    capture=$!
    for ((i=0; i<100; i++)); do
        if grep -q 'listening on' "$work/log"; then break; fi
        sleep .02
    done
    for flag in -A -U; do
        ip netns exec "$left" timeout 4 "${cmd[@]}" -qI a0 -c1 "$flag" 192.0.2.1
    done
    ip netns exec "$left" timeout 4 "${cmd[@]}" -qI a0 -c2 "$target"
    wait "$capture"
done
cases=$((cases+1))
diff -u "$work/ref" "$work/os" || failures=$((failures+1))
ip -n "$left" link set a0 arp off
check -c1 -I a0 "$target"
check -Dc1 -I a0 "$target"
echo "$cases comparisons, $failures failures"
exit "$failures"
