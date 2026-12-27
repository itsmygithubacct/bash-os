#!/usr/bin/env bash
# lease.sh: reads DHCP, DHCPv6 and router packets, whole and damaged; with ASan and UBSan where the compiler has them.
set -u
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
cd "$(dirname "$0")/../.." || exit 1
B=("${CC:-cc}" -std=gnu11 -g -O1 -Iloadables/_nm loadables/_nm/nm-{lease,bus,variant,dict,conn,keyfile,check,bond,tc,team,rules,set,line}.c tests/nmcli/lease-packets.c -o "$D/t")
"${B[@]}" -fsanitize=address,undefined -fno-sanitize-recover=all 2>/dev/null || "${B[@]}" || exit 1
"$D/t"
