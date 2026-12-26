#!/usr/bin/env bash
# bus.sh PEER: tests our D-Bus connections with a private dbus-daemon and the usual tools. PEER is bus-peer.c; built here when not given.
set -u
D=$(mktemp -d); bad=0; A=unix:path=$D/s
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$D"' EXIT
cd "$(dirname "$0")/../.." || exit 1
P=${1:-$D/peer}; [[ $# -gt 0 ]] || "${CC:-cc}" -std=gnu11 -O2 -Iloadables/_nm loadables/_nm/nm-{bus,link}.c tests/nmcli/bus-peer.c -o "$P" || exit 1
is() { if [[ $2 == "$3" ]]; then echo "ok   $1"; else bad=1; printf 'FAIL %s\n  is     %s\n  wanted %s\n' "$1" "$2" "$3"; fi; }
there() { for _ in {1..50}; do [[ -S $1 ]] && return; sleep .05; done; }
timeout 50 dbus-daemon --session --address="$A" --nofork --nopidfile --nosyslog 2>/dev/null & there "$D/s"
timeout 50 "$P" serve "$A" & for _ in {1..50}; do busctl --address="$A" status org.test.Peer >/dev/null 2>&1 && break; sleep .05; done
b() { timeout 5 busctl --address="$A" call org.test.Peer / org.test.Peer "$@" 2>&1; }
( is 'calls over the bus' "$(timeout 40 "$P" load "$A" 500 2>&1)" 'bus org.freedesktop.DBus.Error.UnknownMethod'; exit $bad ) & load=$!
is busctl "$(b Echo 'a{sv}sad(ib)' -- 2 a s hello b ai 3 1 2 3 é 2 1.5 -2 7 true)" 'a{sv}sad(ib) 2 "a" s "hello" "b" ai 3 1 2 3 "\303\251" 2 1.5 -2 7 true'
is gdbus "$(timeout 5 gdbus call --address "$A" --dest org.test.Peer --object-path / --method org.test.Peer.Echo "{'x': <(1,'z')>}" '[@as [], ["k"]]' 2>&1)" "({'x': <(1, 'z')>}, [@as [], ['k']])"
is dbus-send "$(timeout 5 dbus-send --bus="$A" --print-reply=literal --dest=org.test.Peer / org.test.Peer.Echo array:string:a,b int64:-5 2>&1 | tr -s ' \n' ' ')" ' array [ a b ] int64 -5 '
is 'unknown method' "$(b Nope)" 'Call failed: no such method'
"$P" listen "$D/p" & l=$!; there "$D/p"
is 'without a bus' "$(timeout 20 "$P" direct "unix:path=$D/p" 300 2>&1)" 'direct org.freedesktop.DBus.Error.UnknownMethod'; wait $l; is 'its end' $? 0
wait $load || bad=1
is quit "$(b Quit; echo $?)" 0
exit $bad
