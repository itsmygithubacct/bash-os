#!/bin/bash
# SPDX-License-Identifier: MIT
# look.sh BASH [NMCLI]: what nmcli of BASH shows of a made-up service (world.c, look.world), against look.expected, which is what nmcli 1.52 showed. With only a NMCLI (BASH is -) the recording is printed.
here=$(cd "$(dirname "$0")" && pwd) bash=$1 real=$2; [[ $bash != */* ]] || bash=$(realpath "$bash"); D=$(mktemp -d) || exit 1
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$D"' EXIT
cd "$here/../../loadables/_nm" || exit 1
"${CC:-cc}" -std=gnu11 -O1 -I. -I"$here" "$here"/{world,react}.c nm-{bus,link,object,dict,variant,conn,keyfile,check,bond,tc,team,rules,set,line}.c -o "$D/world" || exit 1
cat >"$D/conf" <<C
<busconfig><listen>unix:path=$D/bus</listen><policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>
C
timeout 100 dbus-daemon --config-file="$D/conf" --nofork --nosyslog 2>/dev/null & for _ in {1..100}; do [ -S "$D/bus" ] && break; sleep .05; done
timeout 100 "$D/world" "unix:path=$D/bus" "$here/look.world" >"$D/ready" & service=$!; for _ in {1..100}; do [ -s "$D/ready" ] && break; sleep .05; done
[ -s "$D/ready" ] || { echo 'the made-up service did not start'; exit 1; }
cat >"$D/run" <<'R'
# The sentences of errors and the hints at the end of the overview are not compared. A blank at the end of a line gets a $ after it.
while IFS= read -r line; do
  read -ra word <<<"$line"; echo "=== nmcli${line:+ $line}"
  { nmcli "${word[@]}" 2>/dev/null </dev/null; echo "exit $?"; } | sed 's/ $/ $/' | if [[ -z $line || $line == '-c yes' ]]; then sed '/^Use "nmcli\|^More about the/,/^exit/{/^exit/!d}'; else cat; fi
done <"$1"
R
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=$D/bus LC_ALL=C.UTF-8 TZ=UTC TERM=dumb
sharing() {
  kill "$service" 2>/dev/null
  wait "$service" 2>/dev/null
  python3 "$here/qr.py" "$D" "$bash" "$real"
}
if [ -n "$real" ]; then
  mkdir "$D/bin"; ln -s "$real" "$D/bin/nmcli"
  PATH=$D/bin:$PATH bash "$D/run" "$here/look.cases" >"$D/real"
  [ "$bash" != - ] || { cat "$D/real"; sharing; exit; }
fi
"$bash" "$D/run" "$here/look.cases" >"$D/ours"
status=0
diff -a "$here/look.expected" "$D/ours" || status=1
[ -z "$real" ] || diff -a "$D/real" "$D/ours" || status=1
sharing || status=1
[ $status = 0 ] && echo "$(grep -ac '^===' "$D/ours") command lines"
exit $status
