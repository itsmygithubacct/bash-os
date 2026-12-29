#!/bin/bash
# SPDX-License-Identifier: MIT
# change.sh BASH [NMCLI]: nmcli of BASH changes a made-up network (world.c, react.c, change.world) as change.cases says. Output, exit status and what the service was told are compared with change.expected, which is what nmcli 1.52 gave. With only a NMCLI (BASH is -) the recording is printed.
# NetworkManager's nmcli gives passwords only to a service of root, so it gets a namespace where we are root and nothing of /run is seen.
[[ -z $2 || $CHANGE_INSIDE ]] || CHANGE_INSIDE=1 exec unshare -rm bash -c 'mount -t tmpfs none /run && exec bash "$0" "$@"' "$(realpath "$0")" "$@"
here=$(cd "$(dirname "$0")" && pwd) bash=$1 real=$2; [[ $bash != */* ]] || bash=$(realpath "$bash"); D=$(mktemp -d) || exit 1
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$D"' EXIT
cd "$here/../../loadables/_nm" || exit 1
"${CC:-cc}" -std=gnu11 -O1 -I. -I"$here" "$here"/{world,react}.c nm-{bus,link,object,dict,variant,conn,keyfile,check,bond,tc,team,rules,set,line}.c -o "$D/world" || exit 1
cat >"$D/run" <<'R'
# x WORD...: nmcli with these words; X INPUT WORD...: with input. Passwords and UUIDs that nmcli makes up are not compared, nor are the sentences of errors.
seen=0
show() {
  echo "=== nmcli ${*/#$D/D}"; nmcli "$@" 2>/dev/null; echo "exit $?"
  tail -n +$((seen + 1)) "$D/calls" | sed -E 's/(wep-key0"=s |psk"=s )"[A-Za-z0-9]{12}"/\1"MADE UP"/; s/"user:[^:"]*:"/"user:ME:"/; s/^/  /'; seen=$(wc -l <"$D/calls")
}
x() { show "$@" </dev/null; }
X() { local input=$1; shift; show "$@" <<<"$input"; }
settle() { sleep .3; }
. "$1" | sed -E 's/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/&@/g; s/(-aaaa-4111-8111-1{12})@/\1/g; s/[-0-9a-f]{36}@/UUID/g; s/ $/ $/'
R
export LC_ALL=C.UTF-8 TZ=UTC TERM=dumb
# play NAME CASES BASH: the commands in a network of their own, on a bus of its own
play() {
  local d=$D/$1 cases=$2 pids; mkdir "$d"; shift 2
  cat >"$d/conf" <<C
<busconfig><listen>unix:path=$d/bus</listen><policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>
C
  timeout 200 dbus-daemon --config-file="$d/conf" --nofork --nosyslog 2>/dev/null & pids=$!; for _ in {1..100}; do [ -S "$d/bus" ] && break; sleep .05; done
  timeout 200 "$D/world" "unix:path=$d/bus" "$here/change.world" "$d/calls" >"$d/ready" & pids+=" $!"; for _ in {1..100}; do [ -s "$d/ready" ] && break; sleep .05; done
  if [ -s "$d/ready" ]; then D=$d DBUS_SYSTEM_BUS_ADDRESS=unix:path=$d/bus "$@" "$D/run" "$here/$cases" >"$d/out"; else echo 'the made-up service did not start' | tee "$d/out"; fi
  kill $pids 2>/dev/null
}
if [ -n "$real" ]; then
  mkdir "$D/bin"; ln -s "$real" "$D/bin/nmcli"
  play real change.cases env PATH="$D/bin:$PATH" bash & real=$!
  [ "$bash" != - ] || { wait $real; cat "$D/real/out"; exit; }
fi
play own change.own "$bash" & own=$!
play ours change.cases "$bash"; wait $own $real
status=0
diff -a "$here/change.own.expected" "$D/own/out" || status=1
diff -a "$here/change.expected" "$D/ours/out" || status=1
[ -z "$real" ] || diff -a "$D/real/out" "$D/ours/out" || status=1
watch=("$bash" "$D/world")
[ -z "$real" ] || watch+=("$D/bin/nmcli")
python3 -I "$here/watch.py" "${watch[@]}" || status=1
[ $status = 0 ] && echo "$(cat "$D"/{ours,own}/out | grep -ac '^===') command lines"
exit $status
