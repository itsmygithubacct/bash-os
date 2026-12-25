#!/bin/bash
# SPDX-License-Identifier: MIT
# Compare the rfkill builtin with util-linux's, both on invented radios.
# usage: rfkill-compare.sh UTIL-LINUX-RFKILL BASH [RFKILL.SO]
# Prints the differences; the help text is our own and is left out.
set -u
here=$(cd "${0%/*}" && pwd); real=$(realpath "$1"); shell=$(realpath "$2"); so=${3:+$(realpath "$3")}
W=$(mktemp -d "${TMPDIR:-/var/tmp}/rfkill-compare.XXXXXX"); trap 'rm -rf "$W"' EXIT
${CC:-cc} -shared -fPIC -O1 -o "$W/fake.so" "$here/fake-rfkill.c" -ldl || exit
python3 - "$W" <<'P'
import os, struct, sys
w = sys.argv[1]
types = ['', 'wlan', 'bluetooth', 'ultrawideband', 'wimax', 'wwan', 'gps', 'fm', 'nfc']
names = ['phy0', 'hci0', 'uwb x', 'wmx', 'wwan0', 'gps0', 'fm0', 'nfc0', 'odd"\\n', 'x'*70]
events = b''
for n, name in enumerate(names):
    i, t = (n if n < 9 else 123), (n+1 if n < 8 else 1)
    events += struct.pack('=IBBBB', i, t, 0, i % 2, int(i % 3 == 1))
    os.makedirs(f'{w}/n/rfkill{i}')
    open(f'{w}/n/rfkill{i}/name', 'w').write(name+'\n')
    open(f'{w}/n/rfkill{i}/type', 'w').write(types[t]+'\n')
open(w+'/in', 'wb').write(events)
open(w+'/ev', 'wb').write(events[:16]+struct.pack('=IBBBBIBBBB', 1, 2, 2, 0, 0, 1, 2, 1, 0, 1))
P
cases() {
export RFKILL_IN=$W/in RFKILL_NAMES=$W/n RFKILL_OUT=$W/out
q() { echo "\$ rfkill $*"; rm -f $W/out; run "$@" 2>&1; echo "rc $?"; [ -e $W/out ] && cat $W/out; :; }
q; q -r; q -J; q --output-all; q list; q list uwb; q list ultrawideband; q list wimax gps; q block wifi; q unblock all; q block 3; q toggle all; q toggle 1; q toggle wlan; q block 55; q block 1 2 nosuch 3; q -o TYPE,TYPE-DESC list wwan 1; q -J -o TYPE list 1; q -J -o TYPE list nosuch; q -J list wwan; q -o ID list nosuch 1
q list 123; q list 4294967296; q list ' 1'; q list +1; q list 0x1; q event x; q -n -r -o ID; q -r -o DEVICE; q -o DEVICE -o ID; q -o ID --output-all; q -Jr; q list wifi wlan; q 'list' all 1
export RFKILL_IN=$W/ev; q event | sed -E 's/^[0-9-]+T?.[0-9:]+[,.][0-9]+[-+][0-9:]+/TIME/'
export RFKILL_IN=/dev/null; q; q -J; q list; q list 0; q list wifi; q block wifi; q toggle 1; q -r; q -n
export RFKILL_NONE=13; q; q list; q block all; q event; RFKILL_NONE=2 q; RFKILL_NONE=2 q list; RFKILL_NONE=2 q block all; RFKILL_NONE=2 q event; unset RFKILL_NONE
export RFKILL_REFUSE=1 RFKILL_IN=$W/in; q block 1; q toggle all
}
clean() { sed -E 's/^20[0-9]{2}-[0-9-]+ [0-9:]+,[0-9]{6}([-+][0-9:]+): /TIME\1 /; s/^rfkill: line [0-9]+: //; s/^rfkill: rfkill: /rfkill: /'; }
run() { LC_ALL=C LD_PRELOAD=$W/fake.so bash -c 'exec -a rfkill "$0" "$@"' "$real" "$@"; }
(cases) 2>&1 | clean > "$W/real"
run() { LC_ALL=C LD_PRELOAD=$W/fake.so "$shell" --norc -c '[[ ! $0 ]] || enable -f "$0" rfkill; rfkill "$@"' "$so" "$@"; }
(cases) 2>&1 | clean | sed 's/^[^ ]*rfkill\.so: \(line [0-9]*: \)*\(rfkill: \)*/rfkill: /' > "$W/ours"
diff "$W/real" "$W/ours" && echo "PASS $(grep -c '^\$ rfkill' "$W/real") commands behave the same"
