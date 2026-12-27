#!/bin/bash
# VM only. Exercise dialog's configuration and argument file handling.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && -b /dev/sda && -b /dev/sdb &&
   $(cat /sys/block/sda/size) == 1048576 && $(cat /sys/block/sdb/size) == 1048576 &&
   $(lsblk -ndo SERIAL /dev/sda /dev/sdb | sort) == $'SCRATCHA\nSCRATCHB' ]] ||
    { echo "Requires disposable test VM" >&2; exit 1; }
ulimit -v 4000000 -t 60
export LC_ALL=C TERM=dumb
shell=$PWD/bash
export HOME=$(mktemp -d)
cd "$HOME"
unset DIALOGRC DIALOGOPTS
reference() { timeout 5 /usr/bin/dialog "$@"; }
builtin_dialog() { timeout 5 "$shell" -c 'dialog "$@"' sh "$@"; }

for side in reference builtin_dialog; do
    "$side" --create-rc "$side.rc"
    grep -Ev '^(#|$)' "$side.rc" | sort >"$side.settings"
done
diff -u reference.settings builtin_dialog.settings
DIALOGRC=$PWD/builtin_dialog.rc reference --infobox hello 5 30 >/dev/null
DIALOGRC=$PWD/reference.rc builtin_dialog --infobox hello 5 30 >/dev/null
printf '%s\n' '--title "A title" --stdout --print-version' >args
for side in reference builtin_dialog; do
    "$side" --file args >"$side.version"
done
diff -u reference.version builtin_dialog.version
for setting in 'unknown = ON' 'use_shadow = NO' 'invalid' 'use_shadow = OFF'; do
    printf '%s\n' "$setting" >.dialogrc
    for side in reference builtin_dialog; do
        status=0
        "$side" --infobox hello 5 30 >/dev/null 2>"$side.errors" || status=$?
        echo "$status" >>"$side.errors"
    done
    diff -u reference.errors builtin_dialog.errors
done
echo 'dialog configuration checks passed'
