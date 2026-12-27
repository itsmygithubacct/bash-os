#!/bin/bash
# Disposable test VM only. Exercise zic's default system link and removal.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && -b /dev/sda && -b /dev/sdb &&
   $(< /sys/block/sda/size) == 1048576 && $(< /sys/block/sdb/size) == 1048576 &&
   -b /dev/vda && $(< /sys/block/vda/size) == 16777216 ]] || exit 77
ulimit -v 4000000 -t 60
export LC_ALL=C
work=$(mktemp -d)
cd "$work"
printf '%s\n' 'Zone Test/Fixed 1:30 - TST' >zones
cat >exercise <<'SCRIPT'
set -eu
exec 2>&1
zic -d "$PWD/data" -l Test/Fixed -p Test/Fixed zones
readlink /etc/localtime
cmp /etc/localtime data/Test/Fixed
cmp data/posixrules data/Test/Fixed
zic -d "$PWD/data" -t here -l Test/Fixed
cmp data/here data/Test/Fixed
zic -d "$PWD/data" -l - -p -
[[ ! -e /etc/localtime && ! -L /etc/localtime && ! -e data/posixrules ]]
SCRIPT
for side in reference builtin; do
    ln -sfn /usr/share/zoneinfo/Etc/UTC /etc/localtime
    shell=/usr/bin/bash
    if [[ $side == builtin ]]; then shell=/root/bash; fi
    timeout 60 "$shell" exercise >"$side"
done
diff -u reference builtin
