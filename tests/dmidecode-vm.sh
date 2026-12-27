#!/bin/bash
# VM only. Compare live firmware, physical memory and binary image creation.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname &&
   /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHA -ef /dev/sda &&
   /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHB -ef /dev/sdb &&
   $(cat /sys/block/sda/size) == 1048576 && $(cat /sys/block/sdb/size) == 1048576 ]] ||
    { echo "Requires the disposable test VM" >&2; exit 1; }
ulimit -v 4000000 -t 60
shell=$PWD/bash
[[ $("$shell" -c 'type -t dmidecode') == builtin ]]
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export LC_ALL=C
compare() {
    echo "Checking dmidecode $*"
    a=0 b=0
    timeout 10 dmidecode "$@" >ref 2>ref.err || a=$?
    if [[ ${1-} == --dump-bin && -e image && ! -e original ]]; then mv image original; fi
    timeout 10 "$shell" -c 'PATH=; dmidecode "$@"' _ "$@" >os 2>os.err || b=$?
    diff -u ref os
    diff -u ref.err os.err
    [[ $a == "$b" ]]
}
compare
compare -q
compare --no-quirks
compare --no-sysfs
compare --no-sysfs -d missing
compare --no-sysfs -d /dev/zero
compare --dump-bin image
cmp image original
compare --dump-bin image
compare --from-dump image
compare --from-dump image --dump-bin other
compare --no-sysfs --dev-mem image
compare --no-sysfs --dump
compare -u
compare -qu
compare -H 0x400
for t in $(dmidecode --list-types); do compare -t "$t"; done
for k in $(dmidecode --list-strings); do compare -s "$k"; done

# A pseudo-terminal changes the output buffering of both commands.
timeout 10 script -qec 'dmidecode -t 32' /dev/null >ref
timeout 10 script -qec "$shell -c 'dmidecode -t 32'" /dev/null >os
diff -u ref os
