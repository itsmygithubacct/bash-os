#!/bin/bash
# Disposable Debian test VM only. Compare repairs on temporary image files.
set -eu -o pipefail
[[ -f /etc/hostname && ! -s /etc/hostname && -x ./bash ]] || exit 77
for d in a b; do
    [[ -b /dev/sd$d && $(< /sys/class/block/sd$d/size) == 1048576 ]] || exit 77
    [[ $(lsblk -ndo SERIAL /dev/sd$d) == SCRATCH${d^^} ]] || exit 77
done
ulimit -v 4000000 -t 60
export LC_ALL=C.UTF-8 TZ=UTC
candidate=$PWD/bash
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

# Keep the same image name in both transcripts. Compare the entire image
# before and after each pass, including any backup and the second FAT.
compare () {
    local shell
    for shell in /bin/bash "$candidate"; do
        local side=ref
        [[ $shell == /bin/bash ]] || side=os
        mkdir -p "$side"
        (
            cd "$side"
            timeout 15 "$shell" -s "$@" <<'SCRIPT'
exec 2>&1
if [[ $BASH != /bin/bash ]]; then
    for cmd in mkfs.vfat fsck.fat fatlabel; do
        [[ $(type -t "$cmd") == builtin ]] || exit 1
    done
fi
offset=$1 bytes=$2
shift 2
mkfs.vfat --invariant -C img "$@" || exit 1
printf '%b' "$bytes" | dd of=img bs=1 seek="$offset" conv=notrunc status=none || exit 1
# Leave an unrelated difference in the backup when clearing a dirty bit.
if [[ $offset == 65 ]]; then
    printf '\007' | dd of=img bs=1 seek=3137 conv=notrunc status=none || exit 1
    printf '\000' | dd of=img bs=1 seek=512 conv=notrunc status=none || exit 1
fi
for opts in -nl -va -y; do
    cksum < img
    fsck.fat "$opts" img
    echo "status $?"
done
fatlabel -i img
echo "status $?"
SCRIPT
        ) > "$side/log"
    done
    diff -u ref/log os/log
    cmp ref/img os/img
    rm ref/img os/img
}
compare 37 '\001' 25005 -R 13 -a -A --mbr=y
compare 43 '*BAD' 10000 -F16
compare 43 'NO NAME    ' 10000 -F16 -n EXAMPLE
compare 22 '\001' 58000 -F32
compare 17 '\003' 12000 -F32
compare 50 '\000' 35000 -F32
compare 65 '\001' 35000 -F32
compare 512 '\000' 35000 -F32
compare 1000 '\377\377\377\377' 35000 -F32
compare 2052 '\003\000\002\000' 10000 -F16
compare 2054 '\001' 10000 -F16
compare 2051 '\061' 10000 -F16
compare 22528 'BAD*    TXT ' 10000 -F16
# A VFAT slot for Example1.txt with damaged reserved and start fields.
slot='AE\0x\0a\0m\0p\0\017\003Ol\0e\x001\0.\0t\0x\0\003\0t\0\0\0'
compare 22528 "${slot}EXAMPL~1TXT " 10000 -F16
compare 22528 "${slot/\\017/\\000}EXAMPL~1TXT " 10000 -F16
compare 22528 "$slot" 10000 -F16
