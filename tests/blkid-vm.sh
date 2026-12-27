#!/bin/bash
# Disposable test VM only. Formats images and replaces the contents of the
# two spare disks. Run with /bin/bash after putting the candidate in /root.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && $(hostname) == localhost && -x /root/bash &&
   -b /dev/sda && -b /dev/sdb && -b /dev/vda &&
   $(cat /sys/block/sda/size) == 1048576 &&
   $(cat /sys/block/sdb/size) == 1048576 &&
   $(findmnt -no SOURCE /) == /dev/vda1 ]] || exit 77
export LC_ALL=C
ulimit -v 4000000 -t 60
dir=$(mktemp -d)
loop=
cleanup() {
    if [[ $loop ]]; then losetup -d "$loop"; fi
    rm -rf "$dir"
}
trap cleanup EXIT
cd "$dir"
mkdir empty
for fs in ext2 ext3 ext4; do
    truncate -s 32M "$fs"
    mkfs."$fs" -q -L "a b-$fs" "$fs"
done
for bits in 12 16 32; do
    truncate -s "$((bits == 12 ? 2 : bits == 16 ? 32 : 128))M" fat"$bits"
    mkfs.vfat -F "$bits" -n "VOL$bits" fat"$bits" >/dev/null
done
for ver in 1 2 3; do
    truncate -s 8M min"$ver"
    mkfs.minix -"$ver" min"$ver" >/dev/null
done
for ver in 1 2; do
    truncate -s 8M short"$ver"
    mkfs.minix -"$ver" -n 14 short"$ver" >/dev/null
done
truncate -s 8M bfs swap dos gpt sun sgi
mkfs.bfs bfs
mkfs.cramfs -n 'test image' empty cram
chmod 600 swap
mkswap -L paging swap >/dev/null 2>&1
for pt in dos gpt sun sgi; do
    printf 'label: %s\n,4M,L\n' "$pt" | sfdisk -q "$pt"
done
printf 'bad' > bad
truncate -s 1M blank
cp ext4 collision
dd if=bfs of=collision bs=512 count=1 conv=notrunc status=none
wipefs -a /dev/sda /dev/sdb >/dev/null
mkfs.minix -3 /dev/sda 32768 >/dev/null
mkfs.ext4 -q -L DISKTEST /dev/sdb
udevadm settle
uuid=$(blkid -p -s UUID -o value /dev/sdb)

# Compare the two output streams separately, including final newlines.
total=0 failed=0
check() {
    local a=0 b=0
    total=$((total+1))
    timeout 8 "$@" </dev/null >ref 2>err || a=$?
    timeout 8 /root/bash -c '"$@"' sh "$@" </dev/null >got 2>diag || b=$?
    if [[ $a != "$b" || $a == 124 ]] || ! cmp -s ref got || ! cmp -s err diag; then
        failed=$((failed+1))
        if ((failed<=20)); then
            printf 'FAIL %s (%s/%s)\n' "$*" "$a" "$b"
            diff -u ref got | head -16 || :
            diff -u err diag | head -10 || :
        fi
    fi
}
b() { check blkid -c /dev/null "$@"; }
for f in ext{2,3,4} fat{12,16,32} min{1,2,3} short{1,2} bfs cram swap dos gpt sun sgi /dev/sda /dev/sdb; do
    type=$(blkid -p -s TYPE -o value "$f")
    key=TYPE
    if [[ ! $type ]]; then key=PTTYPE; type=$(blkid -p -s PTTYPE -o value "$f"); fi
    [[ $type ]]
    for fmt in full value export udev json device list; do
        b -o "$fmt" "$f"
        b -p -o "$fmt" "$f"
    done
    b "$f"
    b -d -o export "$f"
    b -i "$f"
    b -ip "$f"
    b -p -n "$type" "$f"
    b -p -n "no$type" "$f"
    b -p -u filesystem,other "$f"
    b -p -u nofilesystem "$f"
    b -p -O 1KiB -S 4K "$f"
    b -s LABEL -s UUID -s TYPE "$f"
    b -s none "$f"
    b -t "$key=$type" "$f"
    b -lt "$key=$type" "$f"
    b -t TYPE=unknown "$f"
    b -L "$(blkid -p -s LABEL -o value "$f")" "$f"
    b -U "$(blkid -p -s UUID -o value "$f")" "$f"
    b -g "$f"
    b -k "$f"
    check wipefs "$f"
    check wipefs -an "$f"
    if [[ -f $f ]]; then
        loop=$(losetup --find --show --read-only "$f")
        udevadm settle
        check lsblk -f "$loop"
        check lsblk --properties-by blkid -f "$loop"
        b "$loop"
        b -p "$loop"
        losetup -d "$loop"
        loop=
        udevadm settle
    fi
done
for f in bad blank collision missing /dev/null -; do
    b "$f"
    b -p "$f"
    b -p -o udev "$f"
    b -p -o json "$f"
    b -o list "$f"
done
b
b -p
b -i
b -l
b -L DISKTEST
b -L DISKTEST -o full min1
b -L DISKTEST missing
b -L DISKTEST -U "$uuid"
b -L DISKTEST -t TYPE=minix
b -t TYPE=minix -L DISKTEST
b -U "$uuid"
b -t LABEL=DISKTEST -l -o device
b -o export min1 ext2 bfs
b -o udev -s LABEL min1 ext2 bfs
b -p -n bfs collision
b -p -n ext4 collision
b -p blank ext2
b -p ext2 blank
b -p missing ext2
b --probe --no-part-details --offset=0 --size 16MiB --match-types ext4 --match-tag TYPE ext4
b --info --output export /dev/sdb
b --label DISKTEST
b --uuid "$uuid"
b --list-one --match-token TYPE=bfs bfs
b --no-encoding --output=export ext2
b --usages filesystem --probe min3
b --garbage-collect
b --list-filesystems
b -p -n ext4 -u other ext4
b -u bogus ext4
b -n no ext4
b -O bad ext4
b -S bad ext4
b -o bogus
b --bogus
b -t foo
b -t TYPE=bfs -t TYPE=minix
b -p -H session_offset=0 ext2
b -p -H session_offset=bad ext2
b -p -n no -u other ext2
b -u bad -n x ext2
b -o bogus -o full ext2
b -l -t TYPE=minix min1 min3
b -o list -p -g ext2
b -p -o udev /dev/vda1
b -D -p /dev/vda1
b -p -i /dev/vda14
b -o export /dev/vda /dev/vda1 /dev/vda14
b -o list /dev/vda1 /dev/vda14
b -o json -s none ext4
check lsblk -f /dev/sda /dev/sdb
check lsblk --properties-by blkid -f /dev/sda /dev/sdb
check findfs LABEL=DISKTEST
check findfs UUID="$uuid"
check mount -f -n -v LABEL=DISKTEST empty
check mount -f -n -v /dev/sda empty

# Real terminals, shell pipelines, repeated calls and a label with controls.
truncate -s 8M odd
mkfs.ext2 -q -L $'a\tb"c\x1bé' odd
for fmt in full export json udev value; do
    b -s LABEL -o "$fmt" odd
    b -d -o "$fmt" odd
done
for args in 'blkid -c /dev/null -o list ext2 ext3' 'blkid -c /dev/null -p -o export ext4'; do
    total=$((total+1))
    script -qec "stty cols 104; $args" /dev/null </dev/null >ref
    script -qec "stty cols 104; /root/bash -c '$args'" /dev/null </dev/null >got
    if ! cmp -s ref got; then echo "FAIL terminal $args"; failed=$((failed+1)); fi
done
for args in 'blkid -k | head -1; echo "${PIPESTATUS[@]}"' \
            'for i in {1..30}; do blkid -c /dev/null -o value -s TYPE min1 bfs; done' \
            'blkid -c /dev/null -L VOL12 fat12; echo $?; blkid -c /dev/null -U "$(blkid -p -s UUID -o value ext2)" ext2; echo $?'; do
    total=$((total+1))
    timeout 10 /bin/bash -c "$args" >ref 2>err
    timeout 10 /root/bash -c "$args" >got 2>diag
    if ! cmp -s ref got || ! cmp -s err diag; then echo "FAIL $args"; failed=$((failed+1)); fi
done
# Compare erasures on independent copies, including all auxiliary signatures.
for f in min1 min2 min3 bfs cram ext4 fat12 fat16 fat32 dos gpt swap; do
    check wipefs -anf "$f"
    total=$((total+1))
    cp "$f" work
    a=0 b=0
    timeout 8 wipefs -a work >ref 2>err || a=$?
    mv work wiped
    cp "$f" work
    timeout 8 /root/bash -c 'wipefs -a work' >got 2>diag || b=$?
    if [[ $a != "$b" || $a == 124 ]] || ! cmp -s ref got || ! cmp -s err diag || ! cmp -s work wiped; then
        echo "FAIL erase $f"
        diff -u ref got | head -12 || :
        failed=$((failed+1))
    fi
done

# Keep separate caches, compare their contents after each command, and
# remove a cached image before garbage collection.
cp bfs stale
for args in 'stale min1 ext2' '-t TYPE=minix' '-g' '-o device'; do
    [[ $args != -g ]] || rm stale
    a=0 b=0
    timeout 8 blkid -c ref.tab $args >ref 2>err || a=$?
    timeout 8 /root/bash -c 'blkid -c got.tab "$@"' sh $args >got 2>diag || b=$?
    total=$((total+1))
    if [[ $a != "$b" || $a == 124 ]] || ! cmp -s ref got || ! cmp -s err diag ||
       [[ ! -s ref.tab || ! -s got.tab ]] ||
       ! diff -q <(sed -E 's/TIME="[^"]*"/TIME/g' ref.tab) <(sed -E 's/TIME="[^"]*"/TIME/g' got.tab); then
        echo "FAIL cache $args"
        failed=$((failed+1))
    fi
done
# The command line overrides BLKID_FILE, which overrides CACHE_FILE.
# Exercise these rules in fresh processes with independent cache directories.
for side in debian builtin; do
    mkdir "$side"
    (
        export BLKID_CONF="$PWD/$side/blkid.conf" BLKID_FILE="$PWD/$side/env"
        echo "CACHE_FILE=$PWD/$side/configured" > "$BLKID_CONF"
        invoke() {
            local status=0
            if [[ $side == debian ]]; then
                timeout 8 blkid "$@" || status=$?
            else
                timeout 8 /root/bash -c 'blkid "$@"' sh "$@" || status=$?
            fi
            echo "status $status"
            for name in env configured explicit; do
                if [[ -f $side/$name ]]; then
                    echo "$name"
                    sed -E 's/TIME="[^"]*"/TIME/g' "$side/$name"
                fi
            done
        }
        invoke min1
        invoke -c "$side/explicit" ext2
        invoke -g
        unset BLKID_FILE
        invoke bfs
        invoke -p fat16
        invoke -c /dev/null fat16
        invoke --cache-file="$side/explicit" -o value -s TYPE ext2
        invoke -c "$side/missing/file" min2
        invoke -c '' min3
        invoke -c "$side/explicit" -l -t TYPE=ext2
        invoke -c "$side/explicit" -t TYPE=minix
        invoke -c "$side/explicit" -g
    ) >"$side.log" 2>&1
done
total=$((total+1))
if ! cmp -s debian.log builtin.log; then
    echo "FAIL cache precedence"
    diff -u debian.log builtin.log | head -20 || :
    failed=$((failed+1))
fi
echo "$total comparisons, $failed differences"
((failed == 0))
