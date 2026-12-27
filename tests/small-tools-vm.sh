#!/bin/bash
# Disposable bash-os test VM only. Run with /bin/bash and the built shell
# as argument. Uses scratch images and changes attributes and keyrings.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname &&
   /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHA -ef /dev/sda &&
   /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHB -ef /dev/sdb &&
   -b /dev/sda && -b /dev/sdb &&
   $(</sys/block/sda/size) == 1048576 && $(</sys/block/sdb/size) == 1048576 ]] ||
    { echo 'Requires the disposable test VM' >&2; exit 1; }
candidate=$(realpath "${1:?supply a built bash-os}")
export LC_ALL=C
ulimit -v 4000000 -t 60
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
cd "$dir"
export HOME=$dir RTACCT_HISTORY=$dir/history
matched=0 failed=0
compare() {
    local shell side status
    for side in ref os; do
        shell=/bin/bash
        [[ $side == ref ]] || shell=$candidate
        status=0
        timeout 15 "$shell" -c '"$@"' check "$@" </dev/null >"$side.out" 2>"$side.err" || status=$?
        echo "$status" >"$side.status"
    done
    if cmp -s ref.out os.out && cmp -s ref.err os.err && cmp -s ref.status os.status; then
        ((++matched))
    else
        echo "Mismatch for $*"
        for f in out err status; do diff -u "ref.$f" "os.$f" | head -20; done
        ((++failed))
    fi
}
truncate -s 32M image table fat
dd if=/dev/zero of=swap bs=1M count=4 status=none
chmod 600 swap
mkswap -L fixture swap >/dev/null
mkfs.ext4 -q -L 'two words' image
mkfs.fat -F 16 fat >/dev/null
echo label:gpt | sfdisk table >/dev/null
for img in image table fat swap; do
    compare wipefs "$img"
    compare wipefs -J -O +USAGE,LENGTH "$img"
    compare wipefs -p "$img"
    compare wipefs -nfa --lock=nonblock "$img"
    compare wipefs -i -t noext4 "$img"
done
compare wipefs -J table image fat swap
compare wipefs -t EXT4,swap table image fat swap
compare wipefs -t noext4,noswap table image fat swap
compare wipefs -t pmbr table
compare wipefs -iO DEVICE,TYPE,LENGTH,USAGE swap
(
    flock -x 9
    compare wipefs -an --lock=nonblock image
    cmp ref.err os.err
    cmp ref.status os.status
    cmp ref.out os.out
) 9<image
compare wipefs -n -o 0x438 image
compare wipefs -n -o 1KiB image
compare wipefs -na -t ext4 image
compare wipefs -na --backup=. image
cmp wipefs-image-0x00000438.bak <(dd if=image bs=1 skip=1080 count=2 status=none)
for img in image fat table; do
    cp "$img" refcopy
    cp "$img" oscopy
    wipefs -faq refcopy
    "$candidate" -c 'wipefs -faq oscopy'
    cmp refcopy oscopy
done
compare mkfs -VV -t ext4 -L test image
compare mkfs -VV -t ext4 -Fq image
compare mkfs -VV image -L test
# Verify frontend argument boundaries and propagation of builder status.
mkdir bin
printf '%s\n' '#!/bin/sh' 'printf "<%s>\n" "$@"' 'exit 7' >bin/mkfs.fixture
chmod +x bin/mkfs.fixture
PATH=$dir/bin:$PATH compare mkfs -t fixture -L 'test image' empty 1024
[[ $(<os.status) == 7 ]]
compare mkfs --verbose --verbose --type=fat fat
compare mkfs -t no_such_type image
truncate -s 16M empty
"$candidate" -c 'PATH=; mkfs -t ext2 -q -F empty'
[[ $(blkid -p -s TYPE -o value empty) == ext2 ]]
compare fsck -ANV
compare fsck -N -V -C -r /dev/sda
compare fsck -NVC5 -t ext4 /dev/sda /dev/sdb
compare fsck -NVs -t ext4 /dev/sda /dev/sdb
compare fsck -N -t invalid /dev/sda
compare fsck -N -t ext4 "$dir/image"
compare blockdev --report /dev/sda /dev/sdb
compare blockdev -v --getsz --getss --getpbsz --getro --getdiskseq --getzonesz /dev/sda
compare blockdev -v --setbsz 1024 --getbsz /dev/sdb
compare blockdev --getsz image
compare genl -d -s ctrl get name nlctrl
compare genl ctrl get id 16
compare genl ctrl policy name nlctrl
compare genl ctrl list
compare genl ctrl get name verylonginvalidname
compare genl ctrl get id 65536
compare genl ctrl policy id 16
compare rtacct -asz 0 1
mkdir -p tree/child
touch tree/child/file
for flag in {a..z} {A..Z}; do compare chattr "+$flag" absent; done
compare chattr -RV +d tree
compare chattr -V -p 0 -v 123 tree/child/file
compare lsattr -Rapv tree
compare lsattr -Rl tree
compare chattr -R -d tree
compare savelog -q -l -x 'echo "$FILE"' -r logs/old first second
compare savelog -q -l -r table first
compare savelog -q -l no-parent/file
compare keyctl supports
compare keyctl watch -fxyz @s
compare keyctl watch invalid
compare keyctl list @s
compare keyctl describe @s
compare keyctl show -x
compare keyctl search @s user absent
# Compare the same live serials in both commands. Only mutate a new
# session belonging to this test shell.
keyctl new_session >/dev/null
outer=$(keyctl newring outer @s)
inner=$(keyctl newring inner "$outer")
item=$(keyctl add user fixture sample "$inner")
keyctl add user sibling sample @s >/dev/null
compare keyctl show
compare keyctl show -x
compare keyctl describe "$item"
compare keyctl rdescribe "$inner" :
compare keyctl print %user:fixture
compare keyctl read "$item"
keyctl revoke "$item"
compare keyctl list "$inner"
compare keyctl show
# Run the mutation sequence in fresh sessions with each implementation.
for shell in /bin/bash "$candidate"; do
    timeout 15 "$shell" -ec '
        keyctl new_session >/dev/null
        r=$(keyctl newring fixture @s)
        k=$(keyctl add user sample abc "$r")
        [[ $(keyctl search "$r" user sample) == "$k" ]]
        [[ $(keyctl print "$k") == abc ]]
        printf "0001ff" | keyctl pupdate -x "$k"
        [[ $(keyctl print "$k") == :hex:0001ff ]]
        keyctl pipe "$k" >bytes
        keyctl link "$k" @s
        keyctl unlink "$k" "$r"
        keyctl move "$k" @s "$r"
        keyctl revoke "$k"
        keyctl clear "$r"
        [[ -z $(keyctl rlist "$r") ]]
    '
    cmp bytes <(printf '\0\1\377')
done
echo "$matched matched, $failed differed"
exit "$((failed != 0))"
