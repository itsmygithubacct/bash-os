#!/bin/bash
# Disposable test VM only. Replaces both 512 MiB SATA partition tables.
# Copy out/bash and this file with vm put, then run with vm sh.
set -euo pipefail
[[ -f /etc/hostname && ! -s /etc/hostname && -x /root/bash ]] || exit 77
for disk in sda sdb; do
    [[ -b /dev/$disk && $(< /sys/block/$disk/size) == 1048576 &&
       $(< /sys/block/$disk/device/model) == 'QEMU HARDDISK   ' ]] || exit 77
done
ulimit -v 4000000 -t 60
export LC_ALL=C TERM=dumb
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"

# Reset each disk to the same known label before each side of the comparison.
for disk in /dev/sda /dev/sdb; do
    if [[ $disk == /dev/sda ]]; then
        input=$'o\nn\np\n\n\n+32M\na\nt\n82\ne\n16M\nx\ni\n0x12345678\nr\ni\nF\nv\nO\nlayout\nI\nlayout\nw\n'
    else
        input=$'g\nn\n\n\n+16M\nt\n1\nx\nn\nESP\nA\nR\nS\n50\nu\n11111111-2222-3333-4444-555555555555\ni\n12345678-1234-1234-1234-123456789abc\nr\ni\nF\nv\nO\nlayout\nI\nlayout\nw\n'
    fi
    for side in ref os; do
        printf 'label: dos\nlabel-id: 0x12345678\n' | timeout 15 sfdisk "$disk" >/dev/null
        shell=/bin/bash
        [[ $side == ref ]] || shell=/root/bash
        printf '%s' "$input" | timeout 15 "$shell" -c 'fdisk "$1"' sh "$disk" >"$side.out" 2>"$side.err"
        sed -E 's/0x[0-9a-f]{8}/ID/g; s/[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}/GUID/g' "$side.out" >"$side.text"
        sfdisk -d "$disk" >"$side.dump"
        diff -u layout "$side.dump"
        mv layout "$side.layout"
        for term in dumb xterm; do
            # Wait for each prompt so line discipline cannot echo input
            # before the editor has switched the terminal into editing mode.
            TERM=$term timeout 20 python3 - "$shell" "$disk" >"$side.$term" <<'PYTTY'
import errno, os, pty, sys

pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], [sys.argv[1], "-c", 'fdisk "$1"', "sh", sys.argv[2]])
for command in b"pxpriq":
    output = b""
    while not output.endswith(b"(m for help): "):
        data = os.read(fd, 4096)
        if not data:
            raise RuntimeError("missing prompt")
        sys.stdout.buffer.write(data)
        output = (output + data)[-64:]
    os.write(fd, bytes([command, 10]))
try:
    while data := os.read(fd, 4096):
        sys.stdout.buffer.write(data)
except OSError as exc:
    if exc.errno != errno.EIO:
        raise
os.close(fd)
if os.waitpid(pid, 0)[1] != 0:
    raise RuntimeError("fdisk failed")
PYTTY
        done
        sfdisk -d "$disk" | diff -u "$side.dump" -
    done
    for part in text err layout dump dumb xterm; do
        diff -u "ref.$part" "os.$part"
    done
done
# A failed import must preserve pending changes. Neither EOF nor an
# oversized answer followed by a write command may commit the table.
truncate -s 8M image
printf 'label: dos\nlabel-id: 0x12345678\n2048,2048\n' | timeout 15 sfdisk image >/dev/null
cp image before
printf 'label: gpt\nsize=1M\nsize=bad\n' >bad
printf 'a\nI\nbad\nO\npending\n' | timeout 15 /root/bash -c 'fdisk image' >out 2>err
grep -q 'Cannot open bad' err
grep -q 'type=83, bootable' pending
cmp before image
if printf 'd\n%5000s\nw\n' x | timeout 15 /root/bash -c 'fdisk image' >out 2>err; then
    exit 1
fi
grep -q 'Invalid input line' err
cmp before image
echo 'fdisk disk dialogs passed'
