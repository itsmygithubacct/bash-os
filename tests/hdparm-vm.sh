#!/bin/bash
# Disposable test VM only. Both SATA scratch disks must be present.
# Run with vm put tests/hdparm-vm.sh out/bash, then vm sh 'bash hdparm-vm.sh'.
set -eu
export LC_ALL=C
ulimit -v 4000000 -t 60
refuse() { echo "Requires the disposable SATA test VM" >&2; exit 1; }
[[ -f /etc/hostname && ! -s /etc/hostname ]] || refuse
# AHCI discovery can assign the two scratch serials in either order.
serials=
for disk in sda sdb; do
    [[ -b /dev/$disk && $(< /sys/block/$disk/size) == 1048576 &&
       $(< /sys/block/$disk/device/wwid) =~ ^t10\.ATA[[:space:]]+QEMU[[:space:]]HARDDISK[[:space:]]+SCRATCH([AB])[[:space:]]*$ ]] || refuse
    serials+=${BASH_REMATCH[1]}
done
[[ $serials == AB || $serials == BA ]] || refuse
shell=$PWD/bash
[[ -x $shell && $("$shell" -c 'type -t hdparm') == builtin ]] || exit 1
dir=$(mktemp -d)
space=$(mktemp -d "$PWD/hdparm.XXXXXXXX")
trap 'rm -rf "$dir" "$space"' EXIT
cd "$dir"
count=0 failed=0
check() {
    local ref=0 os=0
    count=$((count+1))
    timeout 12 hdparm "$@" <input >a 2>b || ref=$?
    timeout 12 "$shell" -c 'hdparm "$@"' sh "$@" <input >c 2>d || os=$?
    if [[ $ref != "$os" ]] || ! cmp -s a c || ! cmp -s b d; then
        echo "Mismatch $* (status $ref/$os)"
        diff -u a c | head -16 | cut -c1-140 || :
        diff -u b d | head -12 | cut -c1-140 || :
        failed=$((failed+1))
    fi
}
: >input
for args in '' -a -b -c -d -g -i -k -m -n -p -q -r -u -v -A -B -C -H -I -J -M -N -Q -R -W -X \
        --Istdout --dco-identify --sanitize-status --verbose --direct --prefer-ata12 \
        '--read-sector 0' '--read-sector 1048576' -acdgkmur -qg -qC -qW -qv -qI -qri \
        -vC -gC -abcdnkgmurABCMNQRW -qac -qd -dC -dg -dW -dQ '--verbose -C' '--verbose -I'; do
    check $args /dev/sda
done
check /dev/sda /dev/sdb
check -a /dev/sda -g /dev/sdb
check -g /dev/sda missing
check -g /dev/null /dev/sda
check --Iraw raw /dev/sda
hdparm --Istdout /dev/sdb >input
check --Istdin
: >input
for args in '' -a -b -c -d -g -i -k -m -n -r -u -v -A -B -C -H -I -M -N -Q -R -W -acdgkmur \
        -aBCgriWQ -F -f -y -z -w -W1 -S12 -a128 '--read-sector 0'; do
    check $args /dev/null
done
for args in -N100 -Np100 -s1 -m8 -J30 '--write-sector 5' '--repair-sector 4' '--make-bad-sector 10' \
        --dco-restore '--dco-setmax 100' '--trim-sector-ranges 1:1' --trim-sector-ranges-stdin \
        '--set-sector-size 4096' '--fwdownload missing' '--yes-i-know-what-i-am-doing --fwdownload missing' \
        --sanitize-block-erase --sanitize-crypto-scramble '--sanitize-overwrite hex:abcd1234' \
        --sanitize-freeze-lock --sanitize-antifreeze-lock --security-freeze '--security-unlock abc' \
        '--security-erase abc' '--security-disable abc' '--security-set-pass abc' \
        '--user-master m --security-mode m --security-set-pass abc' '--security-erase-enhanced NULL' \
        --dco-freeze --idle-immediate --idle-unload -a128 -a256 -qa64 -a256 -b1 -c0 -c1 -d1 -k1 -n1 \
        -p3 -r1 -r0 -s0 -u1 -A0 -A1 -B128 -B255 -D1 -E2 -F -K1 -L1 -M128 -P8 -Q8 -Q32 -R1 \
        -S0 -S1 -S12 -S13 -S240 -S241 -S242 -S251 -S252 -S253 -S254 -S255 -W0 -W1 -Xudma5 \
        -f -z -Z -y -C -Y -w; do
    check $args /dev/sdb
done
for args in '-g --' -a0 -a256 -S1g '-N 0x10' '-N p' '-p missing' '-X missing' -Xfoo -Xpio4 -X66 \
        '-X udma2' '-X invalid' '-p auto' -pmdma2 -pudma2 '--read-sector 0x10' '--read-sector -1' \
        '--read-sector 1abc' '--make-bad-sector f1' '--trim-sector-ranges foo' \
        '--trim-sector-ranges 1:' '--trim-sector-ranges 0:1 hi' '--trim-sector-ranges 1:10 2:20' \
        '--fwdownload-mode4 test' '--sanitize-overwrite hex:1' '--sanitize-overwrite 0x12345678' \
        '--sanitize-overwrite hex:zzzzzzzz' '--sanitize-overwrite-passes 1' '--security-mode high' \
        '--user-master master' '--security-mode m' --security-prompt-for-password \
        '--security-unlock NULL' '--security-freeze -g' '--Istdout -g' '--Iraw /nonexistent/abc' \
        '--offset 1' '--direct -g' '--verbose -a' '--prefer-ata12 -I' '-q -S0' -N1048576 \
        -N1048577 '--please-destroy-my-drive --set-sector-size 4096' \
        '--yes-i-know-what-i-am-doing --sanitize-block-erase' \
        '--yes-i-know-what-i-am-doing --dco-restore' \
        '--yes-i-know-what-i-am-doing --dco-setmax 100' \
        '--yes-i-know-what-i-am-doing --please-destroy-my-drive --fwdownload missing' \
        '--yes-i-know-what-i-am-doing --write-sector 42' \
        '--yes-i-know-what-i-am-doing --make-bad-sector 42' \
        '--please-destroy-my-drive --trim-sector-ranges 1:1 2:2' \
        '--yes-i-know-what-i-am-doing -m16' '--yes-i-know-what-i-am-doing -N100' \
        '-a256 -r0 -W1 -B128 -S6 -A1 -M128 -Q32 -C -g' '-A -B -C -I -W -i -M -Q -R -N' '-q -g -a' \
        '-q -a -r' '-q -C -g' '-qa128 -r' -a256 '-g --read-sector 1' '--Istdout -I' '--Iraw raw -I'; do
    check $args /dev/sdb
done
printf 'sample\n' >input
check --security-prompt-for-password --security-unlock /dev/sdb
printf '3:1 4:3\n' >input
check --please-destroy-my-drive --trim-sector-ranges-stdin /dev/sdb
printf 'invalid\n' >input
check --please-destroy-my-drive --trim-sector-ranges-stdin /dev/sdb
: >input
check --fibmap raw
check --fibmap input
check --fibmap /dev/null
check --fibmap missing
check --fallocate 2 raw
check -g raw
check raw
for args in -B128 -A0 -M128 -Q2 -P8 -K1 -R1 -D1 -L1 -Z -Y -N100; do
    check $args /dev/null
done
for args in '--security-unlock test' '--security-erase-enhanced test' '--security-disable test' \
        '--security-set-pass test' --sanitize-status --idle-unload -W0 -s0 -Xudma5 --dco-identify \
        -T -t -Tt '--direct -t'; do
    check $args /dev/null
done
for args in '--verbose -N' '--verbose --read-sector 1' '--verbose -W' '--verbose -F' '--verbose -g' \
        '--verbose -i' '--verbose -m' '--verbose -Q' '--prefer-ata12 -C'; do
    check $args /dev/sda
done
for mode in '' -mode3 -mode3-max -mode7 -modee -modee-max; do
    check --yes-i-know-what-i-am-doing --please-destroy-my-drive "--fwdownload$mode" raw /dev/sdb
done
check --yes-i-know-what-i-am-doing --please-destroy-my-drive --fwdownload input /dev/sdb
# Help is intentionally worded independently. Compare the refusal status,
# reason code, and output preceding the usage text.
for args in '--write-sector 1' '--repair-sector 1' '--trim-sector-ranges 1:1' \
        --trim-sector-ranges-stdin '--set-sector-size 4096' '--fwdownload missing' \
        --dco-restore '--dco-setmax 10' '--security-erase pw' --sanitize-block-erase; do
    count=$((count+1))
    ref=0 os=0
    timeout 6 hdparm -g $args /dev/sdb >a 2>b || ref=$?
    timeout 6 "$shell" -c 'hdparm "$@"' sh -g $args /dev/sdb >c 2>d || os=$?
    if [[ $ref != 22 || $os != 22 ]] || ! cmp -s a c ||
       ! grep -q '^clue=' b || ! cmp -s <(grep '^clue=' b) <(grep '^clue=' d); then
        echo "Mismatch for -g $args"
        failed=$((failed+1))
    fi
done
cd "$space"
: >input
# Compare file contents and allocation metadata on the VM root filesystem.
# Use the same file for both mapping calls so the extents are identical.
count=$((count+1))
hdparm --Iraw reference /dev/sda >a 2>b
"$shell" -c 'hdparm --Iraw candidate /dev/sda' >c 2>d
cmp reference candidate
[[ $(stat -c %s candidate) == 512 ]]
count=$((count+1))
hdparm --fallocate 64 reference-space
"$shell" -c 'hdparm --fallocate 64 candidate-space'
[[ $(stat -c '%s %b %a' reference-space) == "$(stat -c '%s %b %a' candidate-space)" ]]
check --fibmap "$PWD/candidate-space"
# Exercise the builtin more than once in a single shell with no external PATH.
count=$((count+1))
timeout 12 "$shell" -c '
    PATH=
    for ((i=0;i<20;i++)); do
        hdparm -g /dev/sda >/dev/null || exit 1
        hdparm -r2 >/dev/null 2>&1
        [[ $? == 22 ]] || exit 1
        hdparm --Istdin </dev/null >/dev/null 2>&1 || exit 1
    done
    [[ $(hdparm -V) == "hdparm v9.65" ]]
'
# Waiting for the prompt before typing detects a buffered prompt, which a
# pipe with the password already available cannot detect.
count=$((count+1))
timeout 25 python3 - "$shell" <<'PY'
import os
import pty
import select
import sys
import termios

def prompt(command):
    pid, fd = pty.fork()
    if not pid:
        os.execvp(command[0], command + [
            "--security-prompt-for-password", "--security-unlock", "/dev/sdb"])
    try:
        output = b""
        while not output.endswith(b"password: "):
            assert select.select([fd], [], [], 6)[0], "password prompt did not arrive"
            output += os.read(fd, 1024)
            assert len(output) <= 4096
        assert not termios.tcgetattr(fd)[3] & termios.ECHO
        os.write(fd, b"sample\n")
        while select.select([fd], [], [], 5)[0]:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            output += chunk
            assert len(output) <= 8192
        assert os.waitpid(pid, 0)[1] == 0
        assert termios.tcgetattr(fd)[3] & termios.ECHO
        return output
    finally:
        os.close(fd)

assert prompt(["hdparm"]) == prompt([sys.argv[1], "-c", 'hdparm "$@"', "sh"])
PY
echo "$count cases, $failed differences"
((failed==0))
