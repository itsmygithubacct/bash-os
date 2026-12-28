#!/bin/bash
# Disposable VM only. Replaces both SATA partition tables, changes CPU 1
# availability and exercises block ioctls. Copy with vm put along with out/bash.
set -euo pipefail
[[ -f /etc/hostname && ! -s /etc/hostname && -x /root/bash ]] || exit 77
[[ $(lsblk -bdn -o SIZE,SERIAL /dev/sda /dev/sdb | sort) == $'536870912 SCRATCHA\n536870912 SCRATCHB' ]] || exit 77
ulimit -v 4000000 -t 60
export LC_ALL=C TERM=dumb
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"
printf 'label: dos\nlabel-id: 0x12345678\n,8M\n' | timeout 10 sfdisk /dev/sda >/dev/null
printf 'label: gpt\n,16M\n,4M\n' | timeout 10 sfdisk /dev/sdb >/dev/null

timeout 180 python3 - <<'PY'
import os, pty, select, subprocess, time
from pathlib import Path

shells = ['/bin/bash', '/root/bash']
count = 0

def run(shell, command, data=b''):
    return subprocess.run([shell, '--noprofile', '--norc', '-c', command],
                          input=data, capture_output=True, timeout=5)

def compare(command, data=b''):
    global count
    a, b = [run(shell, command, data) for shell in shells]
    assert (a.returncode, a.stdout, a.stderr) == (b.returncode, b.stdout, b.stderr), (
        command, a.returncode, b.returncode, a.stdout[:300], b.stdout[:300], a.stderr[:300], b.stderr[:300])
    count += 1

for command in ['partprobe', 'partprobe -s', 'partprobe -ds /dev/sda /dev/sdb', 'partprobe --summary --dry-run',
                'partprobe /dev/sda', 'resizepart /dev/sda 4 8192',
                'resizepart /dev/sda 1 bad', 'resizepart /dev/sda 1 0',
                'resizepart /dev/sda 1 8192 && cat /sys/block/sda/sda1/size',
                'partprobe /dev/sda && cat /sys/block/sda/sda1/size',
                'readprofile -i', 'readprofile -r', 'readprofile -M 2',
                'chcpu -c 0', 'chcpu -g 1', 'chcpu -p horizontal', 'chcpu -p vertical',
                'chcpu -e 0-1', 'chcpu -e 2', 'chcpu --enable=1', 'chcpu -e 64',
                'chcpu --rescan', 'chcpu -d 1 && chcpu -e 1',
                'chmem --version', 'chmem -evb 0-1', 'chmem -evb 0 -z Normal',
                'chmem -e 0x0-0x7ffffff', 'chmem -e 0x0-0x10', 'chmem -e 128M',
                'chmem -eb 9999', 'chmem -eb 0-99', 'chmem -e bad', 'chmem -eb 1-0',
                'chmem -e -d 1', 'chmem -z xyz -d 1', 'chmem -d 1-2']:
    compare(command)
for action in ['register', 'reserve', 'release', 'preempt', 'preempt-abort', 'clear']:
    compare('blkpr -c '+action+' -k 1 -K 2 -t write-exclusive /dev/sda')
for action in ['report', 'capacity', 'open', 'close', 'finish', 'reset']:
    compare('blkzone '+action+' -v -o 0 -c 1 /dev/sda')

# A kernel test disk provides both conventional and sequential zones.
subprocess.run(['modprobe','null_blk','nr_devices=1','gb=1','zoned=1','zone_size=128',
                'zone_capacity=120','zone_nr_conv=1'],check=True)
subprocess.run(['udevadm','settle'],check=True)
for args in ['report -v -c 2','capacity','capacity -v -o 1 -l 262145',
             'capacity -c 99', 'open -o 1', 'reset -l 1', 'report -o 0x200000',
             'reset -v -o 0x40000 -c 1', 'report -o1 -c1']:
    compare('blkzone '+args+' /dev/nullb0')
for op in ['open','close','finish','reset']:
    compare('blkzone reset -o 0x40000 -c 1 /dev/nullb0 && blkzone '+op+
            ' -v -o 0x40000 -c 1 /dev/nullb0 && blkzone report -c2 /dev/nullb0')
compare('blkpr -c register -k 1 /dev/nullb0')
subprocess.run(['modprobe','-r','null_blk'],check=True)

Path('tree/sub').mkdir(parents=True)
Path('tree/first').write_bytes(b'hello\n')
Path('tree/link').symlink_to('first')
Path('tree/sub/copy').write_bytes(b'hello\n')
Path('tree/sub/data').write_bytes(bytes(range(256))*23)
Path('tree/zero').write_bytes(bytes(10000))
for options in ['', '-p', '-N big', '-N little -e 10 -n EXAMPLE', '-i tree/first', '-z', '-b 1024']:
    compare('mkfs.cramfs -v '+options+' tree image && cksum <image')
    compare('fsck.cramfs -vv --extract image')
compare('mkfs.cramfs tree image && fsck.cramfs --extract=out image && diff -r tree out && rm -r out')
for args in ['-v', '-N 10', '--vname=VOLUME --fname=FSNAME --inodes=64']:
    compare("truncate -s 1M bfs; mkfs.bfs "+args+" bfs && dd if=/dev/zero of=bfs bs=1 seek=548 count=12 conv=notrunc status=none && cksum <bfs; rm bfs")

for keys in [b'q', b'Wno\nq', b'dq', b'hqq', b'xq']:
    compare('cfdisk /dev/sda', keys)
compare('cfdisk -z /dev/sda', b'q')
compare('cfdisk -r /dev/sdb', b'q')
for shell in shells:
    # A confirmed write must survive the next invocation. A later deletion
    # with no confirmation must leave the table unchanged.
    Path('disk').write_bytes(bytes(8*1024*1024))
    Path('layout').write_text('label: dos\nlabel-id: 0x12345678\nstart=2048,size=4096,type=83\n')
    r = run(shell, 'cfdisk -z disk', b'Llayout\nWyes\nq')
    assert r.returncode == 0, r.stderr
    r = run(shell, 'cfdisk disk', b'dq')
    assert r.returncode == 0
    layout = subprocess.check_output(['sfdisk','-d','disk'])
    assert b'4096' in layout and b'12345678' in layout
    if shell == shells[0]:
        expected = layout
    else:
        assert expected == layout
        count += 1

    # Exercise an actual terminal and check that the dialog accepts input.
    fd, slave = pty.openpty()
    env = dict(os.environ, TERM='xterm')
    proc = subprocess.Popen([shell,'-c','cfdisk -r disk'],stdin=slave,stdout=slave,stderr=slave,env=env)
    try:
        screen = b''
        end = time.monotonic()+5
        while b'Quit' not in screen and time.monotonic()<end:
            if select.select([fd],[],[],0.2)[0]:
                screen += os.read(fd,4096)
        assert b'Disk: disk' in screen and b'Quit' in screen and b'Linux' in screen
        os.write(fd,b'q')
        assert proc.wait(timeout=3) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.close(fd)
        os.close(slave)
print(count, 'comparisons and both terminal sessions passed')
PY
