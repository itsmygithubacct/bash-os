#!/bin/bash
# VM only. Compare DOS layouts on disposable images, including the EBR chain.
# Copy this script and the built bash into the test VM, then run it with Bash.
# An optional argument sets the number of seeded random layouts (e.g. 6000).
set -eu
if [[ ! -f /etc/hostname || -s /etc/hostname ]] ||
   [[ $(lsblk -bdn -o SIZE,SERIAL /dev/sda /dev/sdb | sort) != $'536870912 SCRATCHA\n536870912 SCRATCHB' ]]; then
    echo 'Requires the disposable test VM' >&2
    exit 1
fi
ulimit -v 4000000 -t 60
export LC_ALL=C
timeout 240 python3 - "${1:-100}" <<'PY'
import itertools
import os
import random
import struct
import subprocess
import sys
import tempfile

def layouts():
    yield from itertools.permutations(('9810,1M', '4097,100', '2058,374'))
    yield ('4096,100', '4196,1')
    yield ('8192,100', '4096,2048')
    yield ('8192,100', '4096,2049')
    yield ('8192,100', '12288,100', '8292,100')
    yield ('8192,', '2050,')
    yield ('7689,374', '9149,100', '6462,')
    yield ('2058,1M', ',374', '7140,374', ',1M')
    yield ('4095,1M', ',1M', ',', ',', '4097,', ',100')
    rng = random.Random(72)
    choice = rng.choice
    for i in range(int(sys.argv[1])):
        lines = []
        for k in rng.sample(range(1, 15), rng.randint(2, 6)):
            start = k * 4096 + choice([0, 1, -1, 10, 2000, rng.randrange(4096)])
            if rng.random() < .3:
                start = choice([2048, 2049, 2050, 2058, 4095, 4096, 4097, 65535,
                                rng.randrange(2049, 16000)])
            size = choice(['1', '100', '374', '2048', '1M', str(rng.randint(1, 3500))])
            if i % 3 == 0:
                size = choice(['', '100', '1M'])
            if i % 5 == 0 and rng.random() < .5:
                start = ''
            lines.append(f'{start},{size}')
        yield lines

def run(command, lines):
    script = 'label: dos\nlabel-id: 0x11223344\n2048,,5\n' + '\n'.join(lines) + '\n'
    with open('image', 'w+b') as image:
        image.truncate(32 * 1024 * 1024)
        p = subprocess.run(command, input=script.encode(), capture_output=True, timeout=10)
        entries = []
        sector = 0
        for _ in range(len(lines) + 1):
            image.seek(sector * 512 + 446)
            data = image.read(66)
            entries.append((sector, data))
            if len(data) != 66 or data[64:] != b'\x55\xaa':
                break
            offset = struct.unpack_from('<I', data, 24 if sector else 8)[0]
            if not offset:
                break
            sector = 2048 + offset if sector else offset
        return p.returncode, p.stdout, p.stderr, entries

with tempfile.TemporaryDirectory() as directory:
    os.chdir(directory)
    args = 'sfdisk -q --no-reread --no-tell-kernel image'
    failures = 0
    for count, lines in enumerate(layouts(), 1):
        ref = run(args.split(), lines)
        actual = run(['/root/bash', '-c', 'PATH=; ' + args], lines)
        if ref != actual:
            failures += 1
            if failures <= 5:
                print(lines, ref[:3], actual[:3])
                if ref[3] != actual[3]:
                    print('Partition entries differ at sectors',
                          [s for s, _ in ref[3]], [s for s, _ in actual[3]])
    print(f'{count} layouts, {failures} differences')
    sys.exit(bool(failures))
PY
