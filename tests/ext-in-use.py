#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""An image that is mounted through a loop device is in use: the tools that write
to filesystems have to leave it alone. No loop device is needed: in a private
user and mount namespace a tmpfs is mounted under the name of one that does not
exist, and a /sys of our own says which file it shows.
Usage: ext-in-use.py BASH"""
import base64, lzma, os, shutil, struct, subprocess, sys, tempfile

SCRIPT = r'''set -e; export LC_ALL=C; cd "$1"
mount -t tmpfs none /sys
mkdir -p /sys/block/loop99991/loop
echo "$1/image" > /sys/block/loop99991/loop/backing_file
mount -t tmpfs /dev/loop99991"$2" mnt
shift 2; set +e; exec "$@"'''

# the words of a command; its status, and what it has to say
CASES = (
    ('badblocks -w image', 1, "image is mounted; it's not safe to run badblocks!"),
    ('badblocks -n image', 1, "image is mounted; it's not safe to run badblocks!"),
    ('badblocks image', 0, ''),
    ('mke2fs -q image', 1, 'image is mounted; will not make a filesystem here!'),
    ('mke2fs -q -F image', 1, 'image is mounted; will not make a filesystem here!'),
    ('mkfs.ext4 -q -t ext4 image', 1, 'image is mounted; will not make a filesystem here!'),
    ('tune2fs -O ^has_journal image', 1, 'The has_journal feature may only be cleared when the filesystem is'),
    ('tune2fs -O ^metadata_csum image', 1, 'Cannot disable metadata_csum on a mounted filesystem!'),
    ('e2fsck -fy image', 8, 'Cannot continue, aborting.'),
    ('e2fsck -p image', 8, 'Cannot continue, aborting.'),
    ('fsck.ext4 -n image', 0, 'Warning!  image is mounted.'),
    ('resize2fs image 2M', 1, 'On-line shrinking not supported'),
    ('resize2fs -b image', 1, 'Cannot change the 64bit feature while the filesystem is mounted.'),
    ('resize2fs image 9M', 1, 'Kernel does not support online resizing'),
    ('tune2fs -O quota image', 1, 'The quota feature may only be changed when the filesystem is unmounted'),
)
# Settings may be changed, but the journal belongs to the kernel now: only the
# superblock, and the mark in it that says so.
SETTINGS = ('tune2fs -c 5 image', 'tune2fs -L name -m 1 image')


# An ext4 filesystem of 3 MiB whose journal still has to be replayed.
IMAGE = lzma.decompress(base64.b64decode('''
/Td6WFoAAATm1rRGBMDPCoCAwAEhARwAAAAAANatqo3//5gEqF0AAG/9//+jt39eolSdhgo2BdXqpHu0dFx/HNZG71Ayy9EWsdJ/xLXtMnQQvxmFu4zSC7J/
tRhGsbJQSnHV/IU866CIbyXY/AHm15wcVP6rP8rOGtS/4yqJEelfs6iIKJYertIGFULtaXkWM6WRir/BUJbv+ZpXHw4QvOE4fzWd1a3T/d9LYfRnvngIJ8WU
6vwehP/FcEtoetOoP4bKpzsZppPLYn3MNQFDNWO8iASkyvOZQYz9EVQ/145NRCyUO+6/LcXHo6EOjmK2HpTSvHujFO42EN3tqhh3vjAlfnNPSh2SMFuQdIPQ
g9gWzdgM+keaORVe2DpLQGzcM4HuTQvKIg0sQk8fu5SQQQo+v9hI1LYIMbNCkfkzieXiIDVvye438m/A12B+QVTcQltp99H85US6HXiT/jPq8HzA3kghsYBP
DWU7lzYEpftcUcy8WdDVjonOfGwesq6olQ4oyVfgdxh41nzEkOnDPF4r66RX0wRfORX39Xd5yD9CC8NsnKkOvGCR7pYS+sYl0tWVU+hCHpLlAwkB5MrzFpFS
5F1cdhQr38mu9n1YwVkLTkD25jIYxhk4/P/efmQ/Ga2cr3zn6A2+LI1ceIxEvc/1Zj0hLRRvesEh65O0AFyB3MUYaMRFQjK+l+amjUYb51xy8dorFBotGE1+
6BPtlsrnl7u9iZpHHiHnLaSkylDw5v25YukCFH/pEwG3NHg/fjbfajrZiFtNy6jMvrBrlbzZ0sdiZ1kj9SiO55qN+ufpobX1e/5SqWaw6w+YJCzKuNRtRmP6
y9UVKBJLNbTPhMAC+mBhXHPYaIN0kLo/zOu45YKCHu3G9LvUOAYcP253AooI1gaoFbSZa/SdaWEwXlBcElZKgd6zRzUB06oXosrU690SYYHTYtOpinmBiCWY
HuwM/WvrvFIWx9kheqTnEK8eCGFXNE0580W5nDSqC2tZzqAUOjrB3+eaLTi38Lg6uZDGPgeUE0AMKEtGcfW694tBLHimoVciHOsBxdS1yhnqc93IDJnnB+0r
QpY+NdcdNUjNXOtwduUxm04+YYWi0LeTKdiu39tu4cvYTaWTLMdwjtmwnVAkP+qze3HZatiTCXIVHSCYdgGdwyq186r0C38qCB2QU6FKSH64KYcXBttitRRj
8cFLlJohGmlcPQvzD9bDZ5W9utqhWMr0iUkUXs3PYphrAAX1hJl8hZgQLhfrSImQMT/XSANAQ+wuOFEGVhmeRJ7i0uRG9lTwiHUsMNvCUFSRIpcGA1/JcDsU
wDI3mKUVAaXoowkq7Kr/WiascgwWkqe+OY8k4XCepyNf7CjLhdGVmIp+KpHyJ3X3GcAGmE2Y/div1ZAPxCVT+PWRNjEFpbDub8FwTUcM0ZERqq1gHbrOsScY
XFmG6WZSWL7pdqxZ5OVbBQj5x9qt/PtSK3TNHlsgQvndUz34KWQJO4DLKmzftTvwxL0uX6oPPktmQpATDv8Qk/hxeFn4C83/lShGD6n8fN77mjAuVsCPhfOD
gcBlxCVT+PWRNjEFpbDub8FwTUcM0ZERqq1gHbrOsScYXFmG6WZSWL7pdqxZ5OVbBQj5x9qt/PtR+X0kdpAAZgCZAOxzU6f9vq58MRqft40xbnCepyNf7CjL
hdGVmIp+KpHyJ3X3GcAGmE2Y/div1ZAPxCVT+PWRNjEFpbDub8FwTUcM0ZERqq1gHbrOsScYXFmG6WZSWL7pdqxZ5OVbBQj5x9qt/PtSK3TNHlsgQvndUz34
KWQJO4DLKmzftTvwxL0uX6oPPktmQpATDv8Qk/hxeFn4C8ymxUreAAAABW871Ua+2FcAAesKgIDAAV5t90WxxGf7AgAAAAAEWVo=
'''))


def run(bash, directory, part, words):
    """Write the image, run WORDS while it is mounted; status, output, image."""
    image = os.path.join(directory, 'image')
    with open(image, 'wb') as file:
        file.write(IMAGE)
    done = subprocess.run(['unshare', '-Urm', '--propagation', 'private', 'bash', '-c', SCRIPT, '-', directory, part,
                           bash, '--norc', '--noprofile', '-c', words],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    with open(image, 'rb') as file:
        return done.returncode, done.stdout.decode(errors='replace'), file.read()


def main():
    bash = os.path.abspath(sys.argv[1])
    if not all(shutil.which(name) for name in ('unshare', 'mount')) \
            or subprocess.run(['unshare', '-Urm', 'mount', '-t', 'tmpfs', 'none', '/sys'], capture_output=True).returncode:
        print('ext-in-use: SKIP (no util-linux or no user namespaces)')
        return 0
    failed = 0
    with tempfile.TemporaryDirectory() as directory:
        directory = os.path.realpath(directory)
        os.mkdir(os.path.join(directory, 'mnt'))
        for part in ('', 'p1'):
            for words, status, text in CASES:
                got, said, after = run(bash, directory, part, words)
                wrong = ([f'status {got}, not {status}'] if got != status else []) \
                    + ([f'not said: {text}'] if text not in said else []) + (['the image was changed'] if after != IMAGE else [])
                if wrong:
                    failed += 1
                    print(f'ext-in-use: loop99991{part}: {words}: {"; ".join(wrong)}\n{said}')
            for words in SETTINGS:
                got, said, after = run(bash, directory, part, words)
                recover = struct.unpack_from('<I', after, 1024 + 96)[0] & 4
                if got or not recover or after[1024:2048] == IMAGE[1024:2048] \
                        or after[:1024] + after[2048:] != IMAGE[:1024] + IMAGE[2048:]:
                    failed += 1
                    print(f'ext-in-use: loop99991{part}: {words}: status {got}, more than the superblock was changed, or nothing\n{said}')
    print(f'ext-in-use: {"FAIL" if failed else "PASS"} ({2 * len(CASES + SETTINGS)} commands)')
    return 1 if failed else 0


sys.exit(main())
