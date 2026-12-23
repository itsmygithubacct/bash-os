#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""An image that is mounted through a loop device is in use: the tools that write
to filesystems have to leave it alone. No loop device is needed: in a private
user and mount namespace a tmpfs is mounted under the name of one that does not
exist, and a /sys of our own says which file it shows.
Usage: ext-in-use.py BASH"""
import hashlib, os, shutil, subprocess, sys, tempfile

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
)


def digest(path):
    with open(path, 'rb') as file:
        return hashlib.sha256(file.read()).hexdigest()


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
        image = os.path.join(directory, 'image')
        for part in ('', 'p1'):
            for words, status, text in CASES:
                with open(image, 'wb') as file:
                    file.write(bytes(range(256)) * 4096)
                before = digest(image)
                done = subprocess.run(['unshare', '-Urm', '--propagation', 'private', 'bash', '-c', SCRIPT, '-', directory, part,
                                       bash, '--norc', '--noprofile', '-c', words],
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
                said = done.stdout.decode(errors='replace')
                wrong = ([f'status {done.returncode}, not {status}'] if done.returncode != status else []) \
                    + ([f'not said: {text}'] if text not in said else []) + (['the image was changed'] if digest(image) != before else [])
                if wrong:
                    failed += 1
                    print(f'ext-in-use: loop99991{part}: {words}: {"; ".join(wrong)}\n{said}')
    print(f'ext-in-use: {"FAIL" if failed else "PASS"} ({2 * len(CASES)} commands)')
    return 1 if failed else 0


sys.exit(main())
