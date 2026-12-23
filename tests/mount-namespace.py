#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""mount and umount against util-linux's, on tmpfs and ramfs in a private user
and mount namespace. No `umount -a` here: that needs a root of its own.
Usage: mount-namespace.py BASH"""
import os, re, shutil, subprocess, sys, tempfile

SCRIPT = r'''export LC_ALL=C
M () { mount "$@"; }
t () { echo "## $*"; "$@" < /dev/null 2>&1; echo "rc=$?"; }
l () { grep " $W/" /proc/self/mountinfo | sed 's/^[0-9]* [0-9]* [0-9:]* //; s/\\(shared\\|master\\):[0-9]*/\\1/g'; }
W=$PWD/m; M -t tmpfs scratch "$W"; cd "$W" || exit 1
mkdir a b c d z; echo x > a/f; : > file; ln -s b lb
t mount -t tmpfs -o size=64k,mode=700 none b; t mount -v -t ramfs none c; l
t mount --bind a d; t mount -o remount,bind,ro d; l; t mount -v --bind a d; t mount -o bind,ro,nosuid a z; l
t mount --make-shared b; t mount --make-rslave b; t mount --make-private --make-unbindable b; l
t umount -v z; t mount --move b z; l; t umount -v d d; t umount c; t umount z
t mount -m -t ramfs none new/dir; t mount -t ramfs -o X-mount.mkdir=700,x-bar,nofail,user none n/m; l; t umount new/dir n/m
t mount -t tmpfs none nosuch; t mount -t tmpfs none file; t mount -t tmpfs -o size=bad none b; t mount -t tmpfs -o bogus=1 none b
t mount -o remount c; t mount --make-shared c; t mount --move b c; t mount --bind nosuch b; t mount --bind a file; t mount LABEL=nosuch b
t mount -r -t ramfs none b; t mount -o remount,rw,noexec b; l; t umount b
printf 'none %s ramfs nofail 0 0\nnone %s ramfs noauto 0 0\nbad line\nnone swap swap sw 0 0\n' "$W/b" "$W/c" > tab
t mount -a -T tab; t mount -a -T tab; t mount -T tab "$W/c"; l; t umount b c
printf 'scratch %s tmpfs size=64k 0 0\n' "$W/b" > tab; M --bind a b; t mount -a -v -T tab; t mount -a -v -T tab; l; t umount b; t umount b
M -t ramfs one b; M -t ramfs one c; t umount -v -A one; l; mkdir -p b/s; t umount -v b
M -t ramfs x b; mkdir b/s b/t; M -t ramfs y b/s; M -t ramfs y b/t; t umount b; t umount -q b; t umount -v -R b | sort; l
M -t ramfs one b; t umount -v lb; M -t ramfs one b; t umount -v "$W/./b/"; M -t ramfs one b
exec 5< b; t umount b; t umount -r -v b; l; t umount -l -v b; exec 5<&-
t umount a b nosuch; t umount file/x; t umount ''; t umount -t ramfs b
'''


def run(shell, directory):
    os.mkdir(os.path.join(directory, 'm'))
    done = subprocess.run(['unshare', '-Urm', '--propagation', 'private', *shell, '-c', SCRIPT],
                          cwd=directory, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=60)
    text = done.stdout.decode(errors='replace').replace(directory, '@')
    return [re.sub(r'^\S+: line \d+: ', '', line) for line in text.splitlines()]


def main():
    bash = os.path.abspath(sys.argv[1])
    system = '/usr/sbin:/usr/bin:/sbin:/bin'
    if not all(shutil.which(name, path=system) for name in ('unshare', 'mount', 'umount')) \
            or subprocess.run(['unshare', '-Urm', 'true'], capture_output=True).returncode:
        print('mount-namespace: SKIP (no util-linux or no user namespaces)')
        return 0
    results = []
    for shell in (['/bin/bash', '--norc', '--noprofile'], [bash, '--norc', '--noprofile']):
        with tempfile.TemporaryDirectory() as directory:
            results.append(run(shell, os.path.realpath(directory)))
    want, got = results
    commands = sum(line.startswith('## ') for line in want)
    expected = len(re.findall(r'(?:^|; )t mount |(?:^|; )t umount ', SCRIPT, re.M))
    if want != got or commands != expected:
        import difflib
        print('\n'.join(difflib.unified_diff(want, got, 'util-linux', 'bash-os', lineterm='', n=3)))
        print(f'mount-namespace: FAIL ({commands} of {expected} commands)')
        return 1
    print(f'mount-namespace: {commands} commands agree')
    return 0


sys.exit(main())
