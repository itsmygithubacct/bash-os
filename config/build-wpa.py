#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build static wpa_supplicant and wpa_cli for Wi-Fi logins.

The sources are the pinned upstream release in config/wpa.json (BSD licence),
unchanged. OpenSSL comes from config/build-deps.py. The netlink library is
loadables/_wpa/bos-nl.c, so nothing here links libnl, which is LGPL.
CC selects the target, as for build.sh.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
PROGRAMS = ('wpa_supplicant', 'wpa_cli')
# The include names wpa_supplicant uses; each one is bos-nl.h.
HEADERS = ('netlink', 'msg', 'attr', 'socket', 'errno', 'genl/genl', 'genl/ctrl', 'genl/family')


def fetch(spec):
    archive = ROOT/'dl/deps'/spec['url'].rsplit('/', 1)[1]
    if not archive.exists():
        archive.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(spec['url'], timeout=120) as response:
            data = response.read()
        with tempfile.NamedTemporaryFile(dir=archive.parent, delete=False) as temporary:
            temporary.write(data)
        Path(temporary.name).replace(archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != spec['sha256']:
        raise SystemExit(f'{archive}: checksum mismatch')
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--output', type=Path, help='folder for the programs (default: out/wifi/TARGET)')
    parser.add_argument('--jobs', type=int, default=int(os.environ.get('JOBS', '4')))
    parser.add_argument('--no-strip', action='store_true')
    args = parser.parse_args()
    cc = shutil.which(os.environ.get('CC', 'cc'))
    if not cc:
        parser.error('CC is not an executable compiler')
    target = subprocess.check_output([cc, '-dumpmachine'], text=True).strip()
    output = (args.output or ROOT/'out/wifi'/target).resolve()
    spec = json.loads((ROOT/'config/wpa.json').read_text())
    archive = fetch(spec)
    prefix = subprocess.run(
        ['python3', str(ROOT/'config/build-deps.py'), '--for-builtins', '--library', 'openssl', '--jobs', str(args.jobs)],
        env=dict(os.environ, CC=cc), check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    ar = cc[:-3]+'ar' if cc.endswith('-gcc') and shutil.which(cc[:-3]+'ar') else 'ar'
    strip = cc[:-3]+'strip' if cc.endswith('-gcc') and shutil.which(cc[:-3]+'strip') else 'strip'
    flags = os.environ.get('CFLAGS', '-O2')
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.wpa-', dir=output.parent) as directory:
        work = Path(directory)
        with tarfile.open(archive) as bundle:
            bundle.extractall(work, filter='data')
        source = work/f'wpa_supplicant-{spec["version"]}'
        netlink = work/'netlink'
        for name in HEADERS:
            header = netlink/'netlink'/(name+'.h')
            header.parent.mkdir(parents=True, exist_ok=True)
            header.write_text('#include <bos-nl.h>\n')
        shutil.copy2(ROOT/'loadables/_wpa/bos-nl.h', netlink)
        subprocess.run([cc, '-std=gnu17', *flags.split(), '-Wall', '-Wextra', '-Werror', '-I'+str(netlink), '-c',
                        str(ROOT/'loadables/_wpa/bos-nl.c'), '-o', str(netlink/'bos-nl.o')], check=True)
        # The makefile asks for both of libnl's names.
        for name in ('libnl-3.a', 'libnl-genl-3.a'):
            subprocess.run([ar, 'rcs', str(netlink/name), str(netlink/'bos-nl.o')], check=True)
        shutil.copy2(ROOT/'config/wpa.config', source/'wpa_supplicant/.config')
        if target.startswith('arm'):
            # OpenSSL counts with 64-bit atomics, which older ARM processors do not
            # have. This linker script is found first and adds them after OpenSSL.
            (netlink/'libcrypto.a').write_text(f'INPUT({prefix}/lib/libcrypto.a -latomic)\n')
        log = work/'build.log'
        env = {k: v for k, v in os.environ.items() if k not in ('CFLAGS', 'LDFLAGS', 'LIBS', 'MAKEFLAGS')}
        # PKG_CONFIG=false: nothing of the build machine may slip in.
        command = ['make', '-C', str(source/'wpa_supplicant'), '-j'+str(args.jobs), 'CC='+cc, 'PKG_CONFIG=false',
                   'LIBNL_INC='+str(netlink), 'BINDIR=/usr/sbin',
                   f'EXTRA_CFLAGS={flags} -ffile-prefix-map={work}=. -I{netlink} -I{prefix}/include',
                   f'LDFLAGS=-static -L{netlink} -L{prefix}/lib', *PROGRAMS]
        with log.open('wb') as stream:
            if subprocess.run(command, env=env, stdout=stream, stderr=subprocess.STDOUT).returncode:
                print(log.read_text(errors='replace')[-6000:])
                raise SystemExit('wpa_supplicant: the build failed')
        notices = output/'licenses'
        notices.mkdir(exist_ok=True)
        shutil.copy2(source/'COPYING', notices/'COPYING-wpa_supplicant')
        shutil.copy2(Path(prefix)/'share/licenses/openssl/LICENSE.txt', notices/'LICENSE-openssl')
        for name in PROGRAMS:
            program = source/'wpa_supplicant'/name
            if not args.no_strip:
                subprocess.run([strip, str(program)], check=True)
            program.chmod(0o755)
            program.replace(output/name)
            print(f'{output/name}: {(output/name).stat().st_size} bytes')


if __name__ == '__main__':
    main()
