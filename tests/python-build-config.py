#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check the configure answers build-python.py gives a cross build.

A cross configure cannot run CPython's alignment test program and assumes
aligned access is required, which alone makes str and bytes hashing FNV
instead of SipHash-1-3 (r91-a2-001). Targets that read unaligned words get
the answer a native configure finds; the other answers stay as they were.
When the pinned CPython archive is already in dl/python, its configure is
also checked for the cache variable, so a version bump that renames it fails
here instead of silently bringing FNV back.
"""
import importlib.util
import json
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'config'))
spec = importlib.util.spec_from_file_location('build_python', ROOT/'config/build-python.py')
build_python = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_python)

BASE = ['ac_cv_file__dev_ptmx=yes', 'ac_cv_file__dev_ptc=no', 'ac_cv_buggy_getaddrinfo=no']
ALIGNED = 'ac_cv_aligned_required=no'
checks = 0

for target in ('x86_64-linux-musl', 'x86_64-pc-linux-gnu', 'aarch64-linux-musl', 'i686-linux-musl'):
    assert build_python.cross_answers(target) == BASE + [ALIGNED], target
    checks += 1
# Unknown or strict-alignment targets keep configure's conservative default.
for target in ('armv7-linux-musleabihf', 'sparc64-linux-gnu', 'mips-linux-musl', 'x86_64x-linux-musl'):
    assert build_python.cross_answers(target) == BASE, target
    checks += 1

pin = json.loads((ROOT/'config/python.json').read_text())
archive = ROOT/'dl/python'/pin['url'].rsplit('/', 1)[1]
if archive.is_file():
    with tarfile.open(archive) as bundle:
        name = f'Python-{pin["version"]}/'
        configure = bundle.extractfile(name+'configure').read().decode()
        pyhash = bundle.extractfile(name+'Include/pyhash.h').read().decode()
    assert 'ac_cv_aligned_required' in configure, 'configure no longer uses ac_cv_aligned_required'
    assert 'HAVE_ALIGNED_REQUIRED' in pyhash and 'Py_HASH_SIPHASH13' in pyhash, 'pyhash.h changed'
    checks += 2
else:
    print(f'python-build-config: {archive.name} not downloaded; source checks skipped')

print(f'python-build-config: {checks} checks passed')
