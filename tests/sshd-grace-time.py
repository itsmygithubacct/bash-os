#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check server limits before opening a listener. A missing key ends startup."""
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash').resolve()
with tempfile.TemporaryDirectory() as d:
    for directive, values, valid in [
        ('LoginGraceTime', ['1m30s', '1H', '0', '1w1D', '2147483647'], True),
        ('LoginGraceTime', ['-1', '2147483648', '99999w', '1m-1', '1x'], False),
        ('MaxAuthTries', ['2147483648'], False),
    ]:
        for value in values:
            Path(d, 'config').write_text(f'{directive} {value}\n')
            r = subprocess.run([binary, '-c', 'sshd run --once -F config -k missing'], cwd=d,
                               capture_output=True, timeout=5)
            assert r.returncode == (1 if valid else 2), (directive, value, r)
            assert (b'host key missing' if valid else directive.encode()) in r.stderr, r
print('sshd configuration limits passed')
