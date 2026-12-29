#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check which requests warn when standard output is a terminal."""
import os
from pathlib import Path
import pty
import subprocess
import sys
import tempfile

shell = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as folder:
    Path(folder, "release").write_text("ID=abc\nNAME=ABC\n")
    env = dict(os.environ, LC_ALL="C", LSB_OS_RELEASE="./release")
    master, slave = pty.openpty()
    try:
        for args, warn in [([], True), (["-s"], False), (["-i"], False),
                           (["-v"], True), (["-as"], True), (["--"], True)]:
            result = subprocess.run([shell, "-c", 'lsb_release "$@"', "test", *args],
                                    stdout=slave, stderr=subprocess.PIPE, cwd=folder,
                                    env=env, timeout=5, check=True)
            expected = b"No LSB modules are available.\n" if warn else b""
            assert result.stderr == expected, (args, result.stderr)
    finally:
        os.close(slave)
        os.close(master)
