#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check numfmt through both entry points, including successive calls in one shell."""
from pathlib import Path
import subprocess
import sys

binary = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()
env = {"PATH": "", "LC_ALL": "C"}


def check(script, expected, errors=b"", status=0, data=b""):
    result = subprocess.run([binary, "--noprofile", "--norc", "-c", script],
                            input=data, capture_output=True, env=env, timeout=10)
    actual = result.returncode, result.stdout, result.stderr
    if actual != (status, expected, errors):
        raise AssertionError((script, actual))


commands = ("numfmt", "coreutils numfmt")
for first, second in (commands, commands[::-1]):
    check(f"{first} --header -d, --field=2 --from=auto; "
          f"{second} --format='[%04f]' 7",
          b"name,size\nitem,2048\n[0007]\n", data=b"name,size\nitem,2Ki\n")
    check(f"{first} --invalid=fail 4 bad 6; rc=$?; "
          f"{second} --from=si 3K; exit $rc",
          b"4\nbad\n6\n3000\n", b"numfmt: invalid number: 'bad'\n", 2)
    check(f"{first} --padding=0 9", b"", b"numfmt: invalid padding value '0'\n", 1)
    check(f"{first} -z --from=auto", b"1024\x002000", data=b"1Ki\x002K")

print("numfmt: both entry points passed")
